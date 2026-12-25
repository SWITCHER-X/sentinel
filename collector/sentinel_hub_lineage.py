#!/usr/bin/env python3
"""
Project SENTINEL Collector Hub - Enhanced with Lineage Tracking
Central telemetry collector with lineage tree visualization and SOC dashboard

State lives behind collector/state.py (StateBackend). With SENTINEL_REDIS_URL
set, the hub is safe to run under gunicorn with multiple workers; without it,
the in-memory backend preserves single-node behaviour (-w 1 only).
"""

import os
import json
import time
import yaml
import hmac
import hashlib
import urllib.request
import functools
import subprocess
import threading
import copy
import atexit
from collections import defaultdict
from contextlib import closing
from flask import Flask, request, jsonify, Response, send_file, abort, redirect, make_response

app = Flask(__name__)
# Dashboard is same-origin, so no CORS: cross-origin pages must not reach this API.

# Limit request body size to 1MB to prevent DoS
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

# ─── Auth + persistence (sentinel_auth) ───
import sys as _sys
_sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sentinel_auth as sa  # noqa: E402
import sentinel_diagnostics as diag  # noqa: E402
import sentinel_cve as cve_intel  # noqa: E402
import sentinel_incidents as incidents  # noqa: E402

# ─── State Backend ───
from state import create_state_backend  # noqa: E402
STATE = create_state_backend()
STATE_BACKEND_NAME = getattr(STATE, "name", "inmemory")
sa.set_state_backend(STATE)  # share login throttling across workers when Redis is used

# TLS/cookie hardening (see TASK-002). Defaults to today's behaviour (plain HTTP);
# SENTINEL_REQUIRE_TLS enforces Secure cookies + proxy header checks.
SESSION_COOKIE_SECURE = os.getenv("SENTINEL_SESSION_COOKIE_SECURE", "0") == "1"

SESSION_COOKIE = "sentinel_session"

# ─── Self-update plumbing (tools/self_update.py writes the status file) ───
UPDATE_STATUS_FILE = os.getenv("SENTINEL_UPDATE_STATUS", "/var/lib/sentinel/update.json")
UPDATE_SERVICE = "sentinel-update.service"
UPDATE_REF = os.getenv("SENTINEL_UPDATE_REF", "master")
UPDATE_RUNNING_STATES = {"starting", "fetching", "building", "staging", "verifying", "cutover"}


def _update_status() -> dict:
    try:
        with open(UPDATE_STATUS_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {"state": "idle"}
    except (OSError, ValueError):
        return {"state": "idle", "message": "no update has run yet"}


def _installed_meta() -> dict:
    out: dict = {}
    try:
        with open("/opt/sentinel/.install-meta", encoding="utf-8") as fh:
            for line in fh:
                if "=" in line:
                    key, _, value = line.partition("=")
                    out[key.strip()] = value.strip()
    except OSError:
        pass
    return out


def _set_session_cookie(resp, token: str):
    """One place that decides cookie flags: HttpOnly, SameSite=Strict, TLS-aware."""
    resp.set_cookie(
        SESSION_COOKIE, token, httponly=True, samesite="Strict",
        secure=SESSION_COOKIE_SECURE, max_age=sa.SESSION_TTL, path="/",
    )
    return resp


# ─── Fail closed: require all secrets at boot ───
REQUIRED_SECRETS = [
    "SENTINEL_AGENT_KEY",
    "SENTINEL_SESSION_SECRET",
    "SENTINEL_ALLOWLIST_KEY",
]
for _sec in REQUIRED_SECRETS:
    if not os.getenv(_sec):
        raise RuntimeError(f"Missing required secret: {_sec}")
    if os.getenv(_sec, "").startswith("CHANGE_ME"):
        raise RuntimeError(f"Secret {_sec} still has default CHANGE_ME value — please configure it")

AGENT_KEY = os.getenv("SENTINEL_AGENT_KEY")
_admin_user = os.getenv("SENTINEL_ADMIN_USER", "admin")
_admin_pw = os.getenv("SENTINEL_ADMIN_PASSWORD")
# The plaintext admin password is only needed to seed the user. Once the
# installer has scrubbed it, the scrypt hash in SQLite is authoritative; without
# a password AND without an existing user we still refuse to boot.
if _admin_pw and _admin_pw.startswith("CHANGE_ME"):
    raise RuntimeError("Secret SENTINEL_ADMIN_PASSWORD still has default CHANGE_ME value — please configure it")
if _admin_pw:
    sa.ensure_user(_admin_user, _admin_pw)   # never overwrites an existing user
elif not sa.user_exists(_admin_user):
    raise RuntimeError(
        "Missing required secret: SENTINEL_ADMIN_PASSWORD (and no dashboard user exists yet)")

PUBLIC_PATHS = ("/login", "/health", "/favicon.ico")   # /metrics and /api/v1/stats need auth, see _metrics_ok
ADMIN_WRITE_PREFIXES = ("/api/v1/rules", "/api/v1/geo", "/api/v1/lineage/")


def _key_matches(provided: str) -> bool:
    """Constant-time key check that is safe for non-ASCII/binary header values."""
    if not provided or not AGENT_KEY:
        return False
    return hmac.compare_digest(provided.encode("utf-8", "surrogateescape"),
                               AGENT_KEY.encode("utf-8"))


def _is_agent(req):
    return _key_matches(req.headers.get("X-Sentinel-Key", ""))


def _session_ok(req):
    tok = req.cookies.get("sentinel_session", "")
    return bool(tok) and sa.session_verify(tok)


def _claims():
    tok = request.cookies.get(SESSION_COOKIE, "")
    return sa.session_claims(tok) if tok else None


def _session_api(*roles):
    """Guard a session route: live user, allowed role, CSRF on mutations."""
    tok = request.cookies.get(SESSION_COOKIE, "")
    claims = sa.session_claims(tok) if tok else None
    if not claims:
        return None, (jsonify({"error": "unauthorized"}), 401)
    if roles and claims.get("role") not in roles:
        return None, (jsonify({"error": "forbidden", "required_role": roles[0]}), 403)
    if (request.method in ("POST", "PUT", "PATCH", "DELETE")
            and request.path != "/api/v1/logout"
            and not sa.csrf_verify(tok, request.headers.get("X-CSRF-Token", ""))):
        return None, (jsonify({"error": "forbidden"}), 403)
    return claims, None


def _role_allowed(path: str, method: str, role: str) -> bool:
    """RBAC matrix for dashboard sessions. Agents use a separate key path."""
    if role == "admin":
        return True
    if path.startswith(("/api/v1/users", "/api/v1/sessions", "/api/v1/agent/")):
        return False
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        if path.startswith(("/api/v1/rules", "/api/v1/geo", "/api/v1/mode",
                            "/api/v1/system/update", "/api/v1/cve/update",
                            "/api/v1/allowlist")):
            return False
        if path.startswith(("/api/v1/lineage/", "/api/v1/incidents")):
            return role == "operator"
    return True


def _agent_path_allowed(path: str, method: str) -> bool:
    if method == "GET":
        return path in ("/api/v1/telemetry", "/api/v1/agent/commands",
                        "/api/v1/allowlist", "/api/v1/stream")
    if method == "POST":
        return path in ("/api/v1/telemetry", "/api/v1/agent/ack")
    return False


def _metrics_ok(req):
    """/metrics exposes event, severity and node counts: require a session, the agent key
    (X-Sentinel-Key), or `Authorization: Bearer <key>` (what Prometheus can send).
    Set SENTINEL_METRICS_PUBLIC=1 to restore the old open behaviour."""
    if os.getenv("SENTINEL_METRICS_PUBLIC") == "1":
        return True
    auth = req.headers.get("Authorization", "")
    if auth.startswith("Bearer ") and _key_matches(auth[7:]):
        return True
    return _is_agent(req) or _session_ok(req)


# ─── Rate limiting for agent endpoints ───
_telemetry_rate_limits: dict[str, list[float]] = {}
_telemetry_rate_lock = threading.Lock()
TELEMETRY_MAX_PER_MINUTE = int(os.getenv("SENTINEL_TELEMETRY_RATE", "60000"))

def _check_telemetry_rate_limit(agent_key: str, events: int = 1) -> bool:
    """Return True if under limit, False if rate limited (events per minute)."""
    now = time.time()
    events = max(1, int(events))
    with _telemetry_rate_lock:
        window_start = now - 60
        timestamps = _telemetry_rate_limits.get(agent_key, [])
        # Keep only timestamps within the last minute
        timestamps = [ts for ts in timestamps if ts > window_start]
        if len(timestamps) + events > TELEMETRY_MAX_PER_MINUTE:
            return False
        timestamps.extend([now] * events)
        _telemetry_rate_limits[agent_key] = timestamps
        return True


# ─── Configuration ───
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")
RULES_FILE = os.getenv("SENTINEL_CONFIG", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", "rules.yaml"))
GEO_RULES_FILE = os.getenv("SENTINEL_GEO_RULES", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", "geo_rules.json"))
LINEAGE_DB_FILE = os.getenv("SENTINEL_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "lineage_db.json"))
TRUSTED_BINARIES_FILE = os.getenv("SENTINEL_TRUSTED", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", "trusted_binaries.json"))
DASHBOARD_FILE = os.path.join(os.path.dirname(__file__), "index.html")
COLLECTOR_DIR = os.path.dirname(os.path.abspath(__file__))

# ─── GeoIP (optional) ───
try:
    import geoip2.database
    GEOIP_DB_PATH = os.getenv("GEOIP_DB_PATH",
                              "/usr/share/GeoIP/GeoLite2-Country.mmdb")
    GEOIP_READER = geoip2.database.Reader(GEOIP_DB_PATH)
except Exception:
    GEOIP_READER = None


# ─── Utility Functions ───
_CONFIG_LOCK = threading.Lock()
_RULES_CACHE: dict = {"path": None, "mtime": None, "data": None}
_GEO_CACHE: dict = {"path": None, "mtime": None, "data": None}


def _atomic_write(path: str, text: str) -> None:
    """Write config next to its target and rename, so a crash cannot truncate it."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}.{time.time_ns()}"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _validate_rules_doc(data):
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise ValueError("rules config must be an object with a rules list")
    actions = {"LOG", "ALERT", "KILL", "BLOCK", "QUARANTINE"}
    severities = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    seen = set()
    for rule in data["rules"]:
        if not isinstance(rule, dict):
            raise ValueError("each rule must be an object")
        rid = rule.get("id")
        if not isinstance(rid, int) or isinstance(rid, bool) or rid in seen:
            raise ValueError("each rule needs a unique integer id")
        seen.add(rid)
        if rule.get("action") not in actions:
            raise ValueError(f"rule {rid}: invalid action")
        if rule.get("severity") not in severities:
            raise ValueError(f"rule {rid}: invalid severity")
        for key in ("pattern", "binary_pattern", "name"):
            if rule.get(key) is not None and not isinstance(rule[key], str):
                raise ValueError(f"rule {rid}: {key} must be a string")
        flags = rule.get("flags", 0)
        if not isinstance(flags, int) or isinstance(flags, bool) or flags < 0:
            raise ValueError(f"rule {rid}: flags must be a non-negative integer")
    return data


def _validate_geo_doc(data):
    if not isinstance(data, dict):
        raise ValueError("geo rules must be an object")
    out = {}
    for key in ("ALLOW", "BLOCK", "MONITOR"):
        vals = data.get(key, [])
        if not isinstance(vals, list) or any(
                not isinstance(v, str) or len(v) != 2 or not v.isalpha() for v in vals):
            raise ValueError(f"geo {key} must be a list of ISO-2 country codes")
        out[key] = [v.upper() for v in vals]
    return out


def load_rules():
    try:
        mtime = os.path.getmtime(RULES_FILE)
    except OSError:
        return {"version": "2.0", "rules": [], "trusted_lineages": [], "blocked_lineages": []}
    with _CONFIG_LOCK:
        if (_RULES_CACHE["path"] == RULES_FILE and _RULES_CACHE["mtime"] == mtime
                and _RULES_CACHE["data"] is not None):
            return copy.deepcopy(_RULES_CACHE["data"])
    with open(RULES_FILE, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    data = _validate_rules_doc(data)
    with _CONFIG_LOCK:
        _RULES_CACHE.update(path=RULES_FILE, mtime=mtime, data=copy.deepcopy(data))
    return data


def save_rules(data):
    data = _validate_rules_doc(data)
    _atomic_write(RULES_FILE, yaml.safe_dump(data, sort_keys=False))
    with _CONFIG_LOCK:
        _RULES_CACHE.update(path=None, mtime=None, data=None)


def load_geo_rules():
    try:
        mtime = os.path.getmtime(GEO_RULES_FILE)
    except OSError:
        return {"ALLOW": [], "BLOCK": [], "MONITOR": []}
    with _CONFIG_LOCK:
        if (_GEO_CACHE["path"] == GEO_RULES_FILE and _GEO_CACHE["mtime"] == mtime
                and _GEO_CACHE["data"] is not None):
            return copy.deepcopy(_GEO_CACHE["data"])
    try:
        with open(GEO_RULES_FILE, "r", encoding="utf-8") as f:
            data = _validate_geo_doc(json.load(f))
    except (OSError, ValueError):
        return {"ALLOW": [], "BLOCK": [], "MONITOR": []}
    with _CONFIG_LOCK:
        _GEO_CACHE.update(path=GEO_RULES_FILE, mtime=mtime, data=copy.deepcopy(data))
    return data


def save_geo_rules(data):
    data = _validate_geo_doc(data)
    _atomic_write(GEO_RULES_FILE, json.dumps(data, indent=2))
    with _CONFIG_LOCK:
        _GEO_CACHE.update(path=None, mtime=None, data=None)
    return data


def load_lineage_db():
    """Seed the state backend from the persisted JSON snapshot (in-memory runs).
    Redis deployments already hold their own state, so this is a no-op there."""
    if not isinstance(STATE_BACKEND_NAME, str):  # pragma: no cover - defensive
        return
    if STATE_BACKEND_NAME != "inmemory":
        return
    if not os.path.exists(LINEAGE_DB_FILE):
        return
    try:
        with open(LINEAGE_DB_FILE, "r") as f:
            data = json.load(f)
    except Exception:
        return

    def _to_int(x):
        try:
            s = str(x).strip()
            return int(s, 16) if s.lower().startswith("0x") else int(s)
        except (ValueError, TypeError):
            return None

    for k, v in (data.get("trees") or {}).items():
        lid = _to_int(k)
        if lid is None or not isinstance(v, dict):
            continue
        def _seed(tree, _v=v):
            tree.update({kk: vv for kk, vv in _v.items() if kk != "nodes"})
            tree["nodes"] = {str(p): n for p, n in (_v.get("nodes") or {}).items()}
        STATE.update_lineage_tree(lid, _seed)

    for x in data.get("blocked_lineages") or []:
        lid = _to_int(x)
        if lid is not None:
            STATE.add_blocked_lineage(lid)
    for x in data.get("trusted_lineages") or []:
        lid = _to_int(x)
        if lid is not None:
            STATE.add_trusted_lineage(lid)


def save_lineage_db():
    """Persist a snapshot. In-memory runs write the JSON file + SQLite mirror;
    Redis runs only mirror into SQLite (Redis is already durable)."""
    trees = STATE.get_lineage_trees()
    blocked = STATE.get_blocked_lineages()
    trusted = STATE.get_trusted_lineages()

    if STATE_BACKEND_NAME == "inmemory":
        data = {
            "trees": {str(k): v for k, v in trees.items()},
            "blocked_lineages": list(blocked),
            "trusted_lineages": list(trusted),
            "saved_at": time.time()
        }
        try:
            os.makedirs(os.path.dirname(os.path.abspath(LINEAGE_DB_FILE)), exist_ok=True)
            with open(LINEAGE_DB_FILE, "w") as f:
                json.dump(data, f, indent=2, default=str)
        except OSError as e:
            print(f"[-] lineage DB save failed (ingestion continues): {e}", flush=True)

    # mirror lineage trees into SQLite (historical queries)
    try:
        now = time.time()
        with closing(sa.db()) as _c:
            for k, t in trees.items():
                _c.execute(
                    "INSERT INTO lineages(lineage_id,host,root_pid,blocked,trusted,"
                    "threats,first_seen,last_seen,nodes) VALUES(?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(lineage_id) DO UPDATE SET host=excluded.host,"
                    "blocked=excluded.blocked,trusted=excluded.trusted,"
                    "threats=excluded.threats,last_seen=excluded.last_seen,"
                    "nodes=excluded.nodes",
                    (f"0x{k:016X}", t.get("host"), t.get("root_pid"),
                     1 if t.get("blocked") else 0, 1 if t.get("trusted") else 0,
                     t.get("threat_count", 0), t.get("first_seen", now),
                     t.get("last_seen", now), json.dumps(t.get("nodes", {}), default=str)))
            _c.commit()
    except Exception as _e:
        print(f"[-] lineage sqlite mirror failed: {_e}", flush=True)


_LINEAGE_PERSIST_LOCK = threading.Lock()
_last_lineage_persist = 0.0
LINEAGE_PERSIST_INTERVAL = float(os.getenv("SENTINEL_LINEAGE_SAVE_INTERVAL", "5"))
MAINTENANCE_INTERVAL = float(os.getenv("SENTINEL_MAINTENANCE_INTERVAL", "300"))
EVENT_RETENTION_DAYS = float(os.getenv("SENTINEL_EVENT_RETENTION_DAYS", "14"))
INCIDENT_RETENTION_DAYS = float(os.getenv("SENTINEL_INCIDENT_RETENTION_DAYS", "90"))


def _event_retention_seconds() -> float:
    """Installer knob wins: SENTINEL_RETENTION_DAYS (default 30, 0 = keep
    forever, set by the setup wizard). SENTINEL_EVENT_RETENTION_DAYS is the
    fine-grained override used when the wizard knob is absent."""
    raw = os.getenv("SENTINEL_RETENTION_DAYS")
    if raw is not None:
        try:
            days = float(raw)
            return 0.0 if days <= 0 else days * 86400
        except ValueError:
            pass
    return EVENT_RETENTION_DAYS * 86400

LINEAGE_RETENTION_HOURS = float(os.getenv("SENTINEL_LINEAGE_RETENTION_HOURS", "24"))
LINEAGE_MEMORY_MAX = int(os.getenv("SENTINEL_LINEAGE_MEMORY_MAX", "5000"))
_last_maintenance = 0.0


def _maintain() -> None:
    """Prune stale in-memory/Redis trees and old SQLite rows, then checkpoint."""
    now = time.time()
    keep = STATE.get_blocked_lineages() | STATE.get_trusted_lineages()
    STATE.prune_lineage_trees(now - LINEAGE_RETENTION_HOURS * 3600,
                              LINEAGE_MEMORY_MAX, keep)
    retention = _event_retention_seconds()
    if retention > 0:
        sa.prune_events(retention)
        sa.prune_auxiliary(retention)
    if INCIDENT_RETENTION_DAYS > 0:
        incidents.prune(INCIDENT_RETENTION_DAYS * 86400)


def _persist_lineage(force: bool = False) -> None:
    """Save the lineage snapshot, coalescing the per-event storm into one write."""
    global _last_lineage_persist
    now = time.time()
    if not force and _last_lineage_persist and now - _last_lineage_persist < LINEAGE_PERSIST_INTERVAL:
        return
    with _LINEAGE_PERSIST_LOCK:
        if (not force and _last_lineage_persist
                and time.time() - _last_lineage_persist < LINEAGE_PERSIST_INTERVAL):
            return
        save_lineage_db()
        _last_lineage_persist = time.time()
    global _last_maintenance
    if time.time() - _last_maintenance >= MAINTENANCE_INTERVAL:
        _last_maintenance = time.time()
        try:
            _maintain()
        except Exception as _e:
            print(f"[-] maintenance failed: {_e}", flush=True)


def get_country(ip):
    if not GEOIP_READER:
        return "UNKNOWN"
    try:
        return GEOIP_READER.country(ip).country.iso_code
    except Exception:
        return "UNKNOWN"

def is_blocked_country(ip):
    try:
        geo = load_geo_rules()
    except Exception:
        return False
    country = get_country(ip)
    return country in geo.get("BLOCK", [])


def telegram_enabled():
    """True only when a real bot token + chat id are configured."""
    return bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID
                and "YOUR_BOT_TOKEN" not in TELEGRAM_BOT_TOKEN)


TELEGRAM_ALERT_TYPES = {"EXEC_THREAT", "NETWORK_THREAT", "FILE_THREAT",
                        "KERNEL_ALERT", "GEO_BLOCK"}


def telegram_should_send(data) -> bool:
    """Only real detections go to a chat; benign telemetry stays in the UI."""
    return isinstance(data, dict) and data.get("type") in TELEGRAM_ALERT_TYPES


def send_telegram_alert(data):
    if not telegram_enabled() or not telegram_should_send(data):
        return
    # lineage_id may arrive as int or 0x-hex string (wire format) — format safely
    _lid = data.get("lineage_id")
    if isinstance(_lid, int) and not isinstance(_lid, bool):
        lid_str = f"{_lid:#x}"
    else:
        lid_str = str(_lid) if _lid is not None else "N/A"
    # Only claim containment when the agent reported it actually killed something.
    if data.get("killed"):
        status_line = "*Status:* `TERMINATED (agent-confirmed)`"
    else:
        status_line = "*Status:* `DETECTED (no containment confirmed)`"
    msg = (
        f"🚨 *Project SENTINEL Alert*\n"
        f"*Node:* `{data.get('node_id', 'local-agent')}`\n"
        f"*Type:* `{data.get('type', 'EXEC_THREAT')}`\n"
        f"{status_line}\n"
        f"*Rule:* `{data.get('rule_id', 'N/A')} - {data.get('rule_name', 'N/A')}`\n"
        f"*Lineage:* `{lid_str}`\n"
        f"*PID:* `{data.get('pid')}` | *PPID:* `{data.get('ppid')}`\n"
        f"*Binary:* `{data.get('binary') or data.get('filename')}`\n"
        f"*Cmdline:* `{data.get('cmdline')}`"
    )
    def _send():
        try:
            url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
            # Plain text: cmdlines are attacker-controlled and Markdown is not escaped.
            payload = json.dumps({"chat_id": TELEGRAM_CHAT_ID, "text": msg}).encode("utf-8")
            req = urllib.request.Request(url, data=payload,
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=3)
        except Exception as e:
            print(f"[-] Telegram dispatch error: {e}", flush=True)

    threading.Thread(target=_send, daemon=True).start()


def _norm_lineage_id(x):
    """Accept int, 0x-hex string or decimal string → int (or None)."""
    if isinstance(x, int) and not isinstance(x, bool):
        return x
    try:
        s = str(x).strip()
        if not s:
            return None
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except (ValueError, TypeError):
        return None


def update_lineage_tree(data):
    """Update the lineage tree for an ingested event (backend-agnostic)."""
    lineage_id = _norm_lineage_id(data.get("lineage_id"))
    if not lineage_id:
        return
    parent_id = _norm_lineage_id(data.get("parent_lineage_id"))
    try:
        pid = int(data.get("pid")) if data.get("pid") is not None else None
    except (ValueError, TypeError):
        pid = None
    ppid = _norm_lineage_id(data.get("ppid"))
    comm = data.get("comm")
    binary = data.get("binary") or data.get("filename")
    try:
        recv_at = float(data.get("received_at", time.time()))
    except (TypeError, ValueError):
        recv_at = time.time()

    blocked = STATE.get_blocked_lineages()
    trusted = STATE.get_trusted_lineages()
    inherited_trust = False
    if trusted and lineage_id not in trusted:
        cur = parent_id
        seen = set()
        while cur and cur not in seen:
            if cur in trusted:
                inherited_trust = True
                break
            seen.add(cur)
            cur = (STATE.get_lineage_tree(cur) or {}).get("parent_lineage_id")

    def _apply(tree):
        if tree.get("parent_lineage_id") is None and parent_id is not None:
            tree["parent_lineage_id"] = parent_id
        if tree.get("root_pid") is None and pid is not None:
            tree["root_pid"] = pid
        if data.get("host"):
            tree["host"] = data["host"]
        tree.setdefault("nodes", {})
        tree["nodes"][str(pid)] = {
            "pid": pid,
            "ppid": ppid,
            "comm": comm,
            "binary": binary,
            "cmdline": data.get("cmdline"),
            "uid": data.get("uid", 0),
            "severity": data.get("severity", "INFO"),
            "killed": data.get("killed", False),
            "timestamp": recv_at,
        }
        tree["last_seen"] = recv_at
        if not tree.get("first_seen"):
            tree["first_seen"] = recv_at

        # Detect the true chain root: the node whose ppid is not in the tree
        for npid, n in tree["nodes"].items():
            p = n.get("ppid")
            if p is None or str(p) not in tree["nodes"]:
                tree["root_pid"] = n.get("pid", tree.get("root_pid"))
                break

        if data.get("type") == "EXEC_THREAT":
            tree["threat_count"] = tree.get("threat_count", 0) + 1

        # Enforcement state is owned by the agent; the hub only reflects it.
        if lineage_id in blocked:
            tree["blocked"] = True
        if lineage_id in trusted:
            tree["trusted"] = True
        if inherited_trust:
            tree["trusted"] = True

    STATE.update_lineage_tree(lineage_id, _apply)
    if inherited_trust:
        STATE.add_trusted_lineage(lineage_id)
    _persist_lineage()


def get_lineage_stats():
    return STATE.get_stats().get("lineage", {
        "total_lineages": 0, "blocked_lineages": 0, "trusted_lineages": 0,
        "total_processes": 0, "total_threats": 0,
    })


# ─── API Routes ───
@app.route("/")
def index():
    return send_file(DASHBOARD_FILE)


# ─── Static files (explicit allowlist) ───
DASHBOARD_STATIC = {
    "dashboard.js",
    "login.html",
    "index.html",
    "d3.v7.min.js",
    "theme.js",
    "main.js",
    "login.js",
}

@functools.lru_cache(maxsize=32)
def _is_allowed_static(fname: str) -> bool:
    return fname in DASHBOARD_STATIC

@app.route("/<path:filename>")
def static_files(filename):
    """Serve dashboard assets (dashboard.js etc.) same-origin."""
    if not _is_allowed_static(filename):
        abort(404)
    from flask import send_from_directory
    target = os.path.normpath(os.path.join(COLLECTOR_DIR, filename))
    if not target.startswith(COLLECTOR_DIR):
        abort(403)
    return send_from_directory(COLLECTOR_DIR, filename)

@app.before_request
def _auth_gate():
    p = request.path
    # /metrics and /stats expose counters: require a session, the agent key,
    # or a bearer key (Prometheus). SENTINEL_METRICS_PUBLIC=1 restores open reads.
    if p in ("/metrics", "/api/v1/stats"):
        return None if _metrics_ok(request) else (jsonify({"error": "unauthorized"}), 401)
    if p in PUBLIC_PATHS or p.startswith(("/login", "/api/v1/login")):
        return None
    # Agent protocol endpoints authenticate with X-Sentinel-Key, independent of
    # any browser cookie that might also be present on the connection.
    if _is_agent(request) and _agent_path_allowed(p, request.method):
        return None
    if (p.startswith("/api/v1/agent/")
            or (p == "/api/v1/telemetry" and request.method == "POST")):
        return jsonify({"error": "unauthorized"}), 401
    if p != "/" and not p.startswith("/api/v1/"):
        return None
    # Dashboard sessions: CSRF on every mutation, RBAC per role. The shared
    # agent key must never be enough to change policy.
    tok = request.cookies.get(SESSION_COOKIE, "")
    claims = sa.session_claims(tok) if tok else None
    if (claims and request.method in ("POST", "PUT", "PATCH", "DELETE")
            and p != "/api/v1/logout"
            and not sa.csrf_verify(tok, request.headers.get("X-CSRF-Token", ""))):
        return jsonify({"error": "forbidden"}), 403
    if claims:
        if not _role_allowed(p, request.method, claims.get("role", "viewer")):
            return jsonify({"error": "forbidden",
                            "required_role": "admin"}), 403
        return None
    if p == "/":
        return redirect("/login")
    return jsonify({"error": "unauthorized"}), 401


TRUST_PROXY = os.environ.get("SENTINEL_TRUST_PROXY", "0") == "1"


def _client_ip() -> str:
    """Real client for lockout/audit. X-Forwarded-For is only honoured when the
    operator declares a trusted reverse proxy (spoofable otherwise)."""
    if TRUST_PROXY:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.remote_addr or "?"


@app.route("/login", methods=["GET"])
def login_page():
    return send_file(os.path.join(COLLECTOR_DIR, "login.html"))


@app.route("/api/v1/login", methods=["POST"])
def api_login():
    ip = _client_ip()
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "invalid request"}), 400
    username = body.get("username")
    password = body.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({"error": "invalid request"}), 400
    username = username.strip()
    if not username or len(username) > 64 or len(password) > sa.MAX_PASSWORD_LEN:
        return jsonify({"error": "invalid request"}), 400

    allowed, retry = sa.login_attempts(ip, username)
    if not allowed:
        resp = jsonify({"error": "too many attempts", "retry_after": retry})
        resp.headers["Retry-After"] = str(retry)
        return resp, 429

    user = sa.authenticate(username, password)
    if not user:
        sa.login_fail(ip, username)
        sa.audit(username or "-", "login.failed", f"ip={ip}")
        return jsonify({"error": "invalid credentials"}), 401
    if user["disabled"]:
        sa.login_fail(ip, username)
        sa.audit(username, "login.disabled", f"ip={ip}")
        return jsonify({"error": "account disabled"}), 403
    sa.login_reset(ip, username)
    if user["totp_enabled"]:
        resp = make_response(jsonify({
            "ok": False, "totp_required": True,
            "mfa_token": sa.mfa_challenge(username),
        }))
        resp.headers["Cache-Control"] = "no-store"
        return resp
    return _login_success(username, ip, "login")


def _login_success(username: str, ip: str, audit_action: str):
    user = sa.get_user(username)
    if not user or user["disabled"]:
        return jsonify({"error": "unauthorized"}), 401
    token = sa.session_create(subject=username)
    claims = sa.session_claims(token)
    if not claims:
        return jsonify({"error": "unauthorized"}), 401
    sa.session_register(claims["jti"], username, claims["exp"], ip,
                        request.headers.get("User-Agent", ""))
    sa.record_login(username)
    sa.audit(username, audit_action, f"ip={ip}")
    resp = make_response(jsonify({
        "ok": True, "csrf": sa.csrf_for(token),
        "user": {"username": username, "role": user["role"],
                 "totp_enabled": user["totp_enabled"]},
    }))
    _set_session_cookie(resp, token)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/v1/login/totp", methods=["POST"])
def api_login_totp():
    ip = _client_ip()
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "invalid request"}), 400
    challenge = body.get("mfa_token")
    code = body.get("code")
    if not isinstance(challenge, str) or not isinstance(code, (str, int)):
        return jsonify({"error": "invalid request"}), 400
    username = sa.mfa_verify(challenge)
    if not username:
        return jsonify({"error": "login challenge expired; sign in again"}), 401
    allowed, retry = sa.login_attempts(ip, username)
    if not allowed:
        resp = jsonify({"error": "too many attempts", "retry_after": retry})
        resp.headers["Retry-After"] = str(retry)
        return resp, 429
    user = sa.get_user(username)
    if not user or user["disabled"]:
        return jsonify({"error": "invalid credentials"}), 401
    if not user["totp_enabled"]:
        return jsonify({"error": "two-factor is not enabled"}), 400
    if not sa.verify_second_factor(username, str(code)):
        sa.login_fail(ip, username)
        sa.audit(username, "login.totp_failed", f"ip={ip}")
        return jsonify({"error": "invalid authenticator or recovery code"}), 401
    sa.login_reset(ip, username)
    return _login_success(username, ip, "login.totp")


@app.route("/api/v1/logout", methods=["POST"])
def api_logout():
    token = request.cookies.get(SESSION_COOKIE, "")
    claims = sa.session_claims(token)
    if claims:
        sa.revoke_session(token)  # server-side: a copied cookie stops working
        sa.audit(claims.get("sub", "admin"), "logout", "")
    resp = make_response(jsonify({"ok": True}))
    resp.delete_cookie(SESSION_COOKIE, path="/")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/v1/me", methods=["GET"])
def api_me():
    claims, err = _session_api()
    if err:
        return err
    user = sa.get_user(claims["sub"])
    if not user:
        return jsonify({"error": "unauthorized"}), 401
    return jsonify({
        "user": user,
        "session": {"jti": claims.get("jti"), "iat": claims.get("iat"),
                    "exp": claims.get("exp")},
    })


@app.route("/api/v1/me/password", methods=["POST"])
def api_me_password():
    claims, err = _session_api()
    if err:
        return err
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "invalid request"}), 400
    current = body.get("current_password")
    new = body.get("new_password")
    if not isinstance(current, str) or not isinstance(new, str):
        return jsonify({"error": "invalid request"}), 400
    user = sa.authenticate(claims["sub"], current)
    if not user or user["disabled"]:
        return jsonify({"error": "current password is incorrect"}), 403
    try:
        sa.set_password(claims["sub"], new, actor=claims["sub"], revoke_sessions=True)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    # all old sessions (including this one) were revoked; issue a fresh session
    return _login_success(claims["sub"], _client_ip(), "password.change")


@app.route("/api/v1/me/sessions", methods=["GET"])
def api_me_sessions():
    claims, err = _session_api()
    if err:
        return err
    sessions = sa.list_sessions(claims["sub"])
    for s in sessions:
        s["current"] = s["jti"] == claims.get("jti")
    return jsonify({"sessions": sessions})


@app.route("/api/v1/me/sessions/<string:jti>/revoke", methods=["POST"])
def api_me_session_revoke(jti):
    claims, err = _session_api()
    if err:
        return err
    if jti == claims.get("jti"):
        return jsonify({"error": "use logout for the current session"}), 400
    own = {s["jti"] for s in sa.list_sessions(claims["sub"])}
    if jti not in own:
        return jsonify({"error": "session not found"}), 404
    ok = sa.revoke_session_by_jti(jti, actor=claims["sub"])
    return jsonify({"ok": ok})


@app.route("/api/v1/me/totp/setup", methods=["POST"])
def api_me_totp_setup():
    claims, err = _session_api()
    if err:
        return err
    try:
        out = sa.totp_setup(claims["sub"])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    sa.audit(claims["sub"], "totp.setup", claims["sub"])
    return jsonify(out)


@app.route("/api/v1/me/totp/enable", methods=["POST"])
def api_me_totp_enable():
    claims, err = _session_api()
    if err:
        return err
    body = request.get_json(silent=True)
    code = body.get("code") if isinstance(body, dict) else None
    if not isinstance(code, (str, int)):
        return jsonify({"error": "code is required"}), 400
    try:
        recovery_codes = sa.totp_enable(claims["sub"], str(code))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True, "recovery_codes": recovery_codes,
                    "totp_enabled": True})


@app.route("/api/v1/me/totp/disable", methods=["POST"])
def api_me_totp_disable():
    claims, err = _session_api()
    if err:
        return err
    body = request.get_json(silent=True)
    password = body.get("password") if isinstance(body, dict) else None
    if not isinstance(password, str):
        return jsonify({"error": "password is required"}), 400
    user = sa.authenticate(claims["sub"], password)
    if not user or user["disabled"]:
        return jsonify({"error": "password is incorrect"}), 403
    sa.totp_disable(claims["sub"], actor=claims["sub"])
    return jsonify({"ok": True, "totp_enabled": False})


@app.route("/api/v1/users", methods=["GET", "POST"])
def api_users():
    claims, err = _session_api("admin")
    if err:
        return err
    if request.method == "GET":
        return jsonify({"users": sa.list_users()})
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "invalid request"}), 400
    username = body.get("username", "")
    password = body.get("password", "")
    role = body.get("role", "viewer")
    if not all(isinstance(v, str) for v in (username, password, role)):
        return jsonify({"error": "invalid request"}), 400
    try:
        user = sa.create_user(username.strip(), password, role, actor=claims["sub"])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True, "user": user}), 201


def _target_user(username: str):
    user = sa.get_user(username)
    if not user:
        return None, (jsonify({"error": "user not found"}), 404)
    return user, None


@app.route("/api/v1/users/<string:username>/role", methods=["POST"])
def api_user_role(username):
    claims, err = _session_api("admin")
    if err:
        return err
    body = request.get_json(silent=True)
    role = body.get("role") if isinstance(body, dict) else None
    if not isinstance(role, str):
        return jsonify({"error": "role is required"}), 400
    _, err = _target_user(username)
    if err:
        return err
    try:
        sa.set_role(username, role, actor=claims["sub"])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True, "user": sa.get_user(username)})


@app.route("/api/v1/users/<string:username>/password", methods=["POST"])
def api_user_password(username):
    claims, err = _session_api("admin")
    if err:
        return err
    body = request.get_json(silent=True)
    password = body.get("password") if isinstance(body, dict) else None
    if not isinstance(password, str):
        return jsonify({"error": "password is required"}), 400
    _, err = _target_user(username)
    if err:
        return err
    try:
        sa.set_password(username, password, actor=claims["sub"], revoke_sessions=True)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True})


@app.route("/api/v1/users/<string:username>/disable", methods=["POST"])
def api_user_disable(username):
    claims, err = _session_api("admin")
    if err:
        return err
    if username == claims["sub"]:
        return jsonify({"error": "cannot disable your own account"}), 400
    _, err = _target_user(username)
    if err:
        return err
    try:
        sa.set_disabled(username, True, actor=claims["sub"])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True})


@app.route("/api/v1/users/<string:username>/enable", methods=["POST"])
def api_user_enable(username):
    claims, err = _session_api("admin")
    if err:
        return err
    _, err = _target_user(username)
    if err:
        return err
    try:
        sa.set_disabled(username, False, actor=claims["sub"])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True})


@app.route("/api/v1/users/<string:username>", methods=["DELETE"])
def api_user_delete(username):
    claims, err = _session_api("admin")
    if err:
        return err
    if username == claims["sub"]:
        return jsonify({"error": "cannot delete your own account"}), 400
    _, err = _target_user(username)
    if err:
        return err
    try:
        sa.delete_user(username, actor=claims["sub"])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True})


@app.route("/api/v1/users/<string:username>/totp/reset", methods=["POST"])
def api_user_totp_reset(username):
    claims, err = _session_api("admin")
    if err:
        return err
    _, err = _target_user(username)
    if err:
        return err
    sa.totp_disable(username, actor=claims["sub"])
    sa.audit(claims["sub"], "totp.reset", username)
    return jsonify({"ok": True})


@app.route("/api/v1/users/<string:username>/sessions/revoke", methods=["POST"])
def api_user_sessions_revoke(username):
    claims, err = _session_api("admin")
    if err:
        return err
    _, err = _target_user(username)
    if err:
        return err
    count = sa.revoke_user_sessions(username, actor=claims["sub"])
    return jsonify({"ok": True, "revoked": count})


@app.route("/api/v1/sessions", methods=["GET"])
def api_sessions():
    claims, err = _session_api("admin")
    if err:
        return err
    sessions = sa.list_sessions()
    for s in sessions:
        s["current"] = s["jti"] == claims.get("jti")
    return jsonify({"sessions": sessions})


@app.route("/api/v1/sessions/<string:jti>/revoke", methods=["POST"])
def api_session_revoke(jti):
    claims, err = _session_api("admin")
    if err:
        return err
    if jti == claims.get("jti"):
        return jsonify({"error": "use logout for the current session"}), 400
    ok = sa.revoke_session_by_jti(jti, actor=claims["sub"])
    return jsonify({"ok": ok})


# Every script lives in a same-origin file (theme.js, main.js, login.js,
# dashboard.js, d3.v7.min.js), so script-src 'self' needs no 'unsafe-inline'
# or 'unsafe-eval'. Inline style attributes remain (style-src 'unsafe-inline').
CSP_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'self'"
)


@app.after_request
def _session_and_security_headers(resp):
    """Sliding expiry + baseline security headers.

    Headers apply to every response: they are harmless on JSON and the HTML
    pages are the ones that need them. The sliding-cookie logic still skips
    the login/logout replies (their cookie flags are set by the handler).
    """
    resp.headers.setdefault("Content-Security-Policy", CSP_POLICY)
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.path.startswith("/api/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    if request.path in ("/api/v1/login", "/api/v1/logout"):
        return resp
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    token = request.cookies.get(SESSION_COOKIE, "")
    if token:
        refreshed = sa.session_refresh(token)
        if refreshed and refreshed != token:
            _set_session_cookie(resp, refreshed)
    return resp


@app.route("/api/v1/system/update", methods=["GET", "POST"])
def api_system_update():
    """GET: update status + installed version. POST: start a staged update."""
    token = request.cookies.get(SESSION_COOKIE, "")

    if request.method == "GET":
        if not sa.session_verify(token):
            return jsonify({"error": "unauthorized"}), 401
        state = _update_status()
        return jsonify({**state, "installed": _installed_meta(), "ref": UPDATE_REF})

    if not (sa.session_verify(token) and
            sa.csrf_verify(token, request.headers.get("X-CSRF-Token", ""))):
        return jsonify({"error": "forbidden"}), 403

    state = _update_status()
    if state.get("state") in UPDATE_RUNNING_STATES:
        return jsonify({"error": "an update is already running", "state": state}), 409

    try:
        proc = subprocess.run(
            ["sudo", "-n", "systemctl", "start", "--no-block", UPDATE_SERVICE],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return jsonify({"error": "cannot start the updater", "detail": str(exc)[:300]}), 503
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[-300:]
        return jsonify({"error": "cannot start the updater", "detail": detail}), 503

    sa.audit("admin", "system.update", f"ref={UPDATE_REF}")
    return jsonify({"ok": True, "state": "starting"}), 202


@app.route("/api/v1/csrf", methods=["GET"])
def api_csrf():
    tok = request.cookies.get("sentinel_session", "")
    if not sa.session_verify(tok):
        return jsonify({"error": "unauthorized"}), 401
    return jsonify({"csrf": sa.csrf_for(tok)})


@app.route("/api/v1/mode", methods=["GET", "POST"])
def api_mode():
    if request.method == "GET":
        return jsonify({"mode": STATE.get_mode()})
    tok = request.cookies.get("sentinel_session", "")
    if not (sa.session_verify(tok) and sa.csrf_verify(tok, request.headers.get("X-CSRF-Token", ""))):
        return jsonify({"error": "forbidden"}), 403
    body = request.get_json(silent=True)
    mode = body.get("mode") if isinstance(body, dict) else None
    if mode not in ("learn", "enforce"):
        return jsonify({"error": "mode must be learn|enforce"}), 400
    STATE.set_mode(mode)
    sa.meta_set("mode", mode)  # persist across restarts
    sa.audit("admin", f"mode.{mode}", "")
    return jsonify({"mode": mode})


@app.route("/api/v1/allowlist", methods=["GET", "POST", "DELETE"])
def api_allowlist():
    tok = request.cookies.get("sentinel_session", "")
    if request.method == "GET":
        if not (sa.session_verify(tok) or _is_agent(request)):
            return jsonify({"error": "unauthorized"}), 401
        entries = sa.allowlist_all()
        blob = {"entries": entries, "generated_at": time.time()}
        return jsonify({**blob, "signature": sa.allowlist_sign(blob)})
    # mutations require admin session + CSRF
    if not (sa.session_verify(tok) and sa.csrf_verify(tok, request.headers.get("X-CSRF-Token", ""))):
        return jsonify({"error": "forbidden"}), 403
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "invalid JSON body"}), 400
    try:
        if request.method == "POST":
            sa.allowlist_add(body.get("tier", ""), body.get("value", ""),
                             body.get("label", ""), "admin")
            return jsonify({"ok": True})
        sa.allowlist_remove(body.get("tier", ""), body.get("value", ""), "admin")
        return jsonify({"ok": True})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


TELEMETRY_CMDLINE_MAX = 4096   # keep a full shell command line, not a whole file
TELEMETRY_NODE_ID_MAX = 128


def _coerce_telemetry_event(data: dict) -> dict:
    """Normalise the fields the hub relies on. Raises ValueError → HTTP 400.

    The agent is the only writer, but malformed input must never reach the
    lineage/SQLite code paths and surface as a 500.
    """
    for field in ("pid", "ppid"):
        if data.get(field) is None:
            continue
        try:
            data[field] = int(data[field])
        except (TypeError, ValueError):
            raise ValueError(f"{field} must be an integer")

    mitre = data.get("mitre")
    if mitre is not None:
        if not isinstance(mitre, list):
            raise ValueError("mitre must be a list of strings")
        data["mitre"] = [str(t) for t in mitre]

    cmdline = data.get("cmdline")
    if cmdline is not None:
        if not isinstance(cmdline, str):
            raise ValueError("cmdline must be a string")
        data["cmdline"] = cmdline[:TELEMETRY_CMDLINE_MAX]

    node_id = data.get("node_id")
    if node_id is not None:
        if not isinstance(node_id, str):
            raise ValueError("node_id must be a string")
        data["node_id"] = node_id[:TELEMETRY_NODE_ID_MAX]

    return data


@app.route("/api/v1/telemetry", methods=["GET", "POST"])
def telemetry():
    if request.method == "POST":
        # Require agent authentication for telemetry ingestion
        if not _is_agent(request):
            return jsonify({"error": "unauthorized"}), 401

        agent_key = request.headers.get("X-Sentinel-Key", "")
        payload = request.get_json(silent=True)
        if isinstance(payload, list):
            events = [e for e in payload if isinstance(e, dict)][:500]
            if not events:
                return jsonify({"error": "empty batch"}), 400
        elif isinstance(payload, dict):
            events = [payload]
        else:
            return jsonify({"error": "invalid JSON body"}), 400

        if not _check_telemetry_rate_limit(agent_key, len(events)):
            return jsonify({"error": "rate limited"}), 429

        # Validate/normalise every event before any state is touched: a
        # malformed field must answer 400, never reach lineage/SQLite as a 500.
        for data in events:
            try:
                _coerce_telemetry_event(data)
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400

        accepted = 0
        rows = []
        accepted_events = []
        for data in events:
            row = _ingest_event(data)
            if row is not None:
                rows.append(row)
                accepted_events.append(data)
                accepted += 1
        _persist_event_rows(rows)
        incidents.record_batch([(data, row[0])
                                for data, row in zip(accepted_events, rows)])
        if len(events) == 1:
            return jsonify({"status": "acknowledged",
                            "timestamp": events[0]["received_at"]}), 200
        return jsonify({"status": "acknowledged", "accepted": accepted}), 200

    return jsonify([_wire_event(e) for e in STATE.get_telemetry_logs()])


def _ingest_event(data: dict):
    """Apply one telemetry event: node/lineage bookkeeping, store, notify.
    Returns the SQLite row tuple for the caller to commit in one batch."""
    if not isinstance(data, dict):
        return None
    try:
        data["received_at"] = float(data.get("received_at", time.time()))
    except (TypeError, ValueError):
        data["received_at"] = time.time()

    # Geo-blocking check (use the printable IPv4/IPv6 form; the packed int is not
    # accepted by GeoIP readers).
    if data.get("type") == "NETWORK_THREAT" or data.get("daddr") or data.get("daddr_str"):
        daddr = data.get("daddr_str") or data.get("daddr")
        if daddr and is_blocked_country(str(daddr)):
            country = get_country(str(daddr))
            data["type"] = "GEO_BLOCK"
            data["action"] = "ALERT"   # geo policy is a triage tag, not enforced
            data["severity"] = "HIGH"
            data["rule_id"] = "GEO_BLOCK"
            data["rule_name"] = f"Blocked Country: {country}"
            data["country"] = country

    node_id = str(data.get("node_id") or request.remote_addr or "unknown")[:128]
    data["node_id"] = node_id
    STATE.update_connected_node(node_id, {
        "last_seen": time.time(),
        "ip": request.remote_addr,
        "status": "HEALTHY",
    })

    update_lineage_tree(data)
    seq = STATE.append_telemetry(data)

    row = (seq, data.get("received_at"), data.get("type"),
           data.get("severity"), data.get("rule_id"),
           json.dumps(data.get("mitre", [])), data.get("pid"),
           data.get("ppid"), str(data.get("lineage_id") or ""),
           data.get("comm"), data.get("binary") or data.get("filename"),
           data.get("cmdline"), data.get("user"), data.get("host"),
           1 if data.get("killed") else 0, data.get("action", "LOG"),
           json.dumps(data, default=str))
    send_telegram_alert(data)
    return row


def _persist_event_rows(rows) -> None:
    """Persist a whole ingested batch in one SQLite transaction (best-effort)."""
    if not rows:
        return
    try:
        with closing(sa.db()) as _c:
            _c.executemany(
                "INSERT INTO events(seq,ts,type,severity,rule_id,mitre,pid,ppid,"
                "lineage_id,comm,binary,cmdline,user,host,killed,action,raw) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                rows)
            _c.commit()
    except Exception as _e:
        print(f"[-] event persist failed: {_e}", flush=True)



@app.route("/api/v1/diagnostics", methods=["GET"])
def api_diagnostics():
    """Why is the feed empty? Read-only diagnosis; never mutates state."""
    token = request.cookies.get(SESSION_COOKIE, "")
    if not sa.session_verify(token):
        return jsonify({"error": "unauthorized"}), 401

    stats = STATE.get_stats()
    last = None
    for event in STATE.get_telemetry_logs(limit=200):
        ts = event.get("received_at") or event.get("ts")
        if ts:
            last = max(last or 0, float(ts))

    result = diag.diagnose(
        total_events=int(stats.get("total_events") or 0),
        telemetry_last_ts=last,
        db_path=os.environ.get("SENTINEL_DB_PATH"),
        env={
            "SENTINEL_AGENT_KEY": os.environ.get("SENTINEL_AGENT_KEY"),
            "SENTINEL_COLLECTOR_URL": os.environ.get("SENTINEL_COLLECTOR_URL"),
        },
    )
    return jsonify(result)


@app.route("/api/v1/stats", methods=["GET"])
def stats():
    data = STATE.get_stats()
    try:
        data["cve"] = cve_intel.summary()
    except Exception:
        data["cve"] = {"count": 0, "fetched_at": None}
    try:
        data["open_incidents"] = incidents.open_count()
    except Exception:
        data["open_incidents"] = 0
    return jsonify(data)


@app.route("/api/v1/cve", methods=["GET"])
def api_cve():
    """Local CVE intelligence (CISA KEV) search; advisory metadata only."""
    try:
        q = request.args.get("q", "")
        limit = request.args.get("limit", "50")
        offset = request.args.get("offset", "0")
        return jsonify(cve_intel.search(q, limit=limit, offset=offset))
    except Exception as e:
        return jsonify({"error": str(e)[:200]}), 500


@app.route("/api/v1/cve/update", methods=["POST"])
def api_cve_update():
    """Admin-triggered CVE definitions refresh from the configured feed."""
    tok = request.cookies.get(SESSION_COOKIE, "")
    if not (sa.session_verify(tok) and sa.csrf_verify(tok, request.headers.get("X-CSRF-Token", ""))):
        return jsonify({"error": "forbidden"}), 403
    try:
        result = cve_intel.update_definitions(force=True)
    except cve_intel.CveUpdateError as e:
        return jsonify({"error": str(e)[:300]}), 502
    sa.audit("admin", "cve.update", f"count={result.get('count')}")
    return jsonify({"ok": True, **result})


@app.route("/api/v1/incidents", methods=["GET", "POST"])
def api_incidents():
    """List incident reports, or manually generate/refresh one for a lineage.

    Reports are created automatically for HIGH/CRITICAL detections and for
    kill/block actions; manual generation is for any lineage.
    """
    if request.method == "GET":
        claims, err = _session_api()
        if err:
            return err
        status = request.args.get("status")
        return jsonify({"incidents": incidents.list_incidents(
            limit=request.args.get("limit", 100), status=status)})
    claims, err = _session_api("admin", "operator")
    if err:
        return err
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "invalid request"}), 400
    lineage = body.get("lineage_id")
    title = body.get("title")
    if not isinstance(lineage, str) or not lineage.strip():
        return jsonify({"error": "lineage_id is required"}), 400
    try:
        incident = incidents.generate_report(
            lineage.strip(), title=title if isinstance(title, str) else None,
            actor=claims["sub"])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)[:200]}), 500
    return jsonify({"ok": True, "incident": incident}), 201


@app.route("/api/v1/incidents/<string:incident_id>", methods=["GET"])
def api_incident(incident_id):
    claims, err = _session_api()
    if err:
        return err
    incident = incidents.get_incident(incident_id)
    if not incident:
        return jsonify({"error": "incident not found"}), 404
    return jsonify({"incident": incident})


@app.route("/api/v1/incidents/<string:incident_id>/download", methods=["GET"])
def api_incident_download(incident_id):
    claims, err = _session_api()
    if err:
        return err
    incident = incidents.get_incident(incident_id)
    if not incident:
        return jsonify({"error": "incident not found"}), 404
    resp = make_response(incident.get("report_md") or "")
    resp.headers["Content-Type"] = "text/markdown; charset=utf-8"
    resp.headers["Content-Disposition"] = (
        f'attachment; filename="{incident_id}.md"')
    return resp


@app.route("/api/v1/incidents/<string:incident_id>/regenerate", methods=["POST"])
def api_incident_regenerate(incident_id):
    claims, err = _session_api("admin", "operator")
    if err:
        return err
    incident = incidents.regenerate(incident_id, actor=claims["sub"])
    if not incident:
        return jsonify({"error": "incident not found"}), 404
    return jsonify({"ok": True, "incident": incident})


@app.route("/api/v1/incidents/<string:incident_id>/status", methods=["POST"])
def api_incident_status(incident_id):
    claims, err = _session_api("admin", "operator")
    if err:
        return err
    body = request.get_json(silent=True)
    status = body.get("status") if isinstance(body, dict) else None
    if not isinstance(status, str):
        return jsonify({"error": "status is required"}), 400
    try:
        incident = incidents.set_status(incident_id, status, actor=claims["sub"])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if not incident:
        return jsonify({"error": "incident not found"}), 404
    return jsonify({"ok": True, "incident": incident})


def _wire_tree(tree, lineage_id):
    """Lineage tree copy with all dict keys stringified (Flask jsonify requires
    string keys at every depth; nodes are keyed by pid)."""
    t = dict(tree)
    t["lineage_id"] = f"0x{lineage_id:016X}"
    t["nodes"] = {str(pid): node for pid, node in (t.get("nodes") or {}).items()}
    return t

@app.route("/api/v1/lineage", methods=["GET"])
def get_lineages():
    """Get all lineage trees. IDs emitted as 0x-hex strings — 64-bit ints
    lose precision in JS Numbers (>2^53)."""
    return jsonify({f"0x{k:016X}": _wire_tree(v, k) for k, v in STATE.get_lineage_trees().items()})

def _admin_blocked() -> set:
    """Lineages an operator blocked from the dashboard (persisted, survives restarts)."""
    try:
        return {int(x, 16) for x in json.loads(sa.meta_get("admin_blocked", "[]"))}
    except (ValueError, TypeError):
        return set()


def _admin_block_add(lineage_id: int) -> None:
    ids = _admin_blocked()
    ids.add(lineage_id)
    sa.meta_set("admin_blocked", json.dumps(sorted(f"0x{x:016X}" for x in ids)))
    _admin_unblock_remove(lineage_id)


def _admin_block_remove(lineage_id: int) -> None:
    ids = _admin_blocked()
    if lineage_id in ids:
        ids.discard(lineage_id)
        sa.meta_set("admin_blocked", json.dumps(sorted(f"0x{x:016X}" for x in ids)))


def _admin_unblocked() -> set:
    """Lineages an operator explicitly unblocked; agents poll these as commands."""
    try:
        return {int(x, 16) for x in json.loads(sa.meta_get("admin_unblocked", "[]"))}
    except (ValueError, TypeError):
        return set()


def _admin_unblock_add(lineage_id: int) -> None:
    ids = _admin_unblocked()
    ids.add(lineage_id)
    sa.meta_set("admin_unblocked", json.dumps(sorted(f"0x{x:016X}" for x in ids)))


def _admin_unblock_remove(lineage_id: int) -> None:
    ids = _admin_unblocked()
    if lineage_id in ids:
        ids.discard(lineage_id)
        sa.meta_set("admin_unblocked", json.dumps(sorted(f"0x{x:016X}" for x in ids)))


def _parse_lineage_id(lid):
    """Accept 0x-hex, bare hex, or decimal lineage ids.
    Pure-digit strings parse as DECIMAL (a 9+ digit decimal is not valid hex
    shorthand); 0x-prefixed strings parse as hex; anything else tries hex then
    decimal."""
    return _norm_lineage_id(lid)


def _lineage_subtree_ids(root_id: int) -> set:
    """root_id plus every registered descendant lineage (transitive)."""
    trees = STATE.get_lineage_trees()
    ids = {root_id}
    changed = True
    while changed:
        changed = False
        for lid, tree in trees.items():
            if lid not in ids and tree.get("parent_lineage_id") in ids:
                ids.add(lid)
                changed = True
    return ids


@app.route("/api/v1/lineage/<string:lid>", methods=["GET"])
def get_lineage(lid):
    """Get specific lineage tree"""
    lineage_id = _parse_lineage_id(lid)
    if lineage_id is None:
        return jsonify({"error": "invalid lineage id"}), 400
    tree = STATE.get_lineage_trees().get(lineage_id)
    if tree is not None:
        return jsonify(_wire_tree(tree, lineage_id))
    return jsonify({"error": "Lineage not found"}), 404

@app.route("/api/v1/lineage/<string:lid>/block", methods=["POST"])
def block_lineage(lid):
    """Block a lineage subtree - records intent for the agent to pick up."""
    tok = request.cookies.get("sentinel_session", "")
    if not (sa.session_verify(tok) and sa.csrf_verify(tok, request.headers.get("X-CSRF-Token", ""))):
        return jsonify({"error": "forbidden"}), 403

    lineage_id = _parse_lineage_id(lid)
    if lineage_id is None:
        return jsonify({"error": "invalid lineage id"}), 400

    ids = _lineage_subtree_ids(lineage_id)
    for cid in ids:
        STATE.add_blocked_lineage(cid)
        STATE.remove_trusted_lineage(cid)
        STATE.update_lineage_tree(cid, lambda t: t.update(blocked=True, trusted=False))
        _admin_unblock_remove(cid)
    _admin_block_add(lineage_id)
    _persist_lineage(force=True)
    sa.audit("admin", "lineage.block", f"{lineage_id:#x}")
    return jsonify({"status": "blocked", "lineage_id": f"0x{lineage_id:016X}"})


@app.route("/api/v1/lineage/<string:lid>/unblock", methods=["POST"])
def unblock_lineage(lid):
    """Lift an operator block - a false positive must always be reversible."""
    tok = request.cookies.get("sentinel_session", "")
    if not (sa.session_verify(tok) and sa.csrf_verify(tok, request.headers.get("X-CSRF-Token", ""))):
        return jsonify({"error": "forbidden"}), 403

    lineage_id = _parse_lineage_id(lid)
    if lineage_id is None:
        return jsonify({"error": "invalid lineage id"}), 400

    ids = _lineage_subtree_ids(lineage_id)
    was_blocked = bool(ids & STATE.get_blocked_lineages())
    for cid in ids:
        STATE.remove_blocked_lineage(cid)
        STATE.update_lineage_tree(cid, lambda t: t.__setitem__("blocked", False))
    _admin_block_remove(lineage_id)
    if was_blocked:
        _admin_unblock_add(lineage_id)
    _persist_lineage(force=True)
    sa.audit("admin", "lineage.unblock", f"{lineage_id:#x}")
    return jsonify({"status": "unblocked", "lineage_id": f"0x{lineage_id:016X}"})


@app.route("/api/v1/lineage/<string:lid>/trust", methods=["POST"])
def trust_lineage(lid):
    """Mark lineage as trusted"""
    tok = request.cookies.get("sentinel_session", "")
    if not (sa.session_verify(tok) and sa.csrf_verify(tok, request.headers.get("X-CSRF-Token", ""))):
        return jsonify({"error": "forbidden"}), 403

    lineage_id = _parse_lineage_id(lid)
    if lineage_id is None:
        return jsonify({"error": "invalid lineage id"}), 400

    ids = _lineage_subtree_ids(lineage_id)
    was_blocked = bool(ids & STATE.get_blocked_lineages())
    for cid in ids:
        STATE.remove_blocked_lineage(cid)
        STATE.add_trusted_lineage(cid)
        STATE.update_lineage_tree(cid, lambda t: t.update(trusted=True, blocked=False))
        _admin_unblock_remove(cid)
    _admin_block_remove(lineage_id)
    if was_blocked:
        _admin_unblock_add(lineage_id)
    _persist_lineage(force=True)
    sa.audit("admin", "lineage.trust", f"{lineage_id:#x}")
    return jsonify({"status": "trusted", "lineage_id": f"0x{lineage_id:016X}"})


@app.route("/api/v1/lineage/<string:lid>/untrust", methods=["POST"])
def untrust_lineage(lid):
    """Remove an operator trust; alerts resume on the next event."""
    tok = request.cookies.get("sentinel_session", "")
    if not (sa.session_verify(tok) and sa.csrf_verify(tok, request.headers.get("X-CSRF-Token", ""))):
        return jsonify({"error": "forbidden"}), 403

    lineage_id = _parse_lineage_id(lid)
    if lineage_id is None:
        return jsonify({"error": "invalid lineage id"}), 400

    ids = _lineage_subtree_ids(lineage_id)
    for cid in ids:
        STATE.remove_trusted_lineage(cid)
        STATE.update_lineage_tree(cid, lambda t: t.__setitem__("trusted", False))
    _persist_lineage(force=True)
    sa.audit("admin", "lineage.untrust", f"{lineage_id:#x}")
    return jsonify({"status": "untrusted", "lineage_id": f"0x{lineage_id:016X}"})


@app.route("/api/v1/rules", methods=["GET", "POST"])
def handle_rules():
    if request.method == "POST":
        tok = request.cookies.get("sentinel_session", "")
        if not (sa.session_verify(tok) and sa.csrf_verify(tok, request.headers.get("X-CSRF-Token", ""))):
            return jsonify({"error": "forbidden"}), 403
        new_rules = request.get_json(silent=True)
        try:
            save_rules(new_rules)
            sa.audit("admin", "rules.update", "")
            return jsonify({"status": "updated", "rules": new_rules}), 200
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            return jsonify({"error": str(e)}), 500
    return jsonify(load_rules())

@app.route("/api/v1/geo", methods=["GET", "POST"])
def handle_geo():
    if request.method == "POST":
        tok = request.cookies.get("sentinel_session", "")
        if not (sa.session_verify(tok) and sa.csrf_verify(tok, request.headers.get("X-CSRF-Token", ""))):
            return jsonify({"error": "forbidden"}), 403
        try:
            geo = save_geo_rules(request.get_json(silent=True))
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        sa.audit("admin", "geo.update", "")
        return jsonify({"status": "updated", "geo": geo}), 200
    return jsonify(load_geo_rules())

@app.route("/api/v1/agent/commands", methods=["GET"])
def agent_commands():
    """Signed directive the agent polls: mode, operator commands and the allowlist in one response.

    Shape (schema 1):
      {"schema": 1, "server_time": <epoch float>, "revision": "<16 hex>",
       "mode": "learn" | "enforce",
       "commands": [{"type": "block_lineage", "lineage_id": "0x...", "action": "kill"},
                    {"type": "unblock_lineage", "lineage_id": "0x..."},
                    {"type": "trust_lineage", "lineage_id": "0x..."}],
       "allowlist": [{"tier", "value", "label", "added_at", "added_by"}, ...],
       "signature": "<HMAC-SHA256 hex over the canonical JSON of every other field>"}

    The agent verifies the signature, rejects a server_time older than the last one it
    applied (replay), and only applies block commands while mode == "enforce".
    """
    if not _is_agent(request):
        return jsonify({"error": "unauthorized"}), 401

    commands = [{"type": "block_lineage", "lineage_id": f"0x{lid:016X}", "action": "kill"}
                for lid in sorted(_admin_blocked())]
    commands += [{"type": "unblock_lineage", "lineage_id": f"0x{lid:016X}"}
                 for lid in sorted(_admin_unblocked())]
    commands += [{"type": "trust_lineage", "lineage_id": f"0x{lid:016X}"}
                 for lid in sorted(STATE.get_trusted_lineages())]
    body = {
        "schema": 1,
        "server_time": time.time(),
        "mode": STATE.get_mode(),
        "commands": commands,
        "allowlist": sa.allowlist_all(),
    }
    state = {k: body[k] for k in ("mode", "commands", "allowlist")}
    body["revision"] = hashlib.sha256(
        json.dumps(state, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]
    return jsonify({**body, "signature": sa.allowlist_sign(body)})


@app.route("/api/v1/agent/ack", methods=["POST"])
def agent_ack():
    """One-shot unblock acknowledgement: drop delivered unblocks so they are
    never replayed on every poll (which would keep clearing later rule blocks)."""
    if not _is_agent(request):
        return jsonify({"error": "unauthorized"}), 401
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "invalid JSON body"}), 400
    acked = 0
    for raw in body.get("unblocked") or []:
        lid = _norm_lineage_id(raw)
        if lid is None:
            continue
        if lid in _admin_unblocked():
            _admin_unblock_remove(lid)
            acked += 1
    return jsonify({"ok": True, "acked": acked})


def _wire_event(evt):
    """Copy of an event with 64-bit ids emitted as 0x-hex strings (JS-safe)."""
    e = {k: v for k, v in evt.items() if not k.startswith("_")}
    if "_seq" in evt:
        e["seq"] = evt["_seq"]   # stable event id for client-side de-duplication
    lid = e.get("lineage_id")
    if isinstance(lid, int):
        e["lineage_id"] = f"0x{lid:016X}"
    plid = e.get("parent_lineage_id")
    if isinstance(plid, int):
        e["parent_lineage_id"] = f"0x{plid:016X}"
    return e

STREAM_KEEPALIVE_SECONDS = float(os.getenv("SENTINEL_STREAM_KEEPALIVE", "15"))
STREAM_MAX_BACKLOG = int(os.getenv("SENTINEL_STREAM_BACKLOG", "1000"))
STREAM_MAX_CLIENTS = int(os.getenv("SENTINEL_STREAM_MAX_CLIENTS", "4"))
_STREAM_SLOTS = threading.BoundedSemaphore(max(1, STREAM_MAX_CLIENTS))

@app.route("/api/v1/stream")
def event_stream():
    if not _STREAM_SLOTS.acquire(blocking=False):
        return jsonify({"error": "too many live console streams"}), 503

    def generate():
        last_seq = 0
        try:
            while True:
                # Deliver every event newer than last_seq (newest-first from backend).
                # Survives ring wrap: delivery keys off _seq, not length.
                fresh = STATE.get_telemetry_since(last_seq)
                if len(fresh) > STREAM_MAX_BACKLOG:
                    fresh = fresh[-STREAM_MAX_BACKLOG:]  # skip old backlog, keep newest
                for evt in fresh:  # oldest-first
                    last_seq = evt["_seq"]
                    yield f"data: {json.dumps(_wire_event(evt))}\n\n"
                if not STATE.wait_for_telemetry(last_seq, timeout=STREAM_KEEPALIVE_SECONDS):
                    yield ": keepalive\n\n"
        finally:
            _STREAM_SLOTS.release()
    resp = Response(generate(), mimetype="text/event-stream")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["X-Accel-Buffering"] = "no"
    return resp



# ─── Health Check Endpoint ───
@app.route("/health")
def health_check():
    """Health check endpoint for load balancers and monitoring.
    Unauthenticated minimal check for load balancers. Detailed info requires auth."""
    # Check if request has auth (agent key or session)
    has_auth = _is_agent(request) or _session_ok(request)
    
    # Minimal response for unauthenticated requests (load balancer probes)
    if not has_auth:
        return jsonify({"status": "ok"}), 200
    
    # Detailed response for authenticated requests
    checks = STATE.health_check()
    checks.setdefault("checks", {})

    # Check the actual state database (WAL SQLite), not just the JSON mirror.
    try:
        with closing(sa.db()) as c:
            c.execute("SELECT 1 FROM events LIMIT 1").fetchone()
        checks["checks"]["database"] = {"status": "ok", "writable": True}
    except Exception as e:
        checks["checks"]["database"] = {"status": "failed", "error": str(e)}
        checks["status"] = "degraded"

    # Check rules file
    try:
        load_rules()
        checks["checks"]["rules"] = {"status": "ok"}
    except Exception as e:
        checks["checks"]["rules"] = {"status": "failed", "error": str(e)}
        checks["status"] = "degraded"

    # Check GeoIP
    checks["checks"]["geoip"] = {"status": "ok" if GEOIP_READER else "unavailable"}

    status_code = 200 if checks["status"] == "healthy" else 503
    return jsonify(checks), status_code


# ─── Metrics Endpoint (Prometheus) ───
@app.route("/metrics")
def metrics():
    """Prometheus metrics endpoint - requires agent key or session"""
    if not _metrics_ok(request):
        return jsonify({"error": "unauthorized"}), 401
    st = STATE.get_stats()
    lin = st.get("lineage", {})
    logs = STATE.get_telemetry_logs()
    uptime = st.get("uptime_seconds", 0)
    lines = [
        f'sentinel_uptime_seconds {uptime}',
        f'sentinel_telemetry_events_total {st.get("total_events", len(logs))}',
        f'sentinel_lineage_trees_total {lin.get("total_lineages", 0)}',
        f'sentinel_lineage_trees_blocked {lin.get("blocked_lineages", 0)}',
        f'sentinel_lineage_trees_trusted {lin.get("trusted_lineages", 0)}',
        f'sentinel_connected_nodes_total {st.get("active_nodes", 0)}',
    ]

    event_types = defaultdict(int)
    severity_counts = defaultdict(int)
    for log in logs:
        event_types[log.get("type", "UNKNOWN")] += 1
        severity_counts[log.get("severity", "UNKNOWN")] += 1

    for event_type, count in event_types.items():
        label = str(event_type).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        lines.append(f'sentinel_events_type{{type="{label}"}} {count}')
    for severity, count in severity_counts.items():
        label = str(severity).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        lines.append(f'sentinel_events_severity{{severity="{label}"}} {count}')

    return Response("\n".join(lines), mimetype="text/plain")


# ─── Audit Log Endpoint (admin) ───
@app.route("/api/v1/audit", methods=["GET"])
def api_audit():
    """Return recent audit log entries. Admin only."""
    claims, err = _session_api("admin")
    if err:
        return err
    try:
        limit = int(request.args.get("limit", "100"))
    except ValueError:
        limit = 100
    limit = max(1, min(limit, 1000))
    try:
        offset = int(request.args.get("offset", "0"))
    except ValueError:
        offset = 0
    offset = max(0, offset)
    with closing(sa.db()) as c:
        total = c.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        rows = c.execute(
            "SELECT id, ts, actor, action, detail FROM audit "
            "ORDER BY id DESC LIMIT ? OFFSET ?",
            (limit, offset)).fetchall()
    entries = [
        {"id": r["id"], "ts": r["ts"], "actor": r["actor"],
         "action": r["action"], "detail": r["detail"]} for r in rows
    ]
    return jsonify({"audit": entries, "total": total, "limit": limit, "offset": offset})


# ─── Production serving ───
# State lives behind state.StateBackend:
#   • SENTINEL_REDIS_URL unset → in-memory state. Serve with EXACTLY ONE worker:
#       gunicorn -w 1 --threads 8 -b 0.0.0.0:5000 sentinel_hub_lineage:app
#   • SENTINEL_REDIS_URL set   → shared state. Scale workers freely:
#       gunicorn -w 4 --threads 8 -b 0.0.0.0:5000 sentinel_hub_lineage:app

_BOOTSTRAPPED = False


def _bootstrap_state() -> None:
    """Load persisted mode + lineage snapshot once. Runs under gunicorn too."""
    global _BOOTSTRAPPED
    if _BOOTSTRAPPED:
        return
    _BOOTSTRAPPED = True
    try:
        mode = sa.meta_get("mode")
    except Exception:
        mode = None
    if mode in ("learn", "enforce"):
        STATE.set_mode(mode)
    else:
        default_mode = os.getenv("SENTINEL_DEFAULT_MODE", "learn")
        STATE.set_mode(default_mode if default_mode in ("learn", "enforce") else "learn")
    try:
        load_lineage_db()
    except Exception as e:
        print(f"[-] lineage snapshot load failed: {e}", flush=True)
    try:
        for lid in _admin_blocked():
            STATE.add_blocked_lineage(lid)
            STATE.update_lineage_tree(lid, lambda t: t.__setitem__("blocked", True))
    except Exception as e:
        print(f"[-] operator block restore failed: {e}", flush=True)


def _save_on_exit() -> None:
    try:
        save_lineage_db()
    except Exception:
        pass


_bootstrap_state()
atexit.register(_save_on_exit)


if __name__ == "__main__":
    _port = int(os.getenv("SENTINEL_PORT", "5000"))
    _host = os.getenv("SENTINEL_BIND", "127.0.0.1")
    print(f"[*] Project SENTINEL Hub & SOC Web UI online at http://{_host}:{_port}...")
    if _host not in ("127.0.0.1", "::1", "localhost"):
        print("[!] Listening beyond localhost with the Flask dev server and no TLS. "
              "For production use gunicorn behind a TLS proxy (see comments above).")
    app.run(host=_host, port=_port)
