#!/usr/bin/env python3
"""
Project SENTINEL Agent - Signature-based process lineage tracking
Integrates with eBPF lineage module via libbpf loader for enterprise-grade process tree monitoring
"""

import os
import sys
import select
import signal
import json
import time
import re
import yaml
import hashlib
import hmac
import threading
import urllib.request
import subprocess
import queue
import socket
import struct
import functools
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
from types import SimpleNamespace

# ─── Configuration ───
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_DIR = os.path.dirname(_SCRIPT_DIR)

CONFIG_PATH = os.getenv("SENTINEL_CONFIG", os.path.join(_PROJECT_DIR, "config", "rules.yaml"))
GEO_RULES_FILE = os.getenv("SENTINEL_GEO_RULES", os.path.join(_PROJECT_DIR, "config", "geo_rules.json"))

def _default_agent_db() -> str:
    """Agent-owned state. Deliberately NOT the hub's SENTINEL_DB: the two write
    different schemas and used to clobber each other."""
    env = os.getenv("SENTINEL_AGENT_DB")
    if env:
        return env
    varlib = "/var/lib/sentinel/agent_state.json"
    d = os.path.dirname(varlib)
    if os.path.isdir(d) and os.access(d, os.W_OK):
        return varlib
    return os.path.join(_SCRIPT_DIR, "agent_state.json")

LINEAGE_DB_PATH = _default_agent_db()
TRUSTED_BINARIES_FILE = os.getenv("SENTINEL_TRUSTED", os.path.join(_PROJECT_DIR, "config", "trusted_binaries.json"))
EBPF_SOURCE_CORE = os.getenv("SENTINEL_EBPF_CORE", os.path.join(_PROJECT_DIR, "ebpf", "sentinel_lineage_core.bpf.c"))
EBPF_SOURCE_LEGACY = os.getenv("SENTINEL_EBPF", os.path.join(_PROJECT_DIR, "ebpf", "sentinel_lineage.bpf.c"))
LOADER_BINARY = os.getenv("SENTINEL_LOADER", os.path.join(_PROJECT_DIR, "build", "sentinel-loader"))

# Default to CO-RE (works everywhere with BTF)
EBPF_SOURCE = EBPF_SOURCE_CORE
COLLECTOR_URL = os.getenv("SENTINEL_COLLECTOR_URL", "http://127.0.0.1:5000/api/v1/telemetry")
AGENT_KEY = os.getenv("SENTINEL_AGENT_KEY", "")
NODE_ID = os.getenv("SENTINEL_NODE_ID", socket.gethostname())

# ─── Enforcement mode (learn = observe-only; hub is the source of truth) ───
# Fail safe: until a verified hub directive explicitly selects enforce, log only.
ENFORCEMENT_MODE = "learn"

# ─── Signed allowlist engine ───
ALLOWLIST_KEY_FILE = os.getenv("SENTINEL_ALLOWLIST_KEY_FILE",
                               os.path.join(_PROJECT_DIR, "config", "allowlist.key"))

def _allowlist_key() -> bytes:
    key = os.getenv("SENTINEL_ALLOWLIST_KEY", "")
    if key:
        return key.encode()
    try:
        with open(ALLOWLIST_KEY_FILE) as f:
            k = f.read().strip()
        if k:
            return k.encode()
    except OSError:
        pass
    return b""

def verify_allowlist_blob(blob: dict, signature: str) -> bool:
    body = json.dumps(blob, sort_keys=True, separators=(",", ":")).encode()
    return hmac.compare_digest(
        hmac.new(_allowlist_key(), body, hashlib.sha256).hexdigest(), signature or "")

# ─── Trusted-binary sync ───
# The kernel's is_trusted_binary() keys the trusted_binaries map on a hash of the
# PATH STRING (it never sees file contents). The old code inserted the first 8
# bytes of the file's SHA-256, so the two keys could never match and the kernel
# never marked anything trusted. We now mirror the kernel's path hash exactly and
# only pin a path once its content matches a pinned SHA-256 (trust-by-content at
# sync time; a small TOCTOU window remains between the check and the insert).
_KEY_MASK = (1 << 64) - 1
LINEAGE_ID_SEED = 0x9e3779b97f4a7c15
_PATH_HASH_CACHE_MAX = 8192

# Load the fast C implementation of path_key (falls back to pure Python if unavailable)
try:
    import ctypes
    _PATH_KEY_LIB = ctypes.CDLL(os.path.join(os.path.dirname(__file__), "path_key.so"))
    _PATH_KEY_LIB.path_key.argtypes = [ctypes.c_char_p]
    _PATH_KEY_LIB.path_key.restype = ctypes.c_uint64
    def path_key(path: str) -> bytes:
        return _PATH_KEY_LIB.path_key(path.encode("utf-8")).to_bytes(8, "little")
except Exception:
    # Pure Python fallback (matches kernel's signed-char arithmetic exactly)
    _KEY_MASK = (1 << 64) - 1
    def path_key(path: str) -> bytes:
        key = 0
        for b in path.encode("utf-8")[:256]:
            c = b - 256 if b > 127 else b
            term = (c + 0x9e3779b9 + (key << 6) + (key >> 2)) & ((1 << 64) - 1)
            key = (key ^ term) & ((1 << 64) - 1)
        return key.to_bytes(8, "little")


def _is_dangerous_regex(pattern: str) -> bool:
    """Detect regex patterns that can cause catastrophic backtracking.
    Returns True if the pattern contains dangerous constructs."""
    # Check for nested quantifiers: (a+)+, (a*)*, (a+)*, (a*)+, etc.
    # Also catch (a{1,})+ and similar
    import re as _re
    # Pattern for nested quantifiers: ( ... )+ or ( ... )* where ... contains + or *
    if _re.search(r'\([^)]*[\+\*\{][^)]*\)[\+\*\{]', pattern):
        return True
    # Check for overlapping alternation with quantifiers: (a|a)+, (a|b*)+
    if _re.search(r'\([^)]*\|[^)]*\)[\+\*\{]', pattern):
        return True
    # Check for consecutive quantifiers on same group: (a+)+, (a*)*
    if _re.search(r'\([^)]+\)[\+\*][\+\*]', pattern):
        return True
    return False


def lineage_hash(parent_id: int, path: str, uid: int, ts: int) -> int:
    """Mirror of the kernel's lineage_hash() (u64 wraparound, signed chars)."""
    h = (parent_id ^ LINEAGE_ID_SEED) & _KEY_MASK
    h ^= (uid + 0x9e3779b9 + (h << 6) + (h >> 2)) & _KEY_MASK
    h ^= (ts + 0x9e3779b9 + (h << 6) + (h >> 2)) & _KEY_MASK
    for b in path.encode("utf-8")[:256]:
        c = b - 256 if b > 127 else b
        h ^= (c + 0x9e3779b9 + (h << 6) + (h >> 2)) & _KEY_MASK
    return h


_path_hashes: Dict[str, tuple] = {}      # path -> (sha256, mtime_ns, size)
_applied_trusted_paths: Set[str] = set()  # paths currently in the kernel map
_config_hashes: Set[str] = set()          # pins from config/trusted_binaries.json
_allowlist_hashes: Set[str] = set()       # pins from the hub's signed allowlist


def _recompute_trusted():
    global trusted_hashes
    trusted_hashes = _config_hashes | _allowlist_hashes


def _insert_trusted_path(path: str) -> bool:
    if path in _applied_trusted_paths:
        return False
    if DRY_RUN:
        print(f"[dry-run] would trust binary path {path}")
        return False
    try:
        loader.trust(path_key(path))
        _applied_trusted_paths.add(path)
        return True
    except Exception as e:
        print(f"[-] trusted-map insert failed for {path}: {e}")
        return False


def _remove_trusted_path(path: str) -> bool:
    _applied_trusted_paths.discard(path)
    if DRY_RUN:
        return False
    try:
        loader.untrust(path_key(path))
        return True
    except Exception:
        return False


def _record_path_hash(path: str) -> str:
    """SHA-256 of a binary, cached on (mtime_ns, size) so we do not re-read the
    whole file on every exec (the old code did, inside the ring-buffer callback)."""
    try:
        st = os.stat(path)
    except OSError:
        return ""
    cached = _path_hashes.get(path)
    if cached and cached[1] == st.st_mtime_ns and cached[2] == st.st_size:
        return cached[0]
    h = hash_binary(path)
    if len(_path_hashes) >= _PATH_HASH_CACHE_MAX:
        _path_hashes.clear()                    # cheap bound; refilled on demand
    _path_hashes[path] = (h, st.st_mtime_ns, st.st_size)
    return h


def _sync_trusted_paths():
    """Reconcile the kernel trusted map with the current pinned-hash set."""
    if DRY_RUN:
        print("[dry-run] skipping kernel trusted-map synchronization")
        return
    for path, (h, _m, _z) in list(_path_hashes.items()):
        if not h:
            continue
        if h in trusted_hashes:
            _insert_trusted_path(path)
        else:
            _remove_trusted_path(path)


def _seed_self_trusted():
    """Add the running agent to the kernel's protected-pid map. The task_kill
    LSM hook then refuses signals from other processes (PID 1 may still stop
    the service), without making every process of a trusted binary unkillable."""
    if DRY_RUN:
        print(f"[dry-run] would protect agent pid {os.getpid()} in the kernel")
        return
    try:
        loader.protect(os.getpid())
        print(f"[*] kernel protection: agent pid {os.getpid()} shielded by task_kill LSM")
    except Exception as e:
        print(f"[-] kernel protection failed for agent pid: {e}")


def _apply_hash_allowlist(hashes: set):
    """Adopt the hub's signed hash pins (adds + revocations) and resync paths."""
    global _allowlist_hashes
    _allowlist_hashes = set(hashes)
    _recompute_trusted()
    _sync_trusted_paths()


SYNC_INTERVAL = int(os.getenv("SENTINEL_SYNC_INTERVAL", "5"))
_last_sync_time = 0.0
_pending_unblock_acks: Set[int] = set()


def _apply_kernel_blocks():
    """Push every persisted/known blocked lineage into the kernel map."""
    if DRY_RUN:
        print("[dry-run] skipping kernel blocked-lineage restoration")
        return
    for lid in sorted(blocked_lineages):
        try:
            loader.block(lid)
        except Exception as e:
            print(f"[-] Failed to apply blocked lineage {lid:#x}: {e}")


def _clear_kernel_blocks():
    """Remove every known block from the kernel map (learn mode = no enforcement)."""
    if DRY_RUN:
        print("[dry-run] skipping kernel blocked-lineage clear")
        return
    for lid in sorted(blocked_lineages):
        try:
            loader.unblock(lid)
        except Exception as e:
            print(f"[-] Failed to clear blocked lineage {lid:#x}: {e}")


def _set_enforcement_mode(mode: str):
    """Change mode and make the kernel blocked map match it immediately.

    Learn mode must never enforce: existing kernel blocks are lifted (the
    userspace intent is kept, so enforce re-applies it). Entering enforce
    re-applies persisted blocks before normal directive commands run.
    """
    global ENFORCEMENT_MODE
    if mode not in ("learn", "enforce") or mode == ENFORCEMENT_MODE:
        return
    ENFORCEMENT_MODE = mode
    if mode == "learn":
        _clear_kernel_blocks()
        print("[*] enforcement mode → learn (kernel blocks cleared; intent kept)", flush=True)
    else:
        _apply_kernel_blocks()
        print("[*] enforcement mode → enforce (persisted blocks applied)", flush=True)


def apply_directive(payload: dict) -> bool:
    """Verify and apply one signed hub directive (GET /api/v1/agent/commands).

    Order matters: signature first, then schema, then replay check, and only then
    anything that changes agent state. Returns True when the directive was applied.
    """
    global ENFORCEMENT_MODE, _last_sync_time
    sig = payload.get("signature", "")
    body = {k: v for k, v in payload.items() if k != "signature"}
    if not _allowlist_key() or not sig or not verify_allowlist_blob(body, sig):
        print("[-] hub directive signature INVALID — ignoring", flush=True)
        return False
    if body.get("schema") != 1:
        print(f"[-] hub directive schema {body.get('schema')!r} unsupported — ignoring", flush=True)
        return False
    try:
        server_time = float(body.get("server_time", 0))
    except (TypeError, ValueError):
        return False
    if server_time <= _last_sync_time:
        print("[-] hub directive is older than the last applied one (replay?) — ignoring", flush=True)
        return False
    _last_sync_time = server_time

    mode = body.get("mode")
    if mode in ("learn", "enforce"):
        _set_enforcement_mode(mode)

    _apply_hash_allowlist({e["value"] for e in body.get("allowlist", [])
                           if e.get("tier") == "hash" and len(e.get("value", "")) == 64})

    new_trusted: Set[int] = set()
    for cmd in body.get("commands", []):
        if not isinstance(cmd, dict):
            continue
        ctype = cmd.get("type")
        try:
            lid = int(cmd["lineage_id"], 16)
        except (KeyError, ValueError, TypeError):
            continue
        if ctype == "trust_lineage":
            new_trusted.add(lid)
        elif ctype == "unblock_lineage":
            # Unblock is a relaxation: apply it in either mode.
            unblock_lineage(lid)
            _pending_unblock_acks.add(lid)
        elif (ctype == "block_lineage" and cmd.get("action") == "kill"
              and ENFORCEMENT_MODE == "enforce"):
            if lid not in blocked_lineages:
                block_lineage(lid, Rule(id=0, name="Operator block (hub)", pattern=""))
    # The hub sends the full trusted set, so reconciliation also applies untrust.
    trusted_lineages.clear()
    trusted_lineages.update(new_trusted)
    return True


def _sync_poller():
    """Poll the hub's signed directive every SYNC_INTERVAL seconds."""
    base = COLLECTOR_URL.rsplit("/api/", 1)[0]
    while True:
        try:
            req = urllib.request.Request(f"{base}/api/v1/agent/commands", method="GET")
            if AGENT_KEY:
                req.add_header("X-Sentinel-Key", AGENT_KEY)
            with urllib.request.urlopen(req, timeout=5) as r:
                apply_directive(json.loads(r.read()))
            if _pending_unblock_acks:
                ids = sorted(_pending_unblock_acks)
                payload = json.dumps(
                    {"unblocked": [f"0x{x:016X}" for x in ids]}).encode("utf-8")
                ack_headers = {"Content-Type": "application/json"}
                if AGENT_KEY:
                    ack_headers["X-Sentinel-Key"] = AGENT_KEY
                ack_req = urllib.request.Request(
                    f"{base}/api/v1/agent/ack", data=payload,
                    headers=ack_headers, method="POST")
                with urllib.request.urlopen(ack_req, timeout=5) as r:
                    json.loads(r.read())
                _pending_unblock_acks.difference_update(ids)
        except Exception as e:
            print(f"[-] hub sync failed: {e}")
        time.sleep(SYNC_INTERVAL)


BLOCKED_COUNTRIES = ["CN", "RU", "KP", "IR"]

# ─── Data Structures ───
@dataclass
class LineageEntry:
    lineage_id: int
    parent_lineage_id: int
    pid: int
    ppid: int
    uid: int
    gid: int
    ns_pid: int
    comm: str
    binary_path: str
    cmdline: str
    exec_timestamp: float
    flags: int
    rule_matched: int = 0
    children: List[int] = field(default_factory=list)
    exited: bool = False
    alerts: List[dict] = field(default_factory=list)
    start_time: int = 0  # process start time from /proc/<pid>/stat (field 22) for PID reuse detection
    exit_time: float = 0.0  # when the process was observed exited (for eviction logic)

@dataclass
class Rule:
    id: int
    name: str
    pattern: str
    binary_pattern: str = ""
    action: str = "ALERT"
    severity: str = "MEDIUM"
    lineage_id: int = 0
    flags: int = 0
    uid_min: int = 0
    uid_max: int = 0
    mitre: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    compiled_pattern: Optional[re.Pattern] = None
    compiled_binary: Optional[re.Pattern] = None
    disabled: bool = False

# ─── Global State ───
lineage_tree: Dict[int, LineageEntry] = {}  # pid -> entry
lineage_by_id: Dict[int, LineageEntry] = {}  # lineage_id -> root entry
rules: List[Rule] = []
trusted_hashes: Set[str] = set()
blocked_lineages: Set[int] = set()
_blocked_roots: Dict[int, Set[int]] = {}
trusted_lineages: Set[int] = set()
geo_rules: Dict = {"ALLOW": [], "BLOCK": []}
telemetry_buffer: deque = deque(maxlen=10000)
stats = {
    "exec_events": 0,
    "conn_events": 0,
    "file_events": 0,
    "alerts": 0,
    "killed": 0,
    "blocked_lineages": 0,
    "start_time": time.time()
}
stats_lock = threading.Lock()
loader = None
running = True

# ─── Safety net: processes the agent must never kill, and dry-run mode ───
# A bad rule on a laptop must not be able to lock the operator out.
DRY_RUN = os.getenv("SENTINEL_DRY_RUN", "0") == "1" or "--dry-run" in sys.argv
PROTECTED_COMMS = {c.strip() for c in os.getenv(
    "SENTINEL_PROTECTED_COMMS", "systemd,init,sshd").split(",") if c.strip()}
PROTECTED_PIDS = {1, os.getpid(), os.getppid()}


def is_protected(pid: int, entry=None) -> bool:
    """True for PID 1, the agent, its parent shell, and protected comms."""
    if pid <= 1 or pid in PROTECTED_PIDS:
        return True
    return entry is not None and entry.comm in PROTECTED_COMMS


# Package managers spawn helpers (gpg, tar, curl, hooks) that look like attacks
# out of context. Anything below one of these binaries is never killed or
# blocked: it is logged instead. Matched by exact binary path, not comm, so a
# renamed process cannot claim protection without write access to /usr/bin.
PROTECTED_TREES = {p.strip() for p in os.getenv(
    "SENTINEL_PROTECTED_TREES",
    "/usr/bin/pacman,/usr/bin/pacman-key,/usr/bin/makepkg,/usr/bin/yay,"
    "/usr/bin/paru,/usr/bin/apt,/usr/bin/apt-get,/usr/bin/dpkg,"
    "/usr/bin/dnf,/usr/bin/rpm,/usr/bin/zypper").split(",") if p.strip()}

# /bin and /sbin are symlinks to /usr/bin on merged-usr systems, and a process
# can be exec'd through either spelling (or with ".." inside the path).
_USR_ALIASES = (("/bin/", "/usr/bin/"), ("/sbin/", "/usr/bin/"))


def _protected_binary(path: str) -> bool:
    """True if `path` names a package manager (exact path, no comm guessing).

    Paths are normalised (realpath + merged-usr /bin,/sbin aliases) so that
    `/bin/apt-get` and `/usr/bin/../bin/pacman` are recognised, while a renamed
    binary in /tmp is not.
    """
    if not path:
        return False
    if path in PROTECTED_TREES:
        return True
    try:
        real = os.path.realpath(path)
    except OSError:
        return False
    if real in PROTECTED_TREES:
        return True
    for alias, target in _USR_ALIASES:
        if real.startswith(alias) and target + real[len(alias):] in PROTECTED_TREES:
            return True
        if real.startswith(target) and alias + real[len(target):] in PROTECTED_TREES:
            return True
    return False


def _proc_exe(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""


def _proc_ppid(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/stat") as f:
            return int(f.read().rsplit(")", 1)[1].split()[1])
    except (OSError, IndexError, ValueError):
        return 0


def _in_protected_tree(entry) -> bool:
    """True if the entry or any ancestor is a protected package manager.

    Walks the live lineage tree first, then falls back to /proc: after an agent
    restart (or a dropped fork/exec event) the ancestor entry is missing, and a
    package-manager descendant must still never be enforced.
    """
    seen, cur, hops = set(), entry, 0
    while cur is not None and hops < 64:
        pid = getattr(cur, "pid", 0) or 0
        if pid in seen:
            break
        seen.add(pid)
        if _protected_binary(getattr(cur, "binary_path", "")):
            return True
        cur = lineage_tree.get(getattr(cur, "ppid", 0) or 0)
        hops += 1

    # Incomplete lineage tree: walk the real process ancestry instead.
    pid, seen_live, hops = getattr(entry, "pid", 0) or 0, set(), 0
    while pid and pid not in seen_live and hops < 64:
        seen_live.add(pid)
        if _protected_binary(_proc_exe(pid)):
            return True
        pid = _proc_ppid(pid)
        hops += 1
    return False


_QUOTED = r'(?:"[^"]*"|\'[^\']*\'|\S+)'

_SECRET_RES = [
    # --password=hunter2 / --pass hunter2 / --token=... (quoted values too)
    (re.compile(r"(?i)(--?(?:password|passwd|pass|token|secret|secret[-_]?key|api[-_]?key|auth)[= ]+)" + _QUOTED), r"\1[REDACTED]"),
    # Authorization: Bearer <tok> (before the generic key=value rule)
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic|token)\s+)" + _QUOTED), r"\1[REDACTED]"),
    # scheme://user:pass@host
    (re.compile(r"(://[^/\s:@]+:)[^@\s/]+@"), r"\1[REDACTED]@"),
    # curl -u user:pass / --user user:pass (attached -uuser:pass too)
    (re.compile(r"(?i)((?:^|\s)(?:-u|--user)(?:[= ]*)[^\s:]+:)" + _QUOTED), r"\1[REDACTED]"),
    # -phunter2 (mysql/docker) but keep -p 2222 / -p tcp / -p 8080:80
    (re.compile(r"(?i)((?:^|\s)-p(?:\s+)?)(?!(?:tcp|udp|icmp|icmpv6|sctp|\d{1,5}(?::\d{1,5})?)(?:\s|$))" + _QUOTED), r"\1[REDACTED]"),
    # password=hunter2, X-Api-Key: ..., access_token=..., client_secret=...
    (re.compile(r"(?i)((?:^|[\s\"'\-,;_])(?:password|passwd|pass|token|secret|api[-_]?key|apikey|"
                r"access[-_]?key|client[-_]?secret|credential)[\w.-]*\s*[:=]\s*)" + _QUOTED), r"\1[REDACTED]"),
    # env-style SECRET=value (case-insensitive, any prefix/suffix)
    (re.compile(r"(?i)\b([A-Z0-9_]*(?:password|passwd|token|secret|api_?key|access_key)[A-Z0-9_]*=)" + _QUOTED), r"\1[REDACTED]"),
    # well-known key formats
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED]"),
]


def redact_cmdline(cmdline: str) -> str:
    """Mask credentials before a command line leaves the host (rules still
    match against the raw command line)."""
    for rx, rep in _SECRET_RES:
        cmdline = rx.sub(rep, cmdline)
    return cmdline


# ─── Kill reporting: append-only log + desktop notification ───
KILL_LOG = os.getenv("SENTINEL_KILL_LOG", "/var/lib/sentinel/kills.log")
NOTIFY_ENABLED = os.getenv("SENTINEL_NOTIFY", "1") == "1"
_NOTIFY_MIN_GAP = float(os.getenv("SENTINEL_NOTIFY_GAP", "3"))
_notify_last = 0.0
_notify_lock = threading.Lock()


def _log_kill(record: dict) -> None:
    """One JSON object per line; `sentinel-kills` reads this file."""
    try:
        with open(KILL_LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, separators=(",", ":")) + "\n")
    except OSError as e:
        print(f"[-] kill log write failed ({KILL_LOG}): {e}")


def _desktop_sessions() -> List[Tuple[int, int, str, str]]:
    """(uid, gid, home, bus_path) for every logged-in user with a session bus."""
    import glob, pwd
    out = []
    for bus in glob.glob("/run/user/*/bus"):
        try:
            uid = int(bus.split("/")[3])
            if uid == 0:
                continue
            pw = pwd.getpwuid(uid)
            out.append((uid, pw.pw_gid, pw.pw_dir, bus))
        except (ValueError, KeyError, IndexError):
            continue
    return out


def _notify_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _desktop_notify(title: str, body: str) -> int:
    """Show a critical notification to every desktop session. Returns how many
    sessions we delivered to. Never raises; never blocks the agent."""
    import shutil
    exe = shutil.which("notify-send")
    if not exe:
        return 0
    delivered = 0
    for uid, gid, home, bus in _desktop_sessions():
        try:
            r = subprocess.run(
                [exe, "--app-name=Sentinel", "--urgency=critical",
                 "--expire-time=15000", "--icon=dialog-warning", "--", title, body],
                user=uid, group=gid, extra_groups=[],
                env={"DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus}",
                     "XDG_RUNTIME_DIR": os.path.dirname(bus), "HOME": home,
                     "PATH": "/usr/bin:/bin"},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=3, check=False)
            if r.returncode == 0:
                delivered += 1
        except (OSError, subprocess.SubprocessError, ValueError):
            continue
    return delivered


def report_kill(pid: int, entry, rule, killed: int, children: int) -> None:
    """Record a real kill and tell the person at the keyboard."""
    global _notify_last
    cmd = redact_cmdline(entry.cmdline)
    _log_kill({
        "ts": time.time(), "pid": pid, "binary": entry.binary_path,
        "cmdline": cmd[:400], "lineage": f"{entry.lineage_id:#x}",
        "rule_id": rule.id, "rule": rule.name,
        "killed": killed, "children": children,
    })
    if not NOTIFY_ENABLED:
        return
    with _notify_lock:
        now = time.monotonic()
        if now - _notify_last < _NOTIFY_MIN_GAP:
            return
        _notify_last = now
    title = "Sentinel stopped a process"
    body = _notify_escape(f"{rule.name} (rule {rule.id})\n{os.path.basename(entry.binary_path) or entry.comm}"
                          f" · PID {pid}\n{cmd[:120]}")
    threading.Thread(target=_desktop_notify, args=(title, body), daemon=True).start()

# Eviction config
LINEAGE_TREE_MAX = int(os.environ.get("SENTINEL_LINEAGE_MAX", "100000"))
LINEAGE_BY_ID_MAX = int(os.environ.get("SENTINEL_LINEAGE_BY_ID_MAX", "200000"))
LINEAGE_EXIT_GRACE = 60  # seconds an exited entry stays resolvable for late events

# ─── Lineage Flag Constants ───
LF_ROOT = 1 << 0
LF_SUID = 1 << 1
LF_CONTAINER = 1 << 2
LF_SUSPICIOUS = 1 << 3
LF_KILLED = 1 << 4
LF_TRUSTED = 1 << 5
LF_ANONYMOUS = 1 << 6

# ─── Rule Flag Constants ───
RF_REGEX = 1 << 0
RF_CMDLINE = 1 << 1
RF_BINARY = 1 << 2
RF_LINEAGE = 1 << 3
RF_UID_RANGE = 1 << 4
RF_NETWORK = 1 << 5
RF_FILE_WRITE = 1 << 6

ACTION_MAP = {"LOG": 0, "ALERT": 1, "KILL": 2, "BLOCK": 3, "QUARANTINE": 4}
SEVERITY_MAP = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


# ─── KernelLoader Class ───
class KernelLoader:
    """Manages the sentinel-loader subprocess and dispatches events."""

    def __init__(self, object_path: str):
        self.object_path = object_path
        self.proc: Optional[subprocess.Popen] = None
        self.reader_thread: Optional[threading.Thread] = None
        self.command_queue: queue.Queue = queue.Queue()
        self._running = False

    def start(self) -> bool:
        """Start the loader process, wait for its first line, then start the reader thread."""
        if not os.path.exists(self.object_path):
            print(f"[-] eBPF object not found: {self.object_path}")
            return False
        if not os.path.exists(LOADER_BINARY):
            print(f"[-] Loader binary not found: {LOADER_BINARY}")
            return False

        try:
            self.proc = subprocess.Popen(
                [LOADER_BINARY, self.object_path],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,          # inherit: libbpf warnings reach the journal; an unread PIPE would fill and stall the loader
                text=True,
                bufsize=1,
            )
        except Exception as e:
            print(f"[-] Failed to start loader: {e}")
            return False

        # The first line (info or error) must be read here, before the reader thread exists.
        # Two threads reading one pipe race for it, and losing the race blocks start() forever.
        try:
            ready, _, _ = select.select([self.proc.stdout], [], [], 10)
            line = self.proc.stdout.readline() if ready else ""
        except Exception as e:
            print(f"[-] Failed to read loader info: {e}")
            line = ""
        if not line or not self._handle_info_line(line.strip()):
            print("[-] Loader did not report ready")
            self.stop()
            return False

        self._running = True
        self.reader_thread = threading.Thread(target=self._reader_loop, daemon=True)
        self.reader_thread.start()
        return True

    def alive(self) -> bool:
        return bool(self._running and self.proc and self.proc.poll() is None)

    def _handle_info_line(self, line: str) -> bool:
        """Parse the first loader line. True only for a well-formed info line."""
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            return False
        if data.get("t") == "info":
            print(f"[*] Loader ready: LSM={'enabled' if data.get('lsm') else 'disabled'}, programs={data.get('programs', 0)}")
            return True
        if data.get("t") == "error":
            print(f"[-] Loader error: {data.get('msg', 'unknown')}")
        return False

    def _reader_loop(self):
        """Read JSON lines from loader stdout and dispatch to handlers."""
        while self._running and self.proc and self.proc.poll() is None:
            try:
                line = self.proc.stdout.readline()
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                self._dispatch_event(line)
            except Exception as e:
                if self._running:
                    print(f"[-] Loader reader error: {e}")
        if self._running:
            print("[-] Loader process exited unexpectedly")
            self._running = False

    def _dispatch_event(self, line: str):
        """Parse a JSON event line and call the appropriate handler."""
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            return

        event_type = event.get("t")
        if event_type == "exec":
            handle_exec_event(event)
        elif event_type == "conn":
            handle_conn_event(event)
        elif event_type == "file":
            handle_file_event(event)
        elif event_type == "alert":
            handle_alert_event(event)
        elif event_type == "error":
            print(f"[-] Loader error: {event.get('msg', 'unknown')}")
        elif event_type == "ack":
            # Acknowledgment for a command - currently ignored
            pass

    def send_command(self, cmd: str):
        """Send a command to the loader via stdin."""
        if self.proc and self.proc.stdin:
            try:
                self.proc.stdin.write(cmd + "\n")
                self.proc.stdin.flush()
            except Exception as e:
                print(f"[-] Failed to send command to loader: {e}")

    def block(self, lineage_id: int):
        self.send_command(f"block 0x{lineage_id:016X}")

    def unblock(self, lineage_id: int):
        self.send_command(f"unblock 0x{lineage_id:016X}")

    def trust(self, key: bytes):
        # key is the 8-byte little-endian map key; the loader parses a u64 with strtoull(),
        # so send the numeric value, not the byte string (that would byte-swap the key).
        self.send_command(f"trust {int.from_bytes(key, 'little'):016x}")

    def untrust(self, key: bytes):
        self.send_command(f"untrust {int.from_bytes(key, 'little'):016x}")

    def protect(self, pid: int):
        self.send_command(f"protect {int(pid)}")

    def stop(self):
        """Stop the loader process."""
        self._running = False
        if self.proc:
            try:
                self.proc.stdin.write("quit\n")
                self.proc.stdin.flush()
                self.proc.stdin.close()          # EOF also makes the loader exit
            except Exception:
                pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.proc.kill()


# ─── Utility Functions ───
def hash_binary(path: str) -> str:
    """Generate SHA256 hash of binary for trust verification"""
    try:
        st = os.stat(path)
    except OSError:
        return ""
    return _hash_cached(path, st.st_ino, st.st_size, st.st_mtime_ns)


@functools.lru_cache(maxsize=4096)
def _hash_cached(path: str, ino: int, size: int, mtime_ns: int) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()

def load_trusted_binaries():
    """Load trusted binary hashes (and optionally paths) from config."""
    global _config_hashes
    trusted_file = TRUSTED_BINARIES_FILE
    if os.path.exists(trusted_file):
        try:
            with open(trusted_file, "r") as f:
                data = json.load(f)
                hashes = set(data.get("hashes", []))
                # Paths are trusted by content: hash the real file once and pin
                # both the configured and resolved path strings.
                for path in data.get("paths", []):
                    if not isinstance(path, str) or not path:
                        continue
                    h = hash_binary(path)
                    if not h:
                        continue
                    hashes.add(h)
                    try:
                        st = os.stat(path)
                        _path_hashes[path] = (h, st.st_mtime_ns, st.st_size)
                    except OSError:
                        continue
                    real = os.path.realpath(path)
                    if real != path:
                        try:
                            rst = os.stat(real)
                            _path_hashes[real] = (h, rst.st_mtime_ns, rst.st_size)
                        except OSError:
                            pass
                _config_hashes = hashes
            _recompute_trusted()
            print(f"[*] Loaded {len(_config_hashes)} trusted binary hashes")
        except Exception as e:
            print(f"[-] Failed to load trusted binaries: {e}")

def save_lineage_db():
    """Persist only blocked and trusted lineage IDs, not the whole process tree.
    The tree is rebuilt from live events anyway."""
    try:
        data = {
            "blocked_lineages": list(blocked_lineages),
            "blocked_roots": {f"{k:016x}": [f"{x:016x}" for x in v]
                              for k, v in _blocked_roots.items()},
            "trusted_lineage_ids": list(trusted_lineages),
            "saved_at": time.time()
        }
        tmp = f"{LINEAGE_DB_PATH}.tmp.{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, LINEAGE_DB_PATH)
    except Exception as e:
        print(f"[-] Failed to save lineage DB: {e}")

def load_lineage_db():
    """Load lineage tree from disk"""
    global lineage_tree, lineage_by_id, blocked_lineages, trusted_lineages, _blocked_roots
    if not os.path.exists(LINEAGE_DB_PATH):
        return
    try:
        with open(LINEAGE_DB_PATH, "r") as f:
            data = json.load(f)
        # Only blocked_lineages and trusted_hashes are persisted; tree is rebuilt from live events
        blocked_lineages = set(data.get("blocked_lineages", []))
        trusted_lineages = set(data.get("trusted_lineage_ids", []))
        _blocked_roots = {}
        for k, ids in (data.get("blocked_roots") or {}).items():
            try:
                _blocked_roots[int(k, 16)] = {int(x, 16) for x in ids}
            except (TypeError, ValueError):
                continue
        # Older files have no roots map: treat each blocked id as its own root.
        for lid in blocked_lineages:
            _blocked_roots.setdefault(lid, {lid})
        print(f"[*] Loaded lineage DB: {len(blocked_lineages)} blocked lineages, "
              f"{len(trusted_lineages)} trusted")
    except Exception as e:
        print(f"[-] Failed to load lineage DB: {e}")

def load_rules():
    global rules
    if not os.path.exists(CONFIG_PATH):
        return []
    try:
        with open(CONFIG_PATH, "r") as f:
            data = yaml.safe_load(f)
        raw_rules = data.get("rules", [])
        rules = []
        for r in raw_rules:
            if not isinstance(r, dict):
                continue
            action = str(r.get("action", "ALERT")).upper()
            if action not in ACTION_MAP:
                action = "ALERT"
            severity = str(r.get("severity", "MEDIUM")).upper()
            if severity not in SEVERITY_MAP:
                severity = "MEDIUM"
            rule = Rule(
                id=r.get("id", 0),
                name=r.get("name", ""),
                pattern=str(r.get("pattern") or ""),
                binary_pattern=str(r.get("binary_pattern") or ""),
                action=action,
                severity=severity,
                lineage_id=r.get("lineage_id", 0) or 0,
                flags=int(r.get("flags") or 0),
                uid_min=r.get("uid_min", 0),
                uid_max=r.get("uid_max", 0),
                mitre=[str(x) for x in (r.get("mitre") or [])],
                tags=[str(x) for x in (r.get("tags") or [])],
            )
            # A rule that defines a pattern or binary_pattern must actually test it.
            # Network / file-integrity rules are scoped to their own event types.
            if not (rule.flags & (RF_NETWORK | RF_FILE_WRITE)):
                if rule.binary_pattern:
                    rule.flags |= RF_BINARY
                if rule.pattern:
                    rule.flags |= RF_CMDLINE
                if rule.flags & (RF_BINARY | RF_CMDLINE):
                    rule.flags |= RF_REGEX
            # Validate regex patterns for catastrophic backtracking (nested quantifiers, etc.)
            if rule.pattern:
                if _is_dangerous_regex(rule.pattern):
                    print(f"[!] Rule {rule.id}: pattern rejected — dangerous regex: {rule.pattern[:80]}")
                    rule.compiled_pattern = None
                    rule.disabled = True
                else:
                    try:
                        rule.compiled_pattern = re.compile(rule.pattern, re.IGNORECASE)
                    except re.error:
                        rule.compiled_pattern = None
                        rule.disabled = True
            if rule.binary_pattern and (rule.flags & RF_BINARY):
                if _is_dangerous_regex(rule.binary_pattern):
                    print(f"[!] Rule {rule.id}: binary_pattern rejected — dangerous regex: {rule.binary_pattern[:80]}")
                    rule.compiled_binary = None
                    rule.disabled = True
                else:
                    try:
                        # match at the start of the executable NAME, not anywhere in the path
                        rule.compiled_binary = re.compile(
                            r"(?:" + rule.binary_pattern + r")(?![A-Za-z0-9])", re.IGNORECASE)
                    except re.error:
                        rule.compiled_binary = None
                        rule.disabled = True
            rules.append(rule)
        print(f"[*] Loaded {len(rules)} detection rules")
    except Exception as e:
        print(f"[-] Failed loading rules: {e}")

def load_geo_rules():
    global geo_rules
    if os.path.exists(GEO_RULES_FILE):
        try:
            with open(GEO_RULES_FILE, "r") as f:
                geo_rules = json.load(f)
        except Exception:
            geo_rules = {"ALLOW": [], "BLOCK": []}

def dispatch_telemetry(payload: dict):
    """Send telemetry to collector hub — non-blocking, queues for worker thread."""
    if isinstance(payload, dict):
        payload.setdefault("node_id", NODE_ID)
        payload.setdefault("host", NODE_ID)
        payload.setdefault("binary", payload.get("binary_path") or payload.get("filename") or "")
    try:
        telemetry_queue.put_nowait(payload)
    except queue.Full:
        # Count drops once per minute
        global _telemetry_drops
        _telemetry_drops += 1
        if _telemetry_drops % 1000 == 1:  # log every 1000th drop to avoid spam
            print(f"[-] Telemetry queue full, dropped {_telemetry_drops} messages")

# Telemetry worker thread
telemetry_queue = queue.Queue(maxsize=10000)
_telemetry_drops = 0
_telemetry_worker_started = False

def _telemetry_worker():
    """Background thread that batches telemetry from the queue into one request."""
    global _telemetry_drops
    while running:
        try:
            first = telemetry_queue.get(timeout=1)
        except queue.Empty:
            continue
        batch = [first]
        deadline = time.monotonic() + 0.15
        while len(batch) < 200:
            try:
                batch.append(telemetry_queue.get_nowait())
                continue
            except queue.Empty:
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.005)
        data = json.dumps(batch).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "Sentinel-Lineage-Agent"}
        if AGENT_KEY:
            headers["X-Sentinel-Key"] = AGENT_KEY
        req = urllib.request.Request(COLLECTOR_URL, data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=5):
                pass
        except Exception as e:
            print(f"[-] Telemetry dispatch error ({len(batch)} events dropped): {e}")
            time.sleep(1.0)

def _start_telemetry_worker():
    """Start the telemetry worker thread if not already started."""
    global _telemetry_worker_started
    if not _telemetry_worker_started:
        t = threading.Thread(target=_telemetry_worker, daemon=True)
        t.start()
        _telemetry_worker_started = True

def match_rule(entry: LineageEntry, rule: Rule) -> bool:
    """Check if lineage entry matches rule"""
    if rule.disabled:
        return False
    # Lineage ID match
    if rule.flags & RF_LINEAGE:
        if rule.lineage_id != 0:
            if entry.lineage_id != rule.lineage_id and entry.parent_lineage_id != rule.lineage_id:
                return False
        else:
            # Dynamic lineage rule - lineage_id will be set at runtime
            # Don't match anything until populated via API
            return False

    # UID range match
    if rule.flags & RF_UID_RANGE:
        if rule.uid_min and entry.uid < rule.uid_min:
            return False
        if rule.uid_max and entry.uid > rule.uid_max:
            return False

    # Binary pattern match
    if rule.flags & RF_BINARY:
        if not rule.binary_pattern:
            return False  # Flag set but no pattern = no match
        target = os.path.basename(entry.binary_path)
        if rule.compiled_binary:
            if not rule.compiled_binary.match(target):
                return False
        elif rule.flags & RF_REGEX:
            return False   # invalid regex -> rule disabled, never a substring fallback
        elif rule.binary_pattern.lower() != target.lower():
            return False

    # Cmdline pattern match
    if rule.flags & RF_CMDLINE:
        if not rule.pattern:
            return False  # Flag set but no pattern = no match
        target = entry.cmdline
        if rule.compiled_pattern:
            if not rule.compiled_pattern.search(target):
                return False
        elif rule.flags & RF_REGEX:
            return False   # invalid regex -> rule disabled, never a substring fallback
        elif rule.pattern.lower() not in target.lower():
            return False

    # If rule has NETWORK or FILE_WRITE flags but no cmdline/binary/lineage/uid criteria,
    # it should not match here (those are handled separately in agent)
    if rule.flags & (RF_NETWORK | RF_FILE_WRITE):
        if not (rule.flags & (RF_CMDLINE | RF_BINARY | RF_LINEAGE | RF_UID_RANGE)):
            return False

    # If rule has no matching criteria at all, it should not match
    # (e.g., placeholder rules with flags=0)
    if rule.flags == 0:
        return False

    return True

def _make_ns_for_event(event: dict) -> SimpleNamespace:
    """Convert loader JSON event dict to SimpleNamespace with bytes fields
    so existing handler code (decode()) works unchanged."""
    ns = SimpleNamespace()
    for k, v in event.items():
        if k == "t":
            continue
        if isinstance(v, str) and k in ("comm", "filename", "cmdline", "path", "binary_path", "matched_pattern"):
            # These are strings in JSON; encode to bytes so .decode() works
            setattr(ns, k, v.encode("utf-8"))
        elif k == "lineage_id" or k == "parent_lineage_id":
            # These are hex strings like "0x00000000000000AB"
            if isinstance(v, str) and v.startswith("0x"):
                setattr(ns, k, int(v, 16))
            else:
                setattr(ns, k, v)
        elif k in ("daddr", "dport", "family", "pid", "ppid", "uid", "ns_pid", "rule_id", "action", "flags", "timestamp"):
            setattr(ns, k, v)
        else:
            setattr(ns, k, v)
    return ns

def _proc_start_time(pid: int) -> int:
    """starttime (field 22 of /proc/<pid>/stat), or 0 if the process is gone."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            # comm may contain spaces and parentheses, so split after the LAST ')'
            return int(f.read().rsplit(")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return 0


def _start_time(pid: int) -> int | None:
    """Read process start time from /proc/<pid>/stat (field 22, 1-indexed after comm)."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            # comm can contain spaces/parens, so split after the last ')'
            return int(f.read().rsplit(")", 1)[1].split()[19])
    except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
        return None


def _kill_if_same_process(pid: int, entry: LineageEntry) -> bool:
    """Kill process only if its start_time matches (prevents PID reuse kills).
    Entries with no recorded start_time are skipped (kernel block still applies)."""
    if is_protected(pid, entry):
        print(f"[*] protected, not killing PID {pid} ({entry.comm})")
        return False
    if DRY_RUN:
        print(f"[dry-run] would kill PID {pid} ({entry.comm}, lineage {entry.lineage_id:#x})")
        return False
    if not entry.start_time:
        return False  # no start_time recorded, cannot verify PID ownership
    if _start_time(pid) != entry.start_time:
        return False  # PID was recycled, do not touch it
    try:
        os.kill(pid, signal.SIGKILL)
        entry.flags |= LF_KILLED
        entry.exited = True
        entry.exit_time = time.time()
        return True
    except ProcessLookupError:
        return False
    except Exception as e:
        print(f"[-] Kill failed: {e}")
        return False


def handle_exec_event(event_dict: dict):
    """Handle process execution event from loader"""
    global stats
    event = _make_ns_for_event(event_dict)

    pid = event.pid
    ppid = event.ppid
    uid = event.uid
    ns_pid = event.ns_pid
    lineage_id = event.lineage_id
    parent_lineage_id = event.parent_lineage_id
    comm = event.comm.decode('utf-8', 'replace').strip()
    binary_path = event.filename.decode('utf-8', 'replace').strip()
    if binary_path:
        comm = os.path.basename(binary_path)[:15]   # kernel comm is still the pre-exec image here
    cmdline = event.cmdline.decode('utf-8', 'replace').strip() if hasattr(event, 'cmdline') else f"{comm} {binary_path}"

    # Task 2: Backfill empty filename/cmdline from /proc (first exec after fork
    # can arrive with empty fields because user memory not resident yet)
    if not binary_path:
        try:
            binary_path = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            pass
    if not cmdline or cmdline == f"{comm} {binary_path}":
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmdline = f.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
        except OSError:
            pass

    with stats_lock:
        stats["exec_events"] += 1

    # Create lineage entry
    entry = LineageEntry(
        lineage_id=lineage_id,
        parent_lineage_id=parent_lineage_id,
        pid=pid,
        ppid=ppid,
        uid=uid,
        gid=0,  # Would need from event
        ns_pid=ns_pid,
        comm=comm,
        binary_path=binary_path,
        cmdline=cmdline,
        exec_timestamp=time.time(),
        flags=0,  # Would come from event
        start_time=_start_time(pid) or 0,
    )

    # Check trusted binary
    _h = _record_path_hash(binary_path) if binary_path else ""
    if _h and _h in trusted_hashes:
        entry.flags |= LF_TRUSTED
        _insert_trusted_path(binary_path)   # pin the PATH key the kernel checks

    if uid == 0:
        entry.flags |= LF_ROOT

    # Build lineage tree
    lineage_tree[pid] = entry
    lineage_by_id[lineage_id] = entry

    # Link to parent
    if ppid in lineage_tree:
        lineage_tree[ppid].children.append(pid)

    lineage_trusted = _lineage_is_trusted(lineage_id, parent_lineage_id)

    # Rule matching (an operator-trusted lineage is logged, never alerted/enforced)
    matched = False
    if not lineage_trusted:
        for rule in rules:
            if match_rule(entry, rule):
                matched = True
                entry.rule_matched = rule.id
                entry.flags |= LF_SUSPICIOUS
                effective_action = rule.action
                killed = False
                tags = list(rule.tags)

                # Execute action first, so the telemetry reflects the real outcome.
                if ENFORCEMENT_MODE == "learn":
                    effective_action = "LOG"
                    tags.append("learn-mode")
                    print(f"[-] LEARN MODE (no enforcement): {rule.name} -> PID {pid}")
                elif (entry.flags & LF_TRUSTED) and not (rule.flags & RF_CMDLINE):
                    # Trusted binary: exempt from identity (binary-name) rules only.
                    # Command-line behaviour rules still enforce, because attackers
                    # abuse trusted tools (bash, python, curl).
                    effective_action = "LOG"
                    tags.append("trusted-binary")
                    print(f"[-] TRUSTED BINARY (no enforcement): {rule.name} -> PID {pid} ({binary_path})")
                elif rule.action in ("KILL", "BLOCK", "QUARANTINE") and _in_protected_tree(entry):
                    # Never enforce inside a package-manager tree: an interrupted
                    # pacman/apt/dnf run can brick the server (the very thing this
                    # product must not do). Alert only, tagged for triage.
                    effective_action = "LOG"
                    tags.append("package-manager-tree")
                    print(f"[-] PACKAGE MANAGER TREE (no enforcement): {rule.name} -> PID {pid} ({binary_path})")
                elif rule.action == "KILL":
                    killed = bool(kill_process(pid, entry, rule))
                elif rule.action == "BLOCK":
                    killed = bool(block_lineage(lineage_id, rule))
                elif rule.action == "QUARANTINE":
                    killed = bool(quarantine_lineage(lineage_id, entry, rule))

                alert = {
                    "type": "EXEC_THREAT",
                    "rule_id": rule.id,
                    "rule_name": rule.name,
                    "severity": rule.severity,
                    "mitre": list(rule.mitre),
                    "tags": list(dict.fromkeys(tags)),
                    "pid": pid,
                    "ppid": ppid,
                    "ns_pid": ns_pid,
                    "uid": uid,
                    "lineage_id": lineage_id,
                    "parent_lineage_id": parent_lineage_id,
                    "comm": comm,
                    "binary": binary_path,
                    "binary_path": binary_path,
                    "cmdline": redact_cmdline(entry.cmdline),
                    "killed": bool(killed),
                    "action": effective_action,
                    "timestamp": time.time()
                }
                entry.alerts.append(alert)
                telemetry_buffer.append(alert)
                dispatch_telemetry(alert)
                with stats_lock:
                    stats["alerts"] += 1
                print(f"[!] RULE MATCH: {rule.name} (ID:{rule.id}) -> PID {pid} ({comm}) "
                      f"Lineage:{lineage_id:#x} action={effective_action} killed={bool(killed)}")
                break
    if not matched:
        # No rule matched - log normal execution
        log_entry = {
            "type": "EXEC_LOG",
            "rule_id": "INFO",
            "rule_name": "Process Execution",
            "severity": "INFO",
            "pid": pid,
            "ppid": ppid,
            "ns_pid": ns_pid,
            "lineage_id": lineage_id,
            "parent_lineage_id": parent_lineage_id,
            "comm": comm,
            "uid": uid,
            "binary": binary_path,
            "binary_path": binary_path,
            "cmdline": redact_cmdline(entry.cmdline),
            "killed": False,
            "action": "LOG",
            "timestamp": time.time()
        }
        if lineage_trusted:
            log_entry["tags"] = ["trusted-lineage"]
        telemetry_buffer.append(log_entry)
        dispatch_telemetry(log_entry)

def handle_conn_event(event_dict: dict):
    """Handle network connection event from loader"""
    global stats
    event = _make_ns_for_event(event_dict)

    pid = event.pid
    ns_pid = event.ns_pid
    lineage_id = event.lineage_id
    comm = event.comm.decode('utf-8', 'replace').strip()
    daddr = event.daddr
    dport = event.dport
    family = int(getattr(event, "family", 2) or 2)

    # Task 5: Convert network byte order to host byte order
    # Kernel stores dport in network byte order (big-endian)
    dport = socket.ntohs(dport)
    daddr6 = getattr(event, "daddr6", None)
    if family == socket.AF_INET6:
        try:
            raw = bytes.fromhex(daddr6) if isinstance(daddr6, str) else (daddr6 or b"")
            daddr_str = socket.inet_ntop(socket.AF_INET6, raw[:16])
        except (ValueError, OSError):
            daddr_str = str(daddr6)
    else:
        # Convert daddr from network byte order (uint32) to dotted IP string
        try:
            daddr_str = socket.inet_ntoa(struct.pack("!I", daddr))
        except Exception:
            daddr_str = str(daddr)

    with stats_lock:
        stats["conn_events"] += 1

    # Track DNS queries (port 53) for tunneling detection
    # DNS rate limiting is now handled in check_anomalies() by reading dns_queries map
    # The loader doesn't expose dns_queries map yet, so we skip for now

    # Check rules for network
    entry = lineage_tree.get(pid)
    lineage_trusted = bool(entry and _lineage_is_trusted(
        lineage_id, entry.parent_lineage_id))
    if entry and not lineage_trusted:
        for rule in rules:
            if rule.flags & RF_NETWORK and match_rule(entry, rule):
                alert = {
                    "type": "NETWORK_THREAT",
                    "rule_id": rule.id,
                    "rule_name": rule.name,
                    "severity": rule.severity,
                    "mitre": list(rule.mitre),
                    "tags": list(rule.tags),
                    "pid": pid,
                    "ns_pid": ns_pid,
                    "lineage_id": lineage_id,
                    "parent_lineage_id": entry.parent_lineage_id,
                    "comm": comm,
                    "binary": entry.binary_path,
                    "binary_path": entry.binary_path,
                    "cmdline": entry.cmdline,
                    "daddr": daddr,
                    "daddr_str": daddr_str,
                    "family": family,
                    "dport": dport,
                    "killed": False,
                    "action": rule.action,
                    "timestamp": time.time()
                }
                telemetry_buffer.append(alert)
                dispatch_telemetry(alert)
                with stats_lock:
                    stats["alerts"] += 1
                break

_O_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

# Reads that are sensitive; writes that are sensitive. Exact/prefix/boundary
# matching avoids substring false positives such as /tmp/shadow.log.
_SENSITIVE_READ_EXACT = {"/etc/shadow", "/etc/gshadow", "/etc/sudoers",
                         "/etc/ld.so.preload"}
_SENSITIVE_READ_PREFIX = ("/etc/sudoers.d/", "/root/.ssh/")
_SENSITIVE_READ_FILE_PREFIX = ("/etc/ssh/ssh_host_",)
_SENSITIVE_READ_KEY_SUFFIX = ("/.ssh/id_rsa", "/.ssh/id_ed25519",
                              "/.ssh/id_ecdsa", "/.ssh/id_dsa")
_SENSITIVE_WRITE_PREFIX = ("/etc/passwd", "/etc/group", "/etc/shadow",
                           "/etc/gshadow", "/etc/sudoers", "/etc/ssh/sshd_config",
                           "/etc/ssh/ssh_config", "/etc/cron", "/var/spool/cron",
                           "/etc/crontab",
                           "/etc/systemd/", "/etc/modprobe.d/", "/etc/modules-load.d/",
                           "/etc/ld.so.preload", "/etc/pam.d/", "/etc/init.d/",
                           "/etc/anacrontab")
_AUTH_READ_COMMS = {"sshd", "su", "sudo", "passwd", "login", "cron", "crond",
                    "unix_chkpwd", "chpasswd", "useradd", "usermod", "vipw",
                    "systemd", "systemd-logind"}


def _path_under(path: str, prefix: str) -> bool:
    p = prefix.rstrip("/")
    return path == p or path.startswith(p + "/")


def _sensitive_file_reason(path: str, flags: int, comm: str):
    """Return (kind, reason) for a sensitive access, else None."""
    write = bool(flags & _O_WRITE_FLAGS)
    if write:
        for prefix in _SENSITIVE_WRITE_PREFIX:
            if _path_under(path, prefix):
                return ("write", f"Sensitive File Modification: {path}")
        if path.endswith("/.ssh/authorized_keys") or path.endswith("/.ssh/config"):
            return ("write", f"SSH Authorized Keys/Config Modification: {path}")
        return None
    if comm in _AUTH_READ_COMMS:
        return None  # auth/PAM helpers legitimately read these on every login
    if path in _SENSITIVE_READ_EXACT:
        return ("read", f"Sensitive File Access: {path}")
    for prefix in _SENSITIVE_READ_PREFIX:
        if _path_under(path, prefix):
            return ("read", f"Sensitive File Access: {path}")
    for prefix in _SENSITIVE_READ_FILE_PREFIX:
        if path.startswith(prefix):
            return ("read", f"Sensitive File Access: {path}")
    for suffix in _SENSITIVE_READ_KEY_SUFFIX:
        if path.endswith(suffix):
            return ("read", f"SSH Private Key Access: {path}")
    return None


def handle_file_event(event_dict: dict):
    """Handle sensitive file access from the kernel filter."""
    global stats
    event = _make_ns_for_event(event_dict)

    pid = event.pid
    ns_pid = event.ns_pid
    lineage_id = event.lineage_id
    comm = event.comm.decode('utf-8', 'replace').strip()
    path = event.path.decode('utf-8', 'replace').strip()
    try:
        flags = int(event.flags or 0)
    except (TypeError, ValueError):
        flags = 0

    with stats_lock:
        stats["file_events"] += 1

    entry = lineage_tree.get(pid)
    parent_lid = entry.parent_lineage_id if entry else 0
    if _lineage_is_trusted(lineage_id, parent_lid):
        return

    sensitive = _sensitive_file_reason(path, flags, comm)
    rule = None
    if flags & _O_WRITE_FLAGS:
        for candidate in rules:
            if not (candidate.flags & RF_FILE_WRITE) or not candidate.pattern:
                continue
            if candidate.compiled_pattern and candidate.compiled_pattern.search(path):
                rule = candidate
                break
    if rule is None and sensitive is None:
        return

    if rule is not None:
        rule_id, rule_name = rule.id, rule.name
        severity, action = rule.severity, rule.action
        mitre, tags = list(rule.mitre), list(rule.tags)
    else:
        kind, reason = sensitive
        rule_id = "SENSITIVE_FILE_WRITE" if kind == "write" else "SENSITIVE_FILE_READ"
        rule_name, severity, action, mitre, tags = reason, "HIGH", "ALERT", [], []

    effective_action = action
    killed = False
    if ENFORCEMENT_MODE == "learn":
        effective_action = "LOG"
        tags.append("learn-mode")
    elif (entry and (entry.flags & LF_TRUSTED)) and rule is not None:
        effective_action = "LOG"
        tags.append("trusted-binary")
    elif action == "KILL" and entry is not None:
        killed = bool(kill_process(pid, entry, rule))
    elif action == "BLOCK" and entry is not None:
        killed = bool(block_lineage(lineage_id, rule))
    elif action == "QUARANTINE" and entry is not None:
        killed = bool(quarantine_lineage(lineage_id, entry, rule))

    alert = {
        "type": "FILE_THREAT",
        "rule_id": rule_id,
        "rule_name": rule_name,
        "severity": severity,
        "mitre": mitre,
        "tags": list(dict.fromkeys(tags)),
        "pid": pid,
        "ns_pid": ns_pid,
        "lineage_id": lineage_id,
        "parent_lineage_id": parent_lid,
        "comm": comm,
        "binary": entry.binary_path if entry else "",
        "cmdline": entry.cmdline if entry else "",
        "path": path,
        "flags": flags,
        "killed": bool(killed),
        "action": effective_action,
        "timestamp": time.time()
    }
    telemetry_buffer.append(alert)
    dispatch_telemetry(alert)
    with stats_lock:
        stats["alerts"] += 1

def handle_alert_event(event_dict: dict):
    """Handle alert from eBPF (blocked lineage, etc.)"""
    global stats
    event = _make_ns_for_event(event_dict)

    killed = (event.action == 2)

    alert = {
        "type": "KERNEL_ALERT",
        "lineage_id": f"0x{event.lineage_id:016X}",
        "pid": event.pid,
        "rule_id": event.rule_id,
        "severity": "HIGH",
        "action": "KILL" if killed else "ALERT",
        "killed": killed,
        "tag": event.matched_pattern.decode("utf-8", "replace"),
        "binary_path": event.binary_path.decode("utf-8", "replace"),
        "comm": event.comm.decode("utf-8", "replace"),
    }
    telemetry_buffer.append(alert)
    dispatch_telemetry(alert)

    with stats_lock:
        stats["alerts"] += 1

    print(f"[!] KERNEL ALERT: {alert['tag']} lineage={alert['lineage_id']} pid={event.pid} comm={event.comm.decode('utf-8','replace')} killed={killed}")

def kill_process(pid: int, entry: LineageEntry, rule: Rule) -> int:
    """Kill the process and its children, then block the lineage.

    Returns the number of processes actually killed, so callers report a
    truthful `killed` in telemetry. Protected (package-manager) subtrees are
    skipped, never enforced.
    """
    try:
        killed_pids = []
        if _kill_if_same_process(pid, entry):
            killed_pids.append(pid)

        # Kill all children in lineage tree
        for child_pid in entry.children:
            child_entry = lineage_tree.get(child_pid)
            if child_entry is None:
                continue
            if _in_protected_tree(child_entry):
                print(f"[-] PROTECTED TREE (skip kill): PID {child_pid} descends from a package manager")
                continue
            if _kill_if_same_process(child_pid, child_entry):
                killed_pids.append(child_pid)

        # Block entire lineage
        block_lineage(entry.lineage_id, rule)

        cmd = redact_cmdline(entry.cmdline)[:160]
        if DRY_RUN:
            print(f"[dry-run] WOULD KILL lineage {entry.lineage_id:#x}: PID {pid} "
                  f"| rule {rule.id} '{rule.name}' | {cmd}")
            return 0
        if not killed_pids:
            print(f"[-] NOT KILLED lineage {entry.lineage_id:#x}: PID {pid} already gone or protected "
                  f"| rule {rule.id} '{rule.name}' | {cmd}")
            return 0

        with stats_lock:
            stats["killed"] += len(killed_pids)

        children = len(killed_pids) - (1 if pid in killed_pids else 0)
        print(f"[!] KILLED lineage {entry.lineage_id:#x}: PID {pid} + {children} children "
              f"| rule {rule.id} '{rule.name}' | {cmd}")
        report_kill(pid, entry, rule, len(killed_pids), children)
        return len(killed_pids)

    except Exception as e:
        print(f"[-] Kill failed: {e}")
        return 0

def _lineage_subtree(root_id: int) -> Set[int]:
    """Every lineage ID that descends from root_id (including root_id)."""
    ids = {root_id}
    changed = True
    while changed:
        changed = False
        for e in list(lineage_tree.values()):
            if e.parent_lineage_id in ids and e.lineage_id not in ids:
                ids.add(e.lineage_id)
                changed = True
    return ids


def _lineage_is_trusted(lineage_id: int, parent_lineage_id: int = 0) -> bool:
    """Walk the lineage ancestry: trust on a root applies to new descendants
    even when they were discovered after the trust directive arrived."""
    seen: Set[int] = set()
    lid = lineage_id
    while lid and lid not in seen:
        if lid in trusted_lineages:
            return True
        seen.add(lid)
        entry = lineage_by_id.get(lid)
        if entry is None:
            break
        lid = entry.parent_lineage_id
    return bool(parent_lineage_id and parent_lineage_id in trusted_lineages)

def block_lineage(lineage_id: int, rule: Rule):
    """Block a lineage and all of its descendants (kernel map + live processes)."""
    global blocked_lineages
    ids = _lineage_subtree(lineage_id)
    ids |= _blocked_roots.get(lineage_id, set())
    protected = {e.lineage_id for e in list(lineage_tree.values())
                 if e.lineage_id in ids and _in_protected_tree(e)}
    if protected:
        ids -= protected
        print(f"[-] PROTECTED TREE (skip block): {len(protected)} lineage(s) descend from a package manager")
    added = ids - blocked_lineages
    for lid in ids:
        blocked_lineages.add(lid)
        if lid in added:
            if DRY_RUN:
                print(f"[dry-run] would block lineage {lid:#x} in the kernel map")
                continue
            try:
                loader.block(lid)
            except Exception as e:
                print(f"[-] Failed to update blocked_lineages map: {e}")
    _blocked_roots[lineage_id] = ids

    killed = 0
    for pid, entry in list(lineage_tree.items()):
        if entry.lineage_id in ids and not entry.exited:
            if _kill_if_same_process(pid, entry):
                killed += 1

    with stats_lock:
        stats["blocked_lineages"] += len(added)
        stats["killed"] += killed

    if added or killed:
        save_lineage_db()
    print(f"[!] BLOCKED lineage {lineage_id:#x} (+{len(ids) - 1} descendants, "
          f"{killed} killed) (Rule: {rule.name})")
    return killed

def unblock_lineage(lineage_id: int):
    """Lift an operator block from the kernel map and the userspace set.

    A false positive with no way to undo it is the first thing a real operator
    hits, so this must always be available and idempotent.
    """
    global blocked_lineages
    ids = set(_blocked_roots.pop(lineage_id, set())) | _lineage_subtree(lineage_id)
    ids &= blocked_lineages
    if lineage_id not in blocked_lineages and not ids:
        return
    for lid in sorted(ids):
        blocked_lineages.discard(lid)
        if DRY_RUN:
            print(f"[dry-run] would clear lineage {lid:#x} from the kernel map")
        else:
            try:
                loader.unblock(lid)
            except Exception as e:
                print(f"[-] Failed to clear blocked_lineages map: {e}")
    with stats_lock:
        stats["blocked_lineages"] = max(0, stats["blocked_lineages"] - len(ids))
    save_lineage_db()
    print(f"[*] UNBLOCKED lineage {lineage_id:#x}")

def quarantine_lineage(lineage_id: int, entry: LineageEntry, rule: Rule):
    """Quarantine lineage - restrict network, file access"""
    # Current implementation is the same safe primitive as block: kill/deny the
    # subtree. A real cgroup/network isolation backend can replace this later.
    killed = block_lineage(lineage_id, rule)
    print(f"[!] QUARANTINED lineage {lineage_id:#x}")
    return killed

def periodic_save():
    """Periodically save lineage DB"""
    while running:
        time.sleep(30)
        save_lineage_db()

def print_stats():
    """Print periodic statistics"""
    while running:
        time.sleep(10)
        with stats_lock:
            uptime = int(time.time() - stats["start_time"])
            print(f"[*] Stats: exec={stats['exec_events']} conn={stats['conn_events']} "
                  f"file={stats['file_events']} alerts={stats['alerts']} "
                  f"killed={stats['killed']} blocked_lineages={stats['blocked_lineages']} "
                  f"uptime={uptime}s lineages={len(lineage_by_id)}")

def sweep_lineage_tree():
    """Mark vanished processes exited, evict old exited entries, and enforce size caps."""
    now = time.time()
    for pid, e in list(lineage_tree.items()):
        if not e.exited:
            cur = _start_time(pid)
            if cur == 0 or (e.start_time and cur != e.start_time):
                e.exited = True
        if e.exited and not e.exit_time:
            e.exit_time = now
    drop = [pid for pid, e in lineage_tree.items() if e.exited and now - e.exit_time > LINEAGE_EXIT_GRACE]
    over = len(lineage_tree) - len(drop) - LINEAGE_TREE_MAX
    if over > 0:   # hard cap: oldest exited first, then oldest overall
        rest = sorted((pid for pid in lineage_tree if pid not in set(drop)),
                      key=lambda pid: (not lineage_tree[pid].exited, lineage_tree[pid].exec_timestamp))
        drop.extend(rest[:over])
    gone_children = defaultdict(set)
    for pid in drop:
        e = lineage_tree.pop(pid, None)
        if e is not None:
            gone_children[e.ppid].add(pid)
    for ppid, pids in gone_children.items():
        parent = lineage_tree.get(ppid)
        if parent is not None:
            parent.children = [c for c in parent.children if c not in pids]
    over = len(lineage_by_id) - LINEAGE_BY_ID_MAX
    if over > 0:
        for lid in list(lineage_by_id):
            if over <= 0:
                break
            if lid in blocked_lineages:
                continue
            del lineage_by_id[lid]
            over -= 1


def _sweep_loop():
    """Run the eviction sweep periodically (the sweep itself is one-shot)."""
    while running:
        time.sleep(10)
        try:
            sweep_lineage_tree()
        except Exception as e:
            print(f"[-] lineage sweep failed: {e}")


def signal_handler(sig, frame):
    global running
    print("\n[*] Shutting down...")
    running = False
    save_lineage_db()
    if loader:
        loader.stop()
    sys.exit(0)

def main():
    global loader, running

    print("[*] Project SENTINEL Agent starting...")
    print("[*] Loading eBPF program via libbpf loader...")

    # Load configuration
    load_rules()
    load_geo_rules()
    load_trusted_binaries()
    load_lineage_db()

    # Start telemetry worker thread
    _start_telemetry_worker()

    # Start kernel loader
    loader = KernelLoader(os.path.join(_PROJECT_DIR, "build", "sentinel_lineage_core.o"))
    if not loader.start():
        print("[-] Failed to start kernel loader")
        sys.exit(1)

    # Learn is the startup default: never restore kill-blocks into the kernel
    # until a verified hub directive switches the agent to enforce.
    print(f"[*] Enforcement mode: {ENFORCEMENT_MODE} "
          f"({len(blocked_lineages)} persisted block(s) held until enforce)")

    # Trusted binaries: the map is keyed on the PATH hash, so a path can only be
    # pinned once its content matches a pinned SHA-256. Seed the agent's own
    # binary (and its running process) so task_kill protects this process.
    _seed_self_trusted()
    _sync_trusted_paths()
    print(f"[*] kernel trusted map seeded "
          f"({len(_applied_trusted_paths)} paths, {len(trusted_hashes)} pinned hashes)")

    # Start background threads
    threading.Thread(target=_sync_poller, daemon=True).start()
    threading.Thread(target=periodic_save, daemon=True).start()
    threading.Thread(target=print_stats, daemon=True).start()
    threading.Thread(target=_sweep_loop, daemon=True).start()

    # Setup signal handlers
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    print(f"[*] Project SENTINEL Engine active (Loaded {len(rules)} rules, {len(trusted_hashes)} trusted binaries)")
    print("[*] Monitoring: execve, connect, openat with lineage tracking")
    print("[*] LSM hooks: bprm_check_security (blocked exec), task_kill (agent guard), "
          "bpf/module/read-file alerts")

    # Main loop with a watchdog: if the loader dies the kernel programs detach and the agent
    # goes blind, so restart it a few times and then exit non-zero (systemd restarts the unit).
    restarts = 0
    while running:
        time.sleep(1)
        if loader and not loader.alive() and running:
            if restarts >= 3:
                print("[-] loader keeps dying; exiting so the service manager can restart the agent")
                sys.exit(1)
            restarts += 1
            print(f"[-] loader exited unexpectedly; restarting ({restarts}/3)")
            time.sleep(2 ** restarts)
            loader.stop()
            if loader.start():
                if ENFORCEMENT_MODE == "enforce":
                    _apply_kernel_blocks()
                _applied_trusted_paths.clear()      # the new kernel map is empty
                _seed_self_trusted()
                _sync_trusted_paths()

    signal_handler(signal.SIGTERM, None)

if __name__ == "__main__":
    main()
