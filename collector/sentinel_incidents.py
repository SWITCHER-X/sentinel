#!/usr/bin/env python3
"""Automated incident reports for SENTINEL.

A HIGH/CRITICAL detection (or a kill/block action) automatically creates or
updates one incident per lineage within a configurable window. Reports are
deterministic Markdown snapshots of the lineage's events, built from the same
telemetry the console shows, and are also written to a reports directory.
"""
import datetime
import json
import os
import secrets
import time
from contextlib import closing

import sentinel_auth as sa

ALERT_TYPES = {"EXEC_THREAT", "NETWORK_THREAT", "FILE_THREAT",
               "KERNEL_ALERT", "GEO_BLOCK"}
SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
INCIDENT_STATUSES = ("open", "acknowledged", "closed")


def window_hours():
    try:
        return max(0.1, float(os.getenv("SENTINEL_INCIDENT_WINDOW_HOURS", "24")))
    except ValueError:
        return 24.0


def reports_dir():
    env = os.getenv("SENTINEL_REPORTS_DIR")
    if env:
        return env
    varlib = "/var/lib/sentinel/reports"
    if os.path.isdir(os.path.dirname(varlib)) and os.access(
            os.path.dirname(varlib), os.W_OK):
        return varlib
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")


def _as_lineage_id(value) -> str:
    if value is None or value == "":
        return "unknown"
    if isinstance(value, bool):
        return "unknown"
    if isinstance(value, int):
        return f"0x{value & 0xFFFFFFFFFFFFFFFF:016X}"
    text = str(value).strip()
    if not text:
        return "unknown"
    raw = text[2:] if text.lower().startswith("0x") else text
    try:
        return f"0x{int(raw, 16):016X}"
    except (ValueError, TypeError):
        return text[:128]


def _lineage_variants(lineage_id: str) -> list:
    out = {lineage_id, lineage_id.lower(), lineage_id.upper()}
    if lineage_id.lower().startswith("0x"):
        try:
            value = int(lineage_id, 16)
            out.update({str(value), f"{value:x}", f"{value:X}",
                        f"0x{value:x}", f"0x{value:X}",
                        f"0x{value:016x}", f"0x{value:016X}"})
        except ValueError:
            pass
    return sorted(out)


def _as_float(value, default=0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _iso(ts) -> str:
    try:
        return datetime.datetime.fromtimestamp(
            float(ts), datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OSError, OverflowError):
        return "unknown"


def _cell(value, limit=160) -> str:
    return (str(value if value is not None else "")
            .replace("|", "\\|").replace("\r", " ").replace("\n", " ")[:limit])


def _candidate(event: dict) -> bool:
    if not isinstance(event, dict) or event.get("type") not in ALERT_TYPES:
        return False
    severity = str(event.get("severity", "")).upper()
    action = str(event.get("action", "")).upper()
    return (severity in ("HIGH", "CRITICAL") or bool(event.get("killed"))
            or action in ("KILL", "BLOCK"))


def _new_id(now: float) -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(now))
    return f"INC-{stamp}-{secrets.token_hex(3).upper()}"


def _select_events(conn, incident: dict) -> list:
    lineage = incident.get("lineage_id") or "unknown"
    start = _as_float(incident.get("created_at")) - 30
    if lineage.startswith("unassigned:"):
        rows = conn.execute(
            "SELECT raw FROM events WHERE ts>=? AND host=? ORDER BY ts ASC, seq ASC "
            "LIMIT 2000", (start, lineage.split(":", 1)[1])).fetchall()
    else:
        variants = _lineage_variants(lineage)
        marks = ",".join("?" for _ in variants)
        rows = conn.execute(
            f"SELECT raw FROM events WHERE ts>=? AND lineage_id IN ({marks}) "
            "ORDER BY ts ASC, seq ASC LIMIT 2000",
            [start] + variants).fetchall()
    events = []
    for row in rows:
        try:
            event = json.loads(row["raw"])
        except (TypeError, ValueError):
            continue
        if not isinstance(event, dict):
            continue
        if lineage.startswith("unassigned:"):
            if _as_lineage_id(event.get("lineage_id")) != "unknown":
                continue
        events.append(event)
    return events


def _unique(values, limit=20):
    seen, out = set(), []
    for value in values:
        text = str(value or "").strip()
        if text and text not in seen:
            seen.add(text)
            out.append(text)
            if len(out) >= limit:
                break
    return out


def build_report(incident: dict, events: list) -> str:
    events = [e for e in events if isinstance(e, dict)]
    alerts = [e for e in events if _candidate(e)]
    count_by_type = {}
    for event in events:
        t = str(event.get("type") or "UNKNOWN")
        count_by_type[t] = count_by_type.get(t, 0) + 1
    rules = {}
    for event in alerts:
        label = str(event.get("rule_name") or event.get("rule_id") or event.get("type"))
        rules[label] = rules.get(label, 0) + 1
    mitre = sorted({t for event in events for t in (event.get("mitre") or [])
                    if isinstance(t, str)})
    binaries = _unique(e.get("binary") or e.get("binary_path") for e in events)
    commands = _unique(((e.get("cmdline") or "")[:240] for e in events), limit=25)
    paths = _unique(e.get("path") or e.get("file") or e.get("filename") for e in events)
    network = _unique((
        f"{e.get('daddr_str') or e.get('daddr')}:{e.get('dport', '')}"
        if (e.get("daddr_str") or e.get("daddr")) else ""
        for e in events))
    users = _unique(e.get("user") or e.get("uid") for e in events)
    hosts = _unique(e.get("host") for e in events) or [incident.get("host") or "unknown"]

    lines = [
        f"# SENTINEL Incident {incident.get('id')}",
        "",
        f"**Status:** {incident.get('status', 'open')}  ",
        f"**Severity:** {incident.get('severity', 'HIGH')}  ",
        f"**Host:** {incident.get('host') or ', '.join(hosts)}  ",
        f"**Lineage:** `{incident.get('lineage_id')}`  ",
        f"**Created:** {_iso(incident.get('created_at'))}  ",
        f"**Updated:** {_iso(incident.get('updated_at'))}",
        "",
        "## Summary",
        "",
        f"- Title: {incident.get('title') or 'Suspicious activity'}",
        f"- Threat events: {len(alerts)}",
        f"- Telemetry events in snapshot: {len(events)}",
        "- Event mix: " + ", ".join(f"{k}={v}" for k, v in sorted(count_by_type.items())),
        "- Detections: " + (", ".join(f"{k} ({v})" for k, v in rules.items()) or "none"),
        "",
        "## Detection timeline",
        "",
        "| Time (UTC) | Type | Severity | Rule | PID | Process | Summary | Action | Killed |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for event in sorted(events, key=lambda e: _as_float(e.get("ts") or e.get("received_at"))):
        summary = (event.get("rule_name") or event.get("cmdline")
                   or event.get("path") or event.get("daddr_str") or "")
        if event.get("cmdline") and event.get("rule_name"):
            summary = f"{event.get('rule_name')} — {event.get('cmdline')}"
        lines.append(
            f"| {_iso(event.get('ts') or event.get('received_at'))} "
            f"| {_cell(event.get('type'))} | {_cell(event.get('severity'))} "
            f"| {_cell(event.get('rule_id') or event.get('rule_name'))} "
            f"| {_cell(event.get('pid'))} | {_cell(event.get('comm'))} "
            f"| {_cell(summary)} | {_cell(event.get('action'))} "
            f"| {'yes' if event.get('killed') else 'no'} |")
    if not events:
        lines.append("| — | — | — | — | — | — | no events found | — | — |")

    lines += ["", "## MITRE ATT&CK", ""]
    lines += [f"- {t}" for t in mitre] or ["- none recorded"]

    lines += ["", "## Indicators", ""]
    for label, values in (("Binaries", binaries), ("Command lines", commands),
                          ("Paths", paths), ("Network", network), ("Users", users),
                          ("Hosts", hosts)):
        lines.append(f"**{label}:**")
        lines += [f"- `{v}`" for v in values] or ["- none"]
        lines.append("")

    lines += ["## Process tree", "", "```text"]
    seen_nodes = set()
    for event in events:
        key = (event.get("pid"), event.get("comm"))
        if key in seen_nodes:
            continue
        seen_nodes.add(key)
        lines.append(
            f"pid={event.get('pid')} ppid={event.get('ppid')} "
            f"comm={event.get('comm')} cmdline={str(event.get('cmdline') or '')[:200]}")
    if not seen_nodes:
        lines.append("(no process events in snapshot)")
    lines += ["```", ""]

    lines += [
        "## Recommended actions",
        "",
        "1. Confirm the affected lineage and host from the timeline; the console",
        "   line inspector has one-click Trust/Untrust and Block/Unblock actions.",
        "2. If activity is unauthorized, block the lineage in enforce mode, isolate",
        "   the host from untrusted networks, and collect volatile evidence before",
        "   rebooting or reinstalling.",
        "3. Rotate credentials and keys if sensitive files, shell sessions, or",
        "   credential stores were accessed.",
        "4. Patch or mitigate the vulnerable service. Check the local CVE intel",
        "   (CISA KEV) from the dashboard palette for exploited CVEs affecting the",
        "   software observed in this incident.",
        "5. Review persistence (systemd units, cron, rc.local, authorized_keys)",
        "   and verify no child processes or timers survived containment.",
        "",
        "---",
        f"Generated automatically by Project SENTINEL at {_iso(time.time())}.",
        "This report is advisory and reflects only telemetry received by the hub.",
    ]
    return "\n".join(lines) + "\n"


def _write_report_file(incident_id: str, markdown: str) -> None:
    try:
        directory = reports_dir()
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, f"{incident_id}.md")
        tmp = f"{path}.tmp.{os.getpid()}.{time.time_ns()}"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(markdown)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, 0o640)
        except OSError:
            pass
        os.replace(tmp, path)
    except OSError:
        pass


def _save_incident(conn, incident: dict) -> None:
    conn.execute(
        "INSERT INTO incidents(id,created_at,updated_at,lineage_id,host,severity,"
        "status,title,threat_count,event_count,last_seq,report_md) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at, "
        "host=excluded.host, severity=excluded.severity, title=excluded.title, "
        "threat_count=excluded.threat_count, event_count=excluded.event_count, "
        "last_seq=excluded.last_seq, report_md=excluded.report_md",
        (incident["id"], incident["created_at"], incident["updated_at"],
         incident["lineage_id"], incident.get("host"), incident.get("severity"),
         incident.get("status", "open"), incident.get("title"),
         incident.get("threat_count", 0), incident.get("event_count", 0),
         incident.get("last_seq"), incident.get("report_md")))
    conn.commit()
    _write_report_file(incident["id"], incident.get("report_md") or "")


def record_event(data: dict, seq=None):
    """Auto-create/update an incident for a qualifying detection. Best-effort."""
    if not _candidate(data):
        return None
    now = time.time()
    host = str(data.get("host") or "unknown")[:128]
    lineage = _as_lineage_id(data.get("lineage_id"))
    if lineage == "unknown":
        lineage = f"unassigned:{host}"
    severity = str(data.get("severity") or "HIGH").upper()
    if severity not in SEVERITY_RANK:
        severity = "HIGH"
    title = str(data.get("rule_name") or data.get("rule_id")
                or f"{data.get('comm') or data.get('type') or 'Detection'}")[:200]
    try:
        with closing(sa.db()) as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE lineage_id=? AND status!='closed' "
                "AND updated_at>=? ORDER BY updated_at DESC LIMIT 1",
                (lineage, now - window_hours() * 3600)).fetchone()
            if row:
                incident = dict(row)
                if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(
                        str(incident.get("severity", "")).upper(), 0):
                    incident["severity"] = severity
                incident["title"] = title or incident.get("title")
            else:
                incident = {
                    "id": _new_id(now), "created_at": now, "updated_at": now,
                    "lineage_id": lineage, "host": host, "severity": severity,
                    "status": "open", "title": title, "threat_count": 0,
                    "event_count": 0, "last_seq": None, "report_md": "",
                }
            incident.update(updated_at=now, host=host, last_seq=seq)
            events = _select_events(conn, incident)
            incident["event_count"] = len(events)
            incident["threat_count"] = len([e for e in events if _candidate(e)])
            incident["report_md"] = build_report(incident, events)
            _save_incident(conn, incident)
            return incident["id"]
    except Exception as exc:
        print(f"[-] incident report failed: {exc}", flush=True)
        return None


def record_batch(pairs) -> list:
    """Process an ingest batch, rebuilding each incident once per lineage.

    A burst of alerts from one lineage must not rebuild the same report N times;
    the last candidate carries the final event count and snapshot window.
    """
    last_by_key = {}
    for data, seq in pairs:
        if not _candidate(data):
            continue
        host = str(data.get("host") or "unknown")[:128]
        lineage = _as_lineage_id(data.get("lineage_id"))
        if lineage == "unknown":
            lineage = f"unassigned:{host}"
        last_by_key[(lineage, host)] = (data, seq)
    out = []
    for data, seq in last_by_key.values():
        incident_id = record_event(data, seq)
        if incident_id:
            out.append(incident_id)
    return out


def generate_report(lineage_id: str, title: str = None, actor: str = "operator"):
    """Manually create or refresh the recent incident for one lineage."""
    lineage = _as_lineage_id(lineage_id)
    if lineage == "unknown":
        raise ValueError("lineage_id is required")
    now = time.time()
    try:
        with closing(sa.db()) as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE lineage_id=? AND status!='closed' "
                "AND updated_at>=? ORDER BY updated_at DESC LIMIT 1",
                (lineage, now - window_hours() * 3600)).fetchone()
            if row:
                incident = dict(row)
                incident["updated_at"] = now
            else:
                incident = {
                    "id": _new_id(now), "created_at": now, "updated_at": now,
                    "lineage_id": lineage, "host": "unknown", "severity": "INFO",
                    "status": "open", "title": title or f"Manual report for {lineage}",
                    "threat_count": 0, "event_count": 0, "last_seq": None,
                    "report_md": "",
                }
            events = _select_events(conn, incident)
            if events:
                incident["host"] = str(events[-1].get("host") or incident.get("host") or "unknown")
                sev = max((str(e.get("severity") or "INFO").upper() for e in events),
                          key=lambda s: SEVERITY_RANK.get(s, 0))
                if SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(
                        str(incident.get("severity", "")).upper(), 0):
                    incident["severity"] = sev
                if not row and title is None:
                    top = next((e for e in reversed(events) if _candidate(e)), None)
                    if top:
                        incident["title"] = str(
                            top.get("rule_name") or top.get("rule_id")
                            or incident["title"])[:200]
            # even a manual report with zero events gets a valid snapshot
            incident["event_count"] = len(events)
            incident["threat_count"] = len([e for e in events if _candidate(e)])
            incident["report_md"] = build_report(incident, events)
            _save_incident(conn, incident)
            sa.audit(actor, "incident.generate", incident["id"])
            return _public(incident)
    except ValueError:
        raise
    except Exception as exc:
        raise RuntimeError(f"incident generation failed: {exc}") from exc


def regenerate(incident_id: str, actor: str = "operator"):
    with closing(sa.db()) as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not row:
            return None
        incident = dict(row)
        events = _select_events(conn, incident)
        incident["event_count"] = len(events)
        incident["threat_count"] = len([e for e in events if _candidate(e)])
        incident["report_md"] = build_report(incident, events)
        incident["updated_at"] = time.time()
        _save_incident(conn, incident)
        sa.audit(actor, "incident.regenerate", incident_id)
        return _public(incident)


def set_status(incident_id: str, status: str, actor: str = "operator"):
    if status not in INCIDENT_STATUSES:
        raise ValueError("status must be open, acknowledged or closed")
    with closing(sa.db()) as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not row:
            return None
        conn.execute("UPDATE incidents SET status=?, updated_at=? WHERE id=?",
                     (status, time.time(), incident_id))
        conn.commit()
        sa.audit(actor, "incident.status", f"{incident_id} -> {status}")
        row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return _public(dict(row))


def _public(row: dict, include_md: bool = False) -> dict:
    out = {
        "id": row.get("id"), "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"), "lineage_id": row.get("lineage_id"),
        "host": row.get("host"), "severity": row.get("severity"),
        "status": row.get("status"), "title": row.get("title"),
        "threat_count": row.get("threat_count") or 0,
        "event_count": row.get("event_count") or 0,
    }
    if include_md:
        out["report_md"] = row.get("report_md") or ""
    return out


def list_incidents(limit: int = 100, status: str = None) -> list:
    try:
        limit = min(500, max(1, int(limit)))
    except (TypeError, ValueError):
        limit = 100
    with closing(sa.db()) as conn:
        if status:
            rows = conn.execute(
                "SELECT id,created_at,updated_at,lineage_id,host,severity,status,"
                "title,threat_count,event_count FROM incidents WHERE status=? "
                "ORDER BY updated_at DESC LIMIT ?", (status, limit)).fetchall()
        else:
            rows = conn.execute(
                "SELECT id,created_at,updated_at,lineage_id,host,severity,status,"
                "title,threat_count,event_count FROM incidents "
                "ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()
    return [_public(dict(r)) for r in rows]


def open_count() -> int:
    try:
        with closing(sa.db()) as conn:
            return conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status='open'").fetchone()[0]
    except Exception:
        return 0


def get_incident(incident_id: str, include_md: bool = True):
    with closing(sa.db()) as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    return _public(dict(row), include_md=include_md) if row else None


def prune(retention_seconds: float) -> int:
    cutoff = time.time() - max(0.0, float(retention_seconds))
    removed = []
    try:
        with closing(sa.db()) as conn:
            rows = conn.execute("SELECT id FROM incidents WHERE updated_at<?",
                                (cutoff,)).fetchall()
            removed = [r["id"] for r in rows]
            conn.execute("DELETE FROM incidents WHERE updated_at<?", (cutoff,))
            conn.commit()
        for inc_id in removed:
            try:
                os.unlink(os.path.join(reports_dir(), f"{inc_id}.md"))
            except OSError:
                pass
    except Exception:
        pass
    return len(removed)
