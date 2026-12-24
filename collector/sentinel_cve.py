"""Global CVE intelligence definitions (CISA KEV catalog) for SENTINEL.

The updater fetches the public "Known Exploited Vulnerabilities" catalog, validates
and normalizes it, and atomically replaces a local definitions file. It is
advisory intelligence only: shipped detection rules remain curated and are never
auto-generated from an external feed (that would create false positives).

Configuration (environment):
  SENTINEL_CVE_FEED_URL       feed URL (default CISA KEV JSON)
  SENTINEL_CVE_DEFINITIONS    local definitions file (default /var/lib/sentinel/cve_definitions.json)
  SENTINEL_CVE_UPDATE_HOURS   freshness window in hours (default 12)
  SENTINEL_CVE_TIMEOUT        HTTP timeout seconds (default 20)
"""
import copy
import json
import os
import re
import threading
import time
import urllib.request

DEFAULT_FEED_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
                    "known_exploited_vulnerabilities.json")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_FEED_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 20000
SCHEMA = 1

_LOCK = threading.RLock()
_UPDATE_LOCK = threading.Lock()
_CACHE = {"path": None, "mtime": None, "size": None, "data": None}


class CveUpdateError(RuntimeError):
    pass


def feed_url():
    return os.getenv("SENTINEL_CVE_FEED_URL", DEFAULT_FEED_URL)


def definitions_path():
    env = os.getenv("SENTINEL_CVE_DEFINITIONS")
    if env:
        return env
    varlib = "/var/lib/sentinel/cve_definitions.json"
    if os.path.isdir(os.path.dirname(varlib)) and os.access(
            os.path.dirname(varlib), os.W_OK):
        return varlib
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "cve_definitions.json")


def update_hours():
    try:
        return max(0.0, float(os.getenv("SENTINEL_CVE_UPDATE_HOURS", "12")))
    except ValueError:
        return 12.0


def _text(value, limit=600):
    if value is None:
        return ""
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    return text[:limit]


def _list_text(value, limit=10):
    if not isinstance(value, list):
        return []
    return [_text(x, 80) for x in value[:limit] if _text(x, 80)]


def normalize_kev(payload, source=None):
    """Validate/normalize a CISA KEV JSON document into our definitions schema."""
    if not isinstance(payload, dict):
        raise CveUpdateError("feed is not a JSON object")
    items = payload.get("vulnerabilities")
    if not isinstance(items, list):
        raise CveUpdateError("feed has no vulnerabilities list")
    if len(items) > MAX_ENTRIES:
        raise CveUpdateError(f"feed has too many entries ({len(items)})")
    entries = []
    seen = set()
    skipped = 0
    for item in items:
        if not isinstance(item, dict):
            skipped += 1
            continue
        cve = _text(item.get("cveID"), 32).upper()
        if not CVE_RE.match(cve) or cve in seen:
            skipped += 1
            continue
        seen.add(cve)
        entries.append({
            "cve": cve,
            "vendor": _text(item.get("vendorProject"), 160),
            "product": _text(item.get("product"), 160),
            "name": _text(item.get("vulnerabilityName"), 400),
            "date_added": _text(item.get("dateAdded"), 32),
            "due_date": _text(item.get("dueDate"), 32),
            "ransomware": _text(item.get("knownRansomwareCampaignUse"), 32),
            "forensic_triage": _text(item.get("forensicTriage"), 16),
            "required_action": _text(item.get("requiredAction"), 1200),
            "description": _text(item.get("shortDescription"), 1200),
            "notes": _text(item.get("notes"), 1200),
            "cwes": _list_text(item.get("cwes")),
        })
    if not entries:
        raise CveUpdateError("feed contains no valid CVE entries")
    return {
        "schema": SCHEMA,
        "source": source or feed_url(),
        "fetched_at": time.time(),
        "title": _text(payload.get("title"), 200),
        "catalog_version": _text(payload.get("catalogVersion"), 64),
        "date_released": _text(payload.get("dateReleased"), 64),
        "reported_count": payload.get("count"),
        "count": len(entries),
        "skipped": skipped,
        "entries": entries,
    }


def fetch_feed(url=None, timeout=None):
    url = url or feed_url()
    try:
        timeout = float(timeout if timeout is not None
                        else os.getenv("SENTINEL_CVE_TIMEOUT", "20"))
    except ValueError:
        timeout = 20.0
    req = urllib.request.Request(url, headers={
        "User-Agent": "Sentinel-CVE-Updater/1.0",
        "Accept": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=max(1.0, timeout)) as resp:
            raw = resp.read(MAX_FEED_BYTES + 1)
    except Exception as exc:
        raise CveUpdateError(f"cannot fetch CVE feed: {exc}") from exc
    if len(raw) > MAX_FEED_BYTES:
        raise CveUpdateError("CVE feed exceeds the size limit")
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise CveUpdateError(f"CVE feed is not valid JSON: {exc}") from exc


def _atomic_write(path, data):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}.{time.time_ns()}"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, separators=(",", ":"), ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, 0o644)
        except OSError:
            pass
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def load_definitions(path=None):
    path = path or definitions_path()
    try:
        st = os.stat(path)
    except OSError:
        return {"schema": SCHEMA, "count": 0, "entries": [],
                "source": None, "fetched_at": None}
    with _LOCK:
        if (_CACHE["path"] == path and _CACHE["mtime"] == st.st_mtime_ns
                and _CACHE["size"] == st.st_size and _CACHE["data"] is not None):
            return _CACHE["data"]
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {"schema": SCHEMA, "count": 0, "entries": [],
                "source": None, "fetched_at": None}
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        return {"schema": SCHEMA, "count": 0, "entries": [],
                "source": None, "fetched_at": None}
    with _LOCK:
        _CACHE.update(path=path, mtime=st.st_mtime_ns, size=st.st_size, data=data)
    return data


def summary(path=None):
    data = load_definitions(path)
    return {
        "schema": data.get("schema", SCHEMA),
        "source": data.get("source"),
        "fetched_at": data.get("fetched_at"),
        "catalog_version": data.get("catalog_version"),
        "date_released": data.get("date_released"),
        "count": len(data.get("entries") or []),
        "skipped": data.get("skipped", 0),
    }


def search(query="", limit=50, offset=0, path=None):
    data = load_definitions(path)
    entries = data.get("entries") or []
    q = (query or "").strip().lower()
    if q:
        entries = [e for e in entries if q in " ".join(str(e.get(k, "")) for k in (
            "cve", "vendor", "product", "name", "description", "required_action")).lower()]
    try:
        offset = max(0, int(offset))
    except (TypeError, ValueError):
        offset = 0
    try:
        limit = min(200, max(1, int(limit)))
    except (TypeError, ValueError):
        limit = 50
    page = entries[offset:offset + limit]
    return {**summary(path), "total": len(entries), "offset": offset,
            "limit": limit, "entries": copy.deepcopy(page)}


def update_definitions(force=False, url=None, timeout=None, path=None):
    """Fetch + validate + atomically replace definitions. Keeps old data on failure."""
    path = path or definitions_path()
    with _UPDATE_LOCK:
        if not force:
            current = load_definitions(path)
            fetched = current.get("fetched_at")
            if fetched and time.time() - float(fetched) < update_hours() * 3600:
                return {"status": "fresh", **summary(path)}
        payload = fetch_feed(url, timeout)
        data = normalize_kev(payload, url)
        with _LOCK:
            _atomic_write(path, data)
            _CACHE.update(path=path, mtime=None, size=None, data=None)
        return {"status": "updated", **summary(path)}


def update_if_due(url=None, timeout=None, path=None, hours=None):
    try:
        max_age = update_hours() if hours is None else max(0.0, float(hours))
    except ValueError:
        max_age = update_hours()
    path = path or definitions_path()
    current = load_definitions(path)
    fetched = current.get("fetched_at")
    if fetched and max_age > 0 and time.time() - float(fetched) < max_age * 3600:
        return {"status": "fresh", **summary(path)}
    return update_definitions(force=True, url=url, timeout=timeout, path=path)
