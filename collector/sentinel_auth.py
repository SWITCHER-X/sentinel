#!/usr/bin/env python3
"""Sentinel — auth + SQLite layer.

One database (/var/lib/sentinel/sentinel.db or fallback next to this file):
  meta      — mode (learn/enforce), schema version
  events    — persisted telemetry
  lineages  — historical lineage trees
  allowlist — hash pins / publisher entries (tiered)
  audit     — who did what, when
  users     — dashboard admins (scrypt)

Auth model (local, single-node):
  • Dashboard: admin credential → signed session cookie (+ CSRF token)
  • Agents:    enrollment key (X-Sentinel-Key header)
  • Secrets come from env (SENTINEL_SESSION_SECRET / SENTINEL_AGENT_KEY /
    SENTINEL_ADMIN_PASSWORD); install.sh generates them.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import struct
import time
import base64
import urllib.parse
from contextlib import closing

# ─── Paths ───
def _default_db_path():
    """State belongs in /var/lib/sentinel (systemd ReadWritePaths). Falls back
    to the module directory for dev runs where that dir doesn't exist."""
    env = os.getenv("SENTINEL_DB_PATH")
    if env:
        return env
    varlib = "/var/lib/sentinel/sentinel.db"
    d = os.path.dirname(varlib)
    if os.path.isdir(d) and os.access(d, os.W_OK):
        return varlib
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "sentinel.db")

_DB_PATH = _default_db_path()
_DB_READY = False

# ─── Database ───
_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  seq INTEGER, ts REAL, type TEXT, severity TEXT, rule_id TEXT, mitre TEXT,
  pid INTEGER, ppid INTEGER, lineage_id TEXT, comm TEXT, binary TEXT,
  cmdline TEXT, user TEXT, host TEXT, killed INTEGER, action TEXT, raw TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_lineage ON events(lineage_id);
CREATE TABLE IF NOT EXISTS lineages (
  lineage_id TEXT PRIMARY KEY, host TEXT, root_pid INTEGER,
  blocked INTEGER DEFAULT 0, trusted INTEGER DEFAULT 0,
  threats INTEGER DEFAULT 0, first_seen REAL, last_seen REAL, nodes TEXT
);
CREATE TABLE IF NOT EXISTS allowlist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tier TEXT NOT NULL,             -- 'hash' | 'publisher' | 'lineage'
  value TEXT NOT NULL,            -- sha256 hex / package name / lineage id
  label TEXT, added_at REAL, added_by TEXT,
  UNIQUE(tier, value)
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS users (
  username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, created_at REAL,
  role TEXT NOT NULL DEFAULT 'admin',
  disabled INTEGER NOT NULL DEFAULT 0,
  totp_secret TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_last_step INTEGER NOT NULL DEFAULT 0,
  recovery_codes TEXT,
  password_changed_at REAL,
  last_login REAL,
  updated_at REAL
);
CREATE TABLE IF NOT EXISTS revoked_sessions (
  jti TEXT PRIMARY KEY, exp REAL
);
CREATE TABLE IF NOT EXISTS sessions (
  jti TEXT PRIMARY KEY, username TEXT, created_at REAL, exp REAL,
  last_seen REAL, ip TEXT, user_agent TEXT, revoked INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(username);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(exp);
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY, created_at REAL, updated_at REAL,
  lineage_id TEXT, host TEXT, severity TEXT, status TEXT DEFAULT 'open',
  title TEXT, threat_count INTEGER DEFAULT 0, event_count INTEGER DEFAULT 0,
  last_seq INTEGER, report_md TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_updated ON incidents(updated_at);
CREATE INDEX IF NOT EXISTS idx_incidents_lineage ON incidents(lineage_id);
"""

_USER_MIGRATIONS = (
    ("role", "TEXT NOT NULL DEFAULT 'admin'"),
    ("disabled", "INTEGER NOT NULL DEFAULT 0"),
    ("totp_secret", "TEXT"),
    ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
    ("totp_last_step", "INTEGER NOT NULL DEFAULT 0"),
    ("recovery_codes", "TEXT"),
    ("password_changed_at", "REAL"),
    ("last_login", "REAL"),
    ("updated_at", "REAL"),
)


def _migrate(conn) -> None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
    for name, ddl in _USER_MIGRATIONS:
        if name not in cols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {name} {ddl}")


def db_path():
    return _DB_PATH


def db_init(path=None):
    """Create schema + enable WAL. Safe to call on every start."""
    p = path or _DB_PATH
    os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    conn = sqlite3.connect(p, timeout=10)
    conn.executescript(_SCHEMA)
    _migrate(conn)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.commit()
    conn.close()
    return p


def db():
    global _DB_READY
    # If the DB file was deleted at runtime (cleanup, tamper), rebuild schema
    if _DB_READY and not os.path.exists(_DB_PATH):
        _DB_READY = False
    if not _DB_READY:
        db_init()
        _DB_READY = True
    conn = sqlite3.connect(_DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=10000")
    try:
        conn.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.Error:
        pass
    return conn


def meta_get(key, default=None):
    with closing(db()) as c:
        row = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default


def meta_set(key, value):
    with closing(db()) as c:
        c.execute("INSERT INTO meta(key,value) VALUES(?,?) "
                  "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))
        c.commit()


def audit(actor, action, detail=""):
    with closing(db()) as c:
        c.execute("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
                  (time.time(), actor, action, str(detail)[:2000]))
        c.commit()


def prune_events(retention_seconds: float) -> int:
    """Delete persisted events older than the retention window; return rows removed."""
    cutoff = time.time() - max(0.0, float(retention_seconds))
    try:
        with closing(db()) as c:
            cur = c.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            c.commit()
            return cur.rowcount or 0
    except sqlite3.Error:
        return 0


def prune_auxiliary(retention_seconds: float) -> None:
    """Bound small operational tables and checkpoint the WAL."""
    cutoff = time.time() - max(0.0, float(retention_seconds))
    try:
        with closing(db()) as c:
            c.execute("DELETE FROM revoked_sessions WHERE exp < ?", (time.time(),))
            c.execute("DELETE FROM sessions WHERE exp < ?", (time.time(),))
            c.execute("DELETE FROM audit WHERE ts < ?", (cutoff,))
            c.commit()
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.Error:
        pass


# ─── Passwords (scrypt — stdlib, no deps) ───
# PHC-style: scrypt$n$r$p$salt$hash. Parameters travel with the hash so they can
# be raised later; needs_rehash() upgrades an account on its next good login.
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 128 * 1024 * 1024
MIN_PASSWORD_LEN = 12
MAX_PASSWORD_LEN = 256
VALID_ROLES = ("admin", "operator", "viewer")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
RECOVERY_CODE_COUNT = 10
_LEGACY_N = 2 ** 14
_dummy_hash = None


def hash_password(password: str, *, n: int = None, r: int = None, p: int = None) -> str:
    n, r, p = n or SCRYPT_N, r or SCRYPT_R, p or SCRYPT_P
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode(), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=SCRYPT_MAXMEM
    )
    return f"scrypt${n}${r}${p}${salt.hex()}${digest.hex()}"


def _parse_hash(stored: str):
    """Return (n, r, p, salt, digest_hex) or None. Accepts the legacy 3-field form."""
    try:
        parts = (stored or "").split("$")
        if not parts or parts[0] != "scrypt":
            return None
        if len(parts) == 6:
            _, n, r, p, salt_hex, digest_hex = parts
            return int(n), int(r), int(p), bytes.fromhex(salt_hex), digest_hex
        if len(parts) == 3:  # legacy BEFORE the upgrade: scrypt$salt$hash
            _, salt_hex, digest_hex = parts
            return _LEGACY_N, SCRYPT_R, SCRYPT_P, bytes.fromhex(salt_hex), digest_hex
    except (ValueError, TypeError):
        return None
    return None


def verify_password(password: str, stored: str) -> bool:
    parsed = _parse_hash(stored)
    if parsed is None:
        return False
    n, r, p, salt, digest_hex = parsed
    try:
        digest = hashlib.scrypt(
            (password or "").encode(), salt=salt, n=n, r=r, p=p, dklen=32,
            maxmem=SCRYPT_MAXMEM,
        )
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


def needs_rehash(stored: str) -> bool:
    parsed = _parse_hash(stored)
    if parsed is None:
        return True
    n, r, p, _, _ = parsed
    return (n, r, p) != (SCRYPT_N, SCRYPT_R, SCRYPT_P)


def _timing_dummy() -> str:
    """A throwaway hash so an unknown username costs the same as a real one."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password(secrets.token_hex(16))
    return _dummy_hash


def _validate_password(password: str) -> None:
    if len(password or "") < MIN_PASSWORD_LEN:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LEN} characters")
    if len(password) > MAX_PASSWORD_LEN:
        raise ValueError(f"password must be at most {MAX_PASSWORD_LEN} characters")


def _validate_username(username: str) -> None:
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        raise ValueError("username must be 1-64 chars of letters, digits, _ . -")


def _validate_role(role: str) -> None:
    if role not in VALID_ROLES:
        raise ValueError("role must be admin, operator or viewer")


def _user_row(username: str):
    with closing(db()) as c:
        return c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def _user_dict(row, safe: bool = True) -> dict:
    d = {
        "username": row["username"],
        "role": row["role"] or "admin",
        "disabled": bool(row["disabled"]),
        "totp_enabled": bool(row["totp_enabled"]),
        "created_at": row["created_at"],
        "last_login": row["last_login"],
        "updated_at": row["updated_at"],
    }
    if not safe:
        d["pw_hash"] = row["pw_hash"]
        d["totp_secret"] = row["totp_secret"]
        d["totp_last_step"] = row["totp_last_step"] or 0
        d["recovery_codes"] = row["recovery_codes"]
    return d


def ensure_user(username: str, password: str, reset: bool = False, role: str = "admin"):
    """Create the bootstrap user, or (with reset=True) reset its password.

    Existing users keep their role and TOTP settings unless explicitly changed.
    """
    if not username:
        raise ValueError("username is required")
    _validate_username(username)
    _validate_password(password or "")
    _validate_role(role)
    now = time.time()
    with closing(db()) as c:
        row = c.execute("SELECT username FROM users WHERE username=?", (username,)).fetchone()
        if row is not None:
            if reset:
                _revoke_user_sessions_conn(c, username)
                c.execute(
                    "UPDATE users SET pw_hash=?, password_changed_at=?, updated_at=? "
                    "WHERE username=?",
                    (hash_password(password), now, now, username))
                c.commit()
            return
        c.execute(
            "INSERT INTO users(username,pw_hash,created_at,role,disabled,totp_enabled,"
            "password_changed_at,updated_at) VALUES(?,?,?,?,0,0,NULL,?)",
            (username, hash_password(password), now, role, now))
        c.commit()


def authenticate(username: str, password: str):
    """Verify a password; return the safe user dict on success (incl. disabled)."""
    if not isinstance(username, str) or not isinstance(password, str) \
            or len(username) > 128 or len(password) > MAX_PASSWORD_LEN:
        verify_password("", _timing_dummy())
        return None
    row = _user_row(username)
    if row is None:
        verify_password(password or "", _timing_dummy())
        return None
    if not verify_password(password or "", row["pw_hash"]):
        return None
    if needs_rehash(row["pw_hash"]):
        try:
            with closing(db()) as c:
                c.execute("UPDATE users SET pw_hash=? WHERE username=?",
                          (hash_password(password), username))
                c.commit()
        except sqlite3.Error:
            pass
    return _user_dict(row)


def user_exists(username: str) -> bool:
    """True when the users table already has this account.

    The hub uses this to keep the plaintext admin password optional after the
    first install: the scrypt hash in SQLite is authoritative."""
    if not username:
        return False
    return db().execute("SELECT 1 FROM users WHERE username=?",
                        (username,)).fetchone() is not None


def check_user(username: str, password: str) -> bool:
    """Constant-work lookup; disabled accounts do not pass."""
    auth = authenticate(username, password)
    return bool(auth and not auth["disabled"])


def get_user(username: str):
    row = _user_row(username)
    return _user_dict(row) if row else None


def record_login(username: str) -> None:
    try:
        with closing(db()) as c:
            c.execute("UPDATE users SET last_login=?, updated_at=? WHERE username=?",
                      (time.time(), time.time(), username))
            c.commit()
    except sqlite3.Error:
        pass


def list_users() -> list:
    with closing(db()) as c:
        rows = c.execute("SELECT * FROM users ORDER BY username").fetchall()
    return [_user_dict(r) for r in rows]


def _enabled_admins(c, excluding: str = None) -> int:
    if excluding:
        return c.execute(
            "SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0 AND username<>?",
            (excluding,)).fetchone()[0]
    return c.execute(
        "SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0").fetchone()[0]


def _guard_last_admin(c, username: str) -> None:
    row = c.execute("SELECT role,disabled FROM users WHERE username=?", (username,)).fetchone()
    if row and row["role"] == "admin" and not row["disabled"]:
        if _enabled_admins(c, excluding=username) == 0:
            raise ValueError("cannot remove the last enabled admin")


def create_user(username: str, password: str, role: str = "viewer",
                actor: str = "admin") -> dict:
    _validate_username(username)
    _validate_password(password or "")
    _validate_role(role)
    now = time.time()
    try:
        with closing(db()) as c:
            c.execute(
                "INSERT INTO users(username,pw_hash,created_at,role,disabled,totp_enabled,"
                "password_changed_at,updated_at) VALUES(?,?,?,?,0,0,NULL,?)",
                (username, hash_password(password), now, role, now))
            c.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError("user already exists") from exc
    audit(actor, "user.create", f"{username} role={role}")
    return get_user(username)


def set_role(username: str, role: str, actor: str = "admin") -> None:
    _validate_role(role)
    with closing(db()) as c:
        row = c.execute("SELECT role FROM users WHERE username=?", (username,)).fetchone()
        if row is None:
            raise ValueError("user not found")
        if role != "admin":
            _guard_last_admin(c, username)
        c.execute("UPDATE users SET role=?, updated_at=? WHERE username=?",
                  (role, time.time(), username))
        c.commit()
    audit(actor, "user.role", f"{username} -> {role}")


def set_disabled(username: str, disabled: bool, actor: str = "admin") -> None:
    with closing(db()) as c:
        row = c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone()
        if row is None:
            raise ValueError("user not found")
        if disabled:
            _guard_last_admin(c, username)
        c.execute("UPDATE users SET disabled=?, updated_at=? WHERE username=?",
                  (1 if disabled else 0, time.time(), username))
        if disabled:
            _revoke_user_sessions_conn(c, username)
        c.commit()
    audit(actor, "user.disable" if disabled else "user.enable", username)


def delete_user(username: str, actor: str = "admin") -> None:
    with closing(db()) as c:
        row = c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone()
        if row is None:
            raise ValueError("user not found")
        _guard_last_admin(c, username)
        _revoke_user_sessions_conn(c, username)
        c.execute("DELETE FROM users WHERE username=?", (username,))
        c.commit()
    audit(actor, "user.delete", username)


def set_password(username: str, password: str, actor: str = "admin",
                 revoke_sessions: bool = True) -> None:
    _validate_password(password or "")
    now = time.time()
    with closing(db()) as c:
        row = c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone()
        if row is None:
            raise ValueError("user not found")
        c.execute(
            "UPDATE users SET pw_hash=?, password_changed_at=?, updated_at=? "
            "WHERE username=?",
            (hash_password(password), now, now, username))
        if revoke_sessions:
            _revoke_user_sessions_conn(c, username)
        c.commit()
    audit(actor, "user.password", username)


# ─── TOTP (RFC 6238, stdlib) + one-time recovery codes ───
def _totp_b32decode(secret: str) -> bytes:
    secret = (secret or "").upper().replace(" ", "")
    return base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8))


def _totp_code(secret: str, step: int) -> str:
    digest = hmac.new(_totp_b32decode(secret), struct.pack(">Q", step),
                      hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{value:06d}"


def verify_totp_code(secret: str, code: str, last_step: int = 0, now: float = None):
    code = str(code or "").strip().replace(" ", "")
    if not secret or len(code) != 6 or not code.isdigit():
        return None
    step = int((time.time() if now is None else now) // 30)
    for candidate in (step - 1, step, step + 1):
        if hmac.compare_digest(_totp_code(secret, candidate), code):
            if candidate <= int(last_step or 0):
                return None   # replay of an already-used window
            return candidate
    return None


def totp_setup(username: str, issuer: str = "SENTINEL") -> dict:
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    with closing(db()) as c:
        row = c.execute("SELECT totp_enabled FROM users WHERE username=?",
                        (username,)).fetchone()
        if row is None:
            raise ValueError("user not found")
        if row["totp_enabled"]:
            raise ValueError("two-factor is already enabled; disable it first")
        c.execute(
            "UPDATE users SET totp_secret=?, totp_enabled=0, totp_last_step=0, "
            "recovery_codes=NULL, updated_at=? WHERE username=?",
            (secret, time.time(), username))
        c.commit()
    label = urllib.parse.quote(f"{issuer}:{username}")
    issuer_q = urllib.parse.quote(issuer)
    uri = (f"otpauth://totp/{label}?secret={secret}&issuer={issuer_q}"
           "&algorithm=SHA1&digits=6&period=30")
    return {"secret": secret, "otpauth_uri": uri, "issuer": issuer}


def _normalize_recovery(code: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", str(code or "")).upper()


def _recovery_hash(code: str) -> str:
    return hashlib.sha256(_normalize_recovery(code).encode()).hexdigest()


def _new_recovery_codes() -> tuple:
    clear, hashed = [], []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = secrets.token_hex(5).upper()
        clear.append(f"{raw[:5]}-{raw[5:]}")
        hashed.append(_recovery_hash(raw))
    return clear, hashed


def totp_enable(username: str, code: str) -> list:
    row = _user_row(username)
    if row is None:
        raise ValueError("user not found")
    if row["totp_enabled"]:
        raise ValueError("two-factor is already enabled")
    if not row["totp_secret"]:
        raise ValueError("run TOTP setup first")
    step = verify_totp_code(row["totp_secret"], code, 0)
    if step is None:
        raise ValueError("invalid authenticator code")
    clear, hashed = _new_recovery_codes()
    with closing(db()) as c:
        c.execute(
            "UPDATE users SET totp_enabled=1, totp_last_step=?, recovery_codes=?, "
            "updated_at=? WHERE username=?",
            (step, json.dumps(hashed), time.time(), username))
        c.commit()
    audit(username, "totp.enable", username)
    return clear


def totp_disable(username: str, actor: str = "admin") -> None:
    with closing(db()) as c:
        c.execute(
            "UPDATE users SET totp_enabled=0, totp_secret=NULL, totp_last_step=0, "
            "recovery_codes=NULL, updated_at=? WHERE username=?",
            (time.time(), username))
        c.commit()
    audit(actor, "totp.disable", username)


def verify_second_factor(username: str, code: str) -> bool:
    row = _user_row(username)
    if row is None or not row["totp_enabled"] or not row["totp_secret"]:
        return False
    raw = str(code or "").strip()
    if len(raw.replace(" ", "")) == 6 and raw.replace(" ", "").isdigit():
        step = verify_totp_code(row["totp_secret"], raw, row["totp_last_step"] or 0)
        if step is None:
            return False
        with closing(db()) as c:
            c.execute("UPDATE users SET totp_last_step=?, updated_at=? WHERE username=?",
                      (step, time.time(), username))
            c.commit()
        return True
    # one-time recovery code
    hashed = _recovery_hash(raw)
    try:
        stored = json.loads(row["recovery_codes"] or "[]")
    except ValueError:
        stored = []
    for i, entry in enumerate(stored):
        if hmac.compare_digest(entry, hashed):
            stored.pop(i)
            with closing(db()) as c:
                c.execute("UPDATE users SET recovery_codes=?, updated_at=? WHERE username=?",
                          (json.dumps(stored), time.time(), username))
                c.commit()
            audit(username, "totp.recovery_used", username)
            return True
    return False


def mfa_challenge(username: str, ttl: int = 300) -> str:
    body = f"mfa1.{int(time.time()) + ttl}.{secrets.token_hex(8)}.{_b64(username.encode())}"
    return f"{body}.{_sign(body)}"


def mfa_verify(token: str):
    if not token:
        return None
    parts = token.split(".")
    if len(parts) != 5 or parts[0] != "mfa1":
        return None
    body = ".".join(parts[:4])
    if not hmac.compare_digest(_sign(body), parts[4]):
        return None
    try:
        exp = int(parts[1])
        if time.time() >= exp:
            return None
        return _unb64(parts[3]).decode() or None
    except (ValueError, UnicodeDecodeError):
        return None


# ─── Sessions (HMAC-signed, stateless) ───
# v2 token: v2.<iat>.<exp>.<idle>.<nonce>.<subject-b64>.<signature>
#   · absolute expiry (exp) and an idle timeout (idle) are both enforced
#   · the subject is carried in the token, so a login names a user
SESSION_TTL = 12 * 3600           # absolute
SESSION_IDLE_TTL = 45 * 60        # no activity for this long -> logout
SESSION_REFRESH_AFTER = 5 * 60    # re-issue the cookie on activity


def _secret():
    secret = os.getenv("SENTINEL_SESSION_SECRET")
    if not secret:
        raise RuntimeError("SENTINEL_SESSION_SECRET must be set in environment")
    return secret.encode()


def _sign(body: str) -> str:
    return hmac.new(_secret(), body.encode(), hashlib.sha256).hexdigest()


def _b64(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def session_create(subject: str = "admin", ttl: int = SESSION_TTL,
                   idle_ttl: int = SESSION_IDLE_TTL, jti: str = None) -> str:
    now = int(time.time())
    nonce = jti or secrets.token_hex(16)
    body = (
        f"v2.{now}.{now + ttl}.{idle_ttl}."
        f"{nonce}.{_b64((subject or 'admin').encode())}"
    )
    return f"{body}.{_sign(body)}"


def _is_revoked(jti: str) -> bool:
    try:
        with closing(db()) as c:
            return c.execute(
                "SELECT 1 FROM revoked_sessions WHERE jti=?", (jti,)
            ).fetchone() is not None
    except sqlite3.Error:
        return False


def session_claims(token: str):
    """Return claims + role/2FA state for a valid, live session, else None."""
    claims = _claims_unrevoked(token)
    if not claims:
        return None
    if claims.get("jti") and _is_revoked(claims["jti"]):
        return None
    try:
        row = _user_row(claims.get("sub") or "")
    except sqlite3.Error:
        return None
    if row is None or row["disabled"]:
        return None
    changed = row["password_changed_at"]
    if changed and claims["iat"] < int(changed):
        return None
    claims["role"] = row["role"] or "admin"
    claims["totp_enabled"] = bool(row["totp_enabled"])
    return claims


def _claims_unrevoked(token: str):
    if not token:
        return None
    parts = token.split(".")

    if len(parts) == 7 and parts[0] == "v2":
        body = ".".join(parts[:6])
        if not hmac.compare_digest(_sign(body), parts[6]):
            return None
        try:
            iat, exp, idle = int(parts[1]), int(parts[2]), int(parts[3])
            subject = _unb64(parts[5]).decode() or "admin"
        except (ValueError, UnicodeDecodeError):
            return None
        now = time.time()
        if now >= exp or now - iat > idle:
            return None
        return {"sub": subject, "iat": iat, "exp": exp, "idle": idle, "jti": parts[4]}

    if len(parts) == 3:  # v1 token issued by an older process
        exp, nonce, sig = parts
        if not hmac.compare_digest(_sign(f"{exp}.{nonce}"), sig):
            return None
        try:
            if int(exp) <= time.time():
                return None
        except ValueError:
            return None
        return {"sub": "admin", "iat": int(time.time()), "exp": int(exp),
                "idle": SESSION_TTL}

    return None


def session_verify(token: str) -> bool:
    return session_claims(token) is not None


def revoke_session(token: str) -> bool:
    """Invalidate one token server-side (logout). Survives cookie theft."""
    claims = _claims_unrevoked(token)
    if not claims or not claims.get("jti"):
        return False
    if _is_revoked(claims["jti"]):
        return False
    try:
        with closing(db()) as c:
            c.execute("INSERT OR REPLACE INTO revoked_sessions(jti, exp) VALUES(?,?)",
                      (claims["jti"], claims["exp"]))
            c.execute("UPDATE sessions SET revoked=1 WHERE jti=?", (claims["jti"],))
            c.execute("DELETE FROM revoked_sessions WHERE exp < ?", (time.time(),))
            c.commit()
        return True
    except sqlite3.Error:
        return False


def session_refresh(token: str):
    """Sliding expiry: hand back a fresh token once it is old enough."""
    claims = session_claims(token)
    if not claims:
        return None
    if time.time() - claims["iat"] < SESSION_REFRESH_AFTER:
        return token
    # Keep the original absolute expiry; only the idle clock slides.
    remaining = int(claims["exp"] - time.time())
    if remaining <= 0:
        return None
    session_touch(claims.get("jti"))
    return session_create(claims.get("sub") or "admin", ttl=remaining,
                          jti=claims.get("jti"))


def session_register(jti: str, username: str, exp: float, ip: str = "",
                     user_agent: str = "") -> None:
    now = time.time()
    with closing(db()) as c:
        c.execute(
            "INSERT INTO sessions(jti,username,created_at,exp,last_seen,ip,user_agent,revoked) "
            "VALUES(?,?,?,?,?,?,?,0) "
            "ON CONFLICT(jti) DO UPDATE SET last_seen=excluded.last_seen, exp=excluded.exp, "
            "ip=excluded.ip, user_agent=excluded.user_agent",
            (jti, username, now, exp, now, ip[:64], (user_agent or "")[:256]))
        c.commit()


def session_touch(jti: str = None) -> None:
    if not jti:
        return
    try:
        with closing(db()) as c:
            c.execute("UPDATE sessions SET last_seen=? WHERE jti=?", (time.time(), jti))
            c.commit()
    except sqlite3.Error:
        pass


def _revoke_user_sessions_conn(c, username: str, except_jti: str = None) -> int:
    now = time.time()
    rows = c.execute(
        "SELECT jti, exp FROM sessions WHERE username=? AND revoked=0 AND exp>?",
        (username, now)).fetchall()
    count = 0
    for r in rows:
        if except_jti and r["jti"] == except_jti:
            continue
        c.execute("INSERT OR REPLACE INTO revoked_sessions(jti, exp) VALUES(?,?)",
                  (r["jti"], r["exp"]))
        c.execute("UPDATE sessions SET revoked=1 WHERE jti=?", (r["jti"],))
        count += 1
    return count


def revoke_user_sessions(username: str, actor: str = "admin",
                         except_jti: str = None) -> int:
    with closing(db()) as c:
        count = _revoke_user_sessions_conn(c, username, except_jti=except_jti)
        c.commit()
    audit(actor, "sessions.revoke_user", f"{username} count={count}")
    return count


def revoke_session_by_jti(jti: str, actor: str = "admin") -> bool:
    if not jti:
        return False
    with closing(db()) as c:
        row = c.execute("SELECT exp FROM sessions WHERE jti=?", (jti,)).fetchone()
        exp = row["exp"] if row else time.time() + SESSION_TTL
        if _is_revoked(jti):
            return False
        c.execute("INSERT OR REPLACE INTO revoked_sessions(jti, exp) VALUES(?,?)",
                  (jti, exp))
        c.execute("UPDATE sessions SET revoked=1 WHERE jti=?", (jti,))
        c.commit()
    audit(actor, "session.revoke", jti)
    return True


def list_sessions(username: str = None) -> list:
    now = time.time()
    with closing(db()) as c:
        if username:
            rows = c.execute(
                "SELECT jti,username,created_at,exp,last_seen,ip,user_agent FROM sessions "
                "WHERE username=? AND exp>? AND revoked=0 AND jti NOT IN "
                "(SELECT jti FROM revoked_sessions) ORDER BY last_seen DESC",
                (username, now)).fetchall()
        else:
            rows = c.execute(
                "SELECT jti,username,created_at,exp,last_seen,ip,user_agent FROM sessions "
                "WHERE exp>? AND revoked=0 AND jti NOT IN "
                "(SELECT jti FROM revoked_sessions) ORDER BY last_seen DESC",
                (now,)).fetchall()
    return [dict(r) for r in rows]


def csrf_for(token: str) -> str:
    """CSRF token derived from the session — no server-side storage."""
    # Derive from the stable session id (jti), not the rotating token string, so
    # a sliding refresh does not invalidate the CSRF token held by the page.
    parts = (token or "").split(".")
    basis = parts[4] if len(parts) == 7 and parts[0] == "v2" else token
    return hmac.new(_secret(), f"csrf:{basis}".encode(), hashlib.sha256).hexdigest()


def csrf_verify(session_token: str, provided: str) -> bool:
    if not session_token:
        return False
    provided = provided or ""
    if hmac.compare_digest(csrf_for(session_token), provided):
        return True
    # Accept the pre-upgrade full-token derivation for an existing session.
    legacy = hmac.new(_secret(), f"csrf:{session_token}".encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(legacy, provided)


# ─── Login rate-limit (per-IP and per-username) ──
# Counters live in-process by default. When a StateBackend is attached (the hub
# attaches one at boot) they are shared, so a multi-worker deployment throttles
# an attacker consistently instead of per worker.
_failures = {}
_user_failures = {}
_state_backend = None


def set_state_backend(backend) -> None:
    """Attach a StateBackend so login throttling is shared across workers."""
    global _state_backend
    _state_backend = backend


def _load_fail(ip):
    if _state_backend is not None:
        return _state_backend.get_login_failures(ip)
    return _failures.get(ip, (0, 0))


def _save_fail(ip, fails, until):
    if _state_backend is not None:
        _state_backend.set_login_failures(ip, fails, until)
    else:
        _failures[ip] = (fails, until)


def _clear_fail(ip: str, username: str = None):
    if _state_backend is not None:
        _state_backend.clear_login_failures(ip, username)
    else:
        _failures.pop(ip, None)
        if username:
            _user_failures.pop(username, None)


def _load_user_fail(username: str):
    """Load failure count and lockout for a username."""
    if _state_backend is not None:
        return _state_backend.get_login_failures(username)
    return _user_failures.get(username, (0, 0.0))


def _save_user_fail(username: str, fails: int, until: float = 0.0):
    if _state_backend is not None:
        _state_backend.set_login_failures(username, fails, until)
    else:
        _user_failures[username] = (fails, until)


LOCK_BASE = 30        # seconds for the 5th consecutive failure
LOCK_MAX = 15 * 60    # cap for repeated failures


def _lockout_seconds(fails: int) -> int:
    return min(LOCK_BASE * (2 ** max(0, fails - 5)), LOCK_MAX)


def login_attempts(ip: str, username: str = None):
    """Returns (allowed, retry_after). 5 failures lock the IP/username out for
    LOCK_BASE seconds, doubling on every further failure up to LOCK_MAX."""
    now = time.time()

    fails, until = _load_fail(ip)
    if until and now < until:
        return False, max(1, int(until - now))
    if until:
        # Lockout elapsed: allow one attempt, keep the failure count so the
        # next failure doubles the wait.
        _save_fail(ip, fails, 0)

    if username:
        u_fails, u_until = _load_user_fail(username)
        if u_until and now < u_until:
            return False, max(1, int(u_until - now))
        if u_until:
            _save_user_fail(username, u_fails, 0)

    return True, 0


def login_fail(ip: str, username: str = None):
    now = time.time()
    fails, _until = _load_fail(ip)
    fails += 1
    _save_fail(ip, fails, now + _lockout_seconds(fails) if fails >= 5 else 0)
    if username:
        u_fails, _u_until = _load_user_fail(username)
        u_fails += 1
        _save_user_fail(username, u_fails,
                        now + _lockout_seconds(u_fails) if u_fails >= 5 else 0)


def login_reset(ip: str, username: str = None):
    _clear_fail(ip, username)


# ─── Allowlist (tiered) + signed distribution ───
def allowlist_add(tier: str, value: str, label: str = "", actor: str = "admin") -> bool:
    if tier not in ("hash", "publisher", "lineage"):
        raise ValueError("tier must be hash|publisher|lineage")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("value is required")
    value = value.strip()
    if tier == "hash":
        value = value.lower()
        if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("hash must be a 64-character sha256 hex digest")
    elif tier == "lineage":
        raw = value[2:] if value.lower().startswith("0x") else value
        if not raw or len(raw) > 16 or any(c not in "0123456789abcdefABCDEF" for c in raw):
            raise ValueError("lineage must be a hex lineage id")
    elif len(value) > 128:
        raise ValueError("publisher value is too long")
    if len(label) > 200:
        raise ValueError("label is too long")
    with closing(db()) as c:
        c.execute("INSERT INTO allowlist(tier,value,label,added_at,added_by) VALUES(?,?,?,?,?) "
                  "ON CONFLICT(tier,value) DO UPDATE SET label=excluded.label",
                  (tier, value, label, time.time(), actor))
        c.commit()
    audit(actor, "allowlist.add", f"{tier}:{value[:24]}")


def allowlist_remove(tier: str, value: str, actor: str = "admin"):
    with closing(db()) as c:
        c.execute("DELETE FROM allowlist WHERE tier=? AND value=?",
                  (tier, value.lower() if tier == "hash" else value))
        c.commit()
    audit(actor, "allowlist.remove", f"{tier}:{value[:24]}")


def allowlist_all() -> list:
    with closing(db()) as c:
        return [dict(r) for r in c.execute(
            "SELECT tier,value,label,added_at,added_by FROM allowlist "
            "ORDER BY tier,value").fetchall()]


def allowlist_secret() -> bytes:
    """Key used to sign the allowlist blob. From env or /etc/sentinel."""
    env_key = os.getenv("SENTINEL_ALLOWLIST_KEY")
    if env_key:
        return env_key.encode()
    path = os.getenv("SENTINEL_ALLOWLIST_KEY_FILE",
                     os.path.join(os.path.dirname(os.path.abspath(__file__)), "allowlist.key"))
    try:
        with open(path) as f:
            key = f.read().strip()
        if key:
            return key.encode()
    except OSError:
        pass
    raise RuntimeError("SENTINEL_ALLOWLIST_KEY must be set in environment")


def allowlist_sign(blob: dict) -> str:
    """Sign the allowlist distribution blob. HMAC now; Ed25519 upgrade point."""
    body = json.dumps(blob, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(allowlist_secret(), body, hashlib.sha256).hexdigest()


def allowlist_verify(blob: dict, signature: str) -> bool:
    return hmac.compare_digest(allowlist_sign(blob), signature or "")
