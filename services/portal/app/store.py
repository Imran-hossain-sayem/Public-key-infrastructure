"""Portal accounts store (Phase 9a, D-36). Fictional organization, synthetic data only.

  * SQLite database in the portal-data volume (/data/portal.db, 0600): users, sessions, report access, meta.
    Passwords are stored only as scrypt hashes (security.py); session tokens only as SHA-256 hashes.
  * Security audit log /var/log/dhrubotara/portal-audit.jsonl: one JSON line per event, hash-chained like the
    X4 issuance log (hash = sha256(prev_hash | canonical JSON)), so a deleted or edited line is detectable.
    Never logged: passwords, session tokens, report contents. Written by the web app AND the admin CLI;
    an exclusive file lock keeps the chain intact across both processes.
"""
import fcntl
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone

DB = os.environ.get("PORTAL_DB", "/data/portal.db")
AUDIT = os.environ.get("PORTAL_AUDIT", "/var/log/dhrubotara/portal-audit.jsonl")
GENESIS = "0" * 64

ROLES = {  # role -> (display name, home page)
    "patient": ("Patient", "/patient"),
    "doctor": ("Doctor", "/doctor"),
    "lab_staff": ("Diagnostic staff", "/staff"),
    "branch_staff": ("Branch staff", "/branch"),
    "security_admin": ("Security administrator", "/admin"),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, full_name TEXT NOT NULL, phone TEXT,
  role TEXT NOT NULL, pw_hash TEXT NOT NULL, created_at INTEGER NOT NULL, created_by TEXT NOT NULL,
  failed INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0,
  last_login_at INTEGER, last_login_ip TEXT, prev_login_at INTEGER, prev_login_ip TEXT);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL, ip TEXT);
CREATE TABLE IF NOT EXISTS report_access(
  report_id TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  granted_by TEXT NOT NULL, granted_at INTEGER NOT NULL, PRIMARY KEY(report_id, user_id));
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""

_lock = threading.RLock()
os.umask(0o077)  # database, WAL files and audit log readable only by the portal user


def now() -> int:
    return int(time.time())


def iso(ts: int | None = None) -> str:
    return datetime.fromtimestamp(ts if ts is not None else time.time(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect() -> sqlite3.Connection:
    c = sqlite3.connect(DB, timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA busy_timeout=10000")
    return c


def init() -> None:
    with _lock:
        c = connect()
        try:
            c.executescript(SCHEMA)
            c.execute("PRAGMA journal_mode=WAL")
            _migrate(c)
            if not c.execute("SELECT 1 FROM meta WHERE k='csrf_key'").fetchone():
                c.execute("INSERT INTO meta VALUES('csrf_key', ?)", (secrets.token_hex(32),))
        finally:
            c.close()


def _migrate(c: sqlite3.Connection) -> None:
    """Phase 9b columns: users.branch (branch staff: BR-nn), sessions.bound (device certificate serial)."""
    if "branch" not in {r[1] for r in c.execute("PRAGMA table_info(users)")}:
        c.execute("ALTER TABLE users ADD COLUMN branch TEXT")
    if "bound" not in {r[1] for r in c.execute("PRAGMA table_info(sessions)")}:
        c.execute("ALTER TABLE sessions ADD COLUMN bound TEXT")


def meta(c: sqlite3.Connection, k: str) -> str:
    row = c.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return row["v"] if row else ""


# ---- hash-chained audit log -----------------------------------------------------------------------------

def canon(rec: dict) -> str:
    return json.dumps({k: v for k, v in rec.items() if k != "hash"}, sort_keys=True, separators=(",", ":"))


def _last(fh) -> tuple[str, int]:
    fh.seek(0, os.SEEK_END)
    size = fh.tell()
    if size == 0:
        return GENESIS, 0
    fh.seek(max(0, size - 16384))
    lines = [ln for ln in fh.read().splitlines() if ln.strip()]
    try:
        rec = json.loads(lines[-1])
        return rec["hash"], int(rec["seq"])
    except (IndexError, ValueError, KeyError):
        return "BROKEN", -1  # an unreadable tail is itself evidence of tampering; keep appending, verify flags it


def audit(event: str, **fields) -> None:
    """Append one event. Never raises: a logging problem must not lock users out, but it is printed."""
    try:
        with _lock, open(AUDIT, "a+", encoding="utf-8") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            prev, seq = _last(fh)
            rec = {"seq": seq + 1, "ts": iso(), "event": event, **fields, "prev": prev}
            rec["hash"] = hashlib.sha256(f"{prev}|{canon(rec)}".encode()).hexdigest()
            fh.seek(0, os.SEEK_END)
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as e:
        print(f"AUDIT WRITE FAILED: {event}: {e}", flush=True)


def verify_audit(path: str = AUDIT) -> tuple[bool, int, str]:
    """(ok, number of entries, head hash or the first problem)."""
    prev, n = GENESIS, 0
    try:
        with open(path, encoding="utf-8") as fh:
            for i, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                rec = json.loads(line)
                if rec.get("prev") != prev:
                    return False, n, f"entry {i}: prev does not match the previous entry's hash"
                if hashlib.sha256(f"{prev}|{canon(rec)}".encode()).hexdigest() != rec.get("hash"):
                    return False, n, f"entry {i}: content changed (hash mismatch)"
                if rec.get("seq") != n + 1:
                    return False, n, f"entry {i}: sequence {rec.get('seq')} where {n + 1} was expected"
                prev, n = rec["hash"], n + 1
    except FileNotFoundError:
        return True, 0, GENESIS
    except ValueError:
        return False, n, f"entry {n + 1}: not valid JSON"
    return True, n, prev


# ---- users and report access --------------------------------------------------------------------------------

def user_by_email(c: sqlite3.Connection, email: str):
    return c.execute("SELECT * FROM users WHERE email=?", (email.strip().lower(),)).fetchone()


def user_by_id(c: sqlite3.Connection, uid: int):
    return c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def create_user(c: sqlite3.Connection, email: str, full_name: str, phone: str, role: str, pw_hash: str,
                created_by: str, branch: str | None = None) -> int | None:
    """Returns the new id, or None if the email is already registered."""
    assert role in ROLES
    try:
        cur = c.execute("INSERT INTO users(email, full_name, phone, role, pw_hash, created_at, created_by, branch) "
                        "VALUES(?,?,?,?,?,?,?,?)", (email.strip().lower(), full_name, phone or None, role, pw_hash,
                                                    now(), created_by, branch))
        return cur.lastrowid
    except sqlite3.IntegrityError:
        return None


def set_branch(c: sqlite3.Connection, uid: int, branch: str) -> None:
    """A patient's home branch (BR-nn). For branch staff the branch is set by an administrator, never here."""
    c.execute("UPDATE users SET branch=? WHERE id=? AND role='patient'", (branch, uid))


def reports_of(c: sqlite3.Connection, uid: int) -> list[str]:
    return [r["report_id"] for r in c.execute(
        "SELECT report_id FROM report_access WHERE user_id=? ORDER BY report_id", (uid,))]


def has_access(c: sqlite3.Connection, uid: int, rid: str) -> bool:
    return c.execute("SELECT 1 FROM report_access WHERE user_id=? AND report_id=?", (uid, rid)).fetchone() is not None


def grant(c: sqlite3.Connection, rid: str, uid: int, by: str) -> bool:
    cur = c.execute("INSERT OR IGNORE INTO report_access VALUES(?,?,?,?)", (rid, uid, by, now()))
    return cur.rowcount == 1


def holders(c: sqlite3.Connection, rid: str) -> list:
    """Every account that can open a report (patients it was released to, doctors it was shared with)."""
    return c.execute("SELECT u.id, u.full_name, u.email, u.role, u.branch, a.granted_by, a.granted_at FROM report_access a "
                     "JOIN users u ON u.id = a.user_id WHERE a.report_id=? ORDER BY u.role DESC, u.full_name", (rid,)).fetchall()


def ungrant(c: sqlite3.Connection, rid: str, uid: int) -> bool:
    return c.execute("DELETE FROM report_access WHERE report_id=? AND user_id=?", (rid, uid)).rowcount == 1


def doctors(c: sqlite3.Connection) -> list:
    return c.execute("SELECT id, full_name FROM users WHERE role='doctor' AND disabled=0 ORDER BY full_name").fetchall()
