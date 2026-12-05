"""Portal authentication helpers (Phase 9a, D-36): passwords, sessions, CSRF tokens, throttling.

Passwords   scrypt (N=2^14, r=8, p=1, 16-byte random salt, 32-byte output); compared in constant time. Policy:
            10..128 characters, not a common password, not built from the e-mail name; no composition rules.
            Unknown accounts are checked against a dummy hash so a wrong e-mail takes as long as a wrong password.
Sessions    32 random bytes in cookie __Host-dd_session (Secure, HttpOnly, SameSite=Strict, Path=/); the database
            keeps only SHA-256(token). New token at every sign-in. Ends after 30 min idle or 8 h in total, or at
            sign-out (deleted on the server, so a copied cookie stops working).
CSRF        every form carries HMAC(server key, session) (signed-in) or HMAC(server key, anonymous cookie
            __Host-dd_csrf) (sign-in / registration); a POST without the right token, or with a foreign Origin,
            is refused. SameSite=Strict is a second layer.
Throttling  5 wrong passwords lock the account for 15 min; more than 20 failures from one address in 10 min
            block further attempts from it. The message is always the same, so it reveals neither.
"""
import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque

SESSION_COOKIE = "__Host-dd_session"
ANON_COOKIE = "__Host-dd_csrf"
IDLE_SEC = 30 * 60
ABSOLUTE_SEC = 8 * 3600
LOCK_AFTER = 5
LOCK_SEC = 15 * 60
IP_WINDOW_SEC = 600
IP_MAX_FAILS = 20

N, R, P = 2 ** 14, 8, 1

COMMON = {
    "password", "password1", "password12", "password123", "passw0rd", "12345678", "123456789", "1234567890",
    "0123456789", "qwerty123", "qwertyuiop", "iloveyou", "admin123", "administrator", "welcome1", "welcome123",
    "letmein123", "abc12345", "abcd1234", "11111111", "00000000", "1q2w3e4r5t", "dhrubotara", "dhrubotara1",
    "bangladesh", "bangladesh1", "dhaka12345", "doctor123", "patient123", "changeme", "changeme123",
}


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=N, r=R, p=P, dklen=32)
    return f"scrypt${N}${R}${P}${salt.hex()}${dk.hex()}"


DUMMY_HASH = hash_password(secrets.token_hex(16))


def check_password(pw: str, stored: str | None) -> bool:
    try:
        kind, n, r, p, salt, dk = (stored or DUMMY_HASH).split("$")
        assert kind == "scrypt"
        got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=len(dk) // 2)
    except (ValueError, AssertionError):
        return False
    return hmac.compare_digest(got.hex(), dk) and stored is not None


def password_problem(pw: str, email: str) -> str | None:
    if len(pw) < 10:
        return "Use at least 10 characters. A short sentence you can remember works well."
    if len(pw) > 128:
        return "Use at most 128 characters."
    low = pw.lower()
    if low in COMMON or low.rstrip("0123456789!@#.") in COMMON:
        return "This password is on the list of commonly used passwords. Choose another one."
    if len(set(pw)) < 5:
        return "This password repeats too few characters. Choose another one."
    local = email.split("@")[0].lower()
    if len(local) >= 4 and local in low:
        return "Do not build your password from your e-mail address."
    return None


EMAIL_RE = re.compile(r"^[a-z0-9._%+-]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$")
NAME_RE = re.compile(r"^[^\W\d_][^\W\d_ .'\-]*(?:[ .'\-]+[^\W\d_]+)*\.?$")
PHONE_RE = re.compile(r"^\+?[0-9 ]{7,20}$")


def token_hash(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


def csrf_for(key: str, binding: str) -> str:
    return hmac.new(key.encode(), binding.encode(), hashlib.sha256).hexdigest()[:40]


def csrf_ok(key: str, binding: str, sent: str) -> bool:
    return bool(binding) and bool(sent) and hmac.compare_digest(csrf_for(key, binding), sent)


class IpThrottle:
    def __init__(self):
        self._fails: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def _trim(self, q: deque) -> None:
        cut = time.time() - IP_WINDOW_SEC
        while q and q[0] < cut:
            q.popleft()

    def blocked(self, ip: str) -> bool:
        with self._lock:
            q = self._fails[ip]
            self._trim(q)
            return len(q) >= IP_MAX_FAILS

    def fail(self, ip: str) -> None:
        with self._lock:
            q = self._fails[ip]
            self._trim(q)
            q.append(time.time())


ip_throttle = IpThrottle()
