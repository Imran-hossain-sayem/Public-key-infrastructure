#!/usr/bin/env python3
"""Dhrubotara lab OCSP responder (extension X6, decision D-35).

Answers "is this certificate of Issuing CA 1 still good?" (RFC 6960) for the head-office network. nginx asks it
for its own server certificate and STAPLES the answer into every TLS handshake, so browsers do not have to
contact the responder themselves. Branches and the tester can reach it through nginx at
http://ocsp.dhrubotara.test/ (plain HTTP on purpose: OCSP answers are signed, like CRLs).

  POST /                  Content-Type: application/ocsp-request -> application/ocsp-response
  GET  /<base64 request>  (RFC 6960 appendix A.1; used by nginx stapling)
  GET  /healthz

Each request is answered by `openssl ocsp` (OpenSSL 3.5) with a DELEGATED responder key and certificate OCSP-xx
(profile `ocsp`: EKU OCSPSigning + id-pkix-ocsp-nocheck) that live in the ocsp-state volume. The key is a SERVICE
key: unencrypted, 0600, owned by this service's user (same trade-off as nginx and the TSA, D-08/D-22). It is
NOT the issuing-CA key: the responder never sees that key or the CA's state volume.

Status source: the PUBLIC copy of the CA database (index.txt) that the issuing CA exports every minute to the
dashboard-data volume (read-only here). If that copy is older than OCSP_STALE_SEC (default 15 min), the responder
answers "tryLater" instead of claiming "good" from old data (fail safe, D-05 spirit).
Answers are valid for OCSP_VALID_MIN minutes (default 240 = 4 h: nextUpdate), so nginx can keep stapling a
cached answer through a responder outage of up to 4 h.
Events go to /ocsp/log/ocsp-events.jsonl: time, result, serial(s), status(es), client. No other data.
"""
import base64
import json
import os
import subprocess
import tempfile
import threading
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.environ.get("OCSP_DIR", "/ocsp")
FEED = os.environ.get("OCSP_FEED", "/feed")          # dashboard-data (read-only): index.txt, exported_at.txt
PORT = int(os.environ.get("OCSP_PORT", "8080"))
VALID_MIN = int(os.environ.get("OCSP_VALID_MIN", "240"))
STALE_SEC = int(os.environ.get("OCSP_STALE_SEC", "900"))
MAX_REQ = 4096
TRY_LATER = bytes.fromhex("3003 0a01 03".replace(" ", ""))   # OCSPResponse{responseStatus tryLater(3)}
LOCK = threading.Lock()


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(**fields) -> None:
    os.makedirs(f"{BASE}/log", exist_ok=True)
    with open(f"{BASE}/log/ocsp-events.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": now(), "event": "ocsp.reply", **fields}) + "\n")


def ready() -> bool:
    return all(os.path.isfile(f"{BASE}/tls/{n}") for n in ("ocsp.key", "ocsp.pem", "issuing-ca.pem"))


def feed_age() -> int | None:
    try:
        with open(f"{FEED}/exported_at.txt", encoding="utf-8") as f:
            t = datetime.strptime(f.read().strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return int((datetime.now(timezone.utc) - t).total_seconds())
    except (OSError, ValueError):
        return None


class Handler(BaseHTTPRequestHandler):
    server_version = "dhrubotara-ocsp"
    sys_version = ""

    def _send(self, code: int, body: bytes, ctype: str = "text/plain") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if self.path == "/healthz":
            age = feed_age()
            ok = ready() and age is not None and age <= STALE_SEC
            return self._send(200 if ok else 503, (f"ok, status data {age} s old\n" if ok else
                              f"not ready (certificate installed: {ready()}, status data age: {age} s)\n").encode())
        try:
            req = base64.b64decode(urllib.parse.unquote(self.path.lstrip("/")), validate=False)
        except ValueError:
            req = b""
        self.answer(req)

    def do_POST(self):  # noqa: N802
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/ocsp-request":
            log(result="refused", reason="wrong content type", client=self.client_address[0])
            return self._send(415, b"expected application/ocsp-request\n")
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= MAX_REQ:
            log(result="refused", reason=f"bad length {length}", client=self.client_address[0])
            return self._send(400, b"bad request\n")
        self.answer(self.rfile.read(length))

    def answer(self, req: bytes) -> None:
        client = self.client_address[0]
        if not req or len(req) > MAX_REQ:
            log(result="refused", reason="empty or oversized request", client=client)
            return self._send(400, b"bad request\n")
        age = feed_age()
        if not ready() or age is None or age > STALE_SEC:
            log(result="tryLater", reason="responder certificate not installed" if not ready()
                else f"CA status data is {age} s old (limit {STALE_SEC} s)", client=client)
            return self._send(200, TRY_LATER, "application/ocsp-response")
        with tempfile.TemporaryDirectory() as tmp, LOCK:
            q, r = f"{tmp}/q.der", f"{tmp}/r.der"
            with open(q, "wb") as f:
                f.write(req)
            p = subprocess.run(["openssl", "ocsp", "-index", f"{FEED}/index.txt", "-CA", f"{BASE}/tls/issuing-ca.pem",
                                "-rsigner", f"{BASE}/tls/ocsp.pem", "-rkey", f"{BASE}/tls/ocsp.key",
                                "-reqin", q, "-respout", r, "-nmin", str(VALID_MIN)], capture_output=True, text=True)
            if p.returncode != 0 or not os.path.isfile(r):
                log(result="error", reason=((p.stderr or "openssl ocsp failed").strip().splitlines() or ["?"])[-1][:200], client=client)
                return self._send(400, b"OCSP request rejected\n")
            with open(r, "rb") as f:
                resp = f.read()
            txt = subprocess.run(["openssl", "ocsp", "-respin", r, "-resp_text", "-noverify"], capture_output=True, text=True).stdout
        serials = [l.split(":", 1)[1].strip() for l in txt.splitlines() if l.strip().startswith("Serial Number:")]
        states = [l.split(":", 1)[1].strip() for l in txt.splitlines() if l.strip().startswith("Cert Status:")]
        log(result="answered", serials=serials, statuses=states, client=client)
        self._send(200, resp, "application/ocsp-response")

    def log_message(self, *args):  # requests go to the JSON event log instead
        pass


if __name__ == "__main__":
    os.makedirs(f"{BASE}/log", exist_ok=True)
    print(f"[ocsp] listening on :{PORT}; responder certificate installed: {ready()}; answers valid {VALID_MIN} min", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
