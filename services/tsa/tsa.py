#!/usr/bin/env python3
"""Dhrubotara lab Time-Stamping Authority (Phase 6, R8, decision D-22).

A minimal RFC 3161 TSA over HTTP for the head-office network only (ho-net; branches cannot reach it).
  POST /       Content-Type: application/timestamp-query  ->  application/timestamp-reply
  GET  /healthz
Each request is answered by `openssl ts -reply` (OpenSSL 3.5) with the TSA key and certificate that
live in the tsa-state volume. The certificate comes from Issuing CA 1 with the critical
extendedKeyUsage timeStamping (profile `tsa`). The TSA key is a SERVICE key: unencrypted, 0600, owned by
this service's user (the same trade-off as nginx, D-08), so timestamps work unattended.

Events go to /tsa/log/tsa-events.jsonl: time, result, serial, hash algorithm. No document content is ever
received: a timestamp query contains only a hash of the signature.
"""
import json
import os
import subprocess
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.environ.get("TSA_DIR", "/tsa")
CONF = os.environ.get("TSA_CONF", "/opt/tsa/tsa.cnf")
PORT = int(os.environ.get("TSA_PORT", "8318"))
MAX_QUERY = 4096                      # a timestamp query is ~100 bytes
LOCK = threading.Lock()               # openssl ts updates a serial file: one reply at a time


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(**fields) -> None:
    os.makedirs(f"{BASE}/log", exist_ok=True)
    with open(f"{BASE}/log/tsa-events.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": now(), "event": "tsa.reply", **fields}) + "\n")


def ready() -> bool:
    return all(os.path.isfile(f"{BASE}/tls/{n}") for n in ("tsa.key", "tsa.pem", "issuing-ca.pem"))


class Handler(BaseHTTPRequestHandler):
    server_version = "dhrubotara-tsa"
    sys_version = ""

    def _send(self, code: int, body: bytes, ctype: str = "text/plain") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if self.path == "/healthz":
            self._send(200 if ready() else 503, b"ok\n" if ready() else b"no TSA certificate installed\n")
        else:
            self._send(404, b"not found\n")

    def do_POST(self):  # noqa: N802
        if self.path != "/":
            return self._send(404, b"not found\n")
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/timestamp-query":
            log(result="refused", reason="wrong content type")
            return self._send(415, b"expected application/timestamp-query\n")
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= MAX_QUERY:
            log(result="refused", reason=f"bad length {length}")
            return self._send(400, b"bad request\n")
        if not ready():
            log(result="refused", reason="TSA certificate not installed")
            return self._send(503, b"TSA not ready\n")
        query = self.rfile.read(length)
        with tempfile.TemporaryDirectory() as tmp, LOCK:
            q, r = f"{tmp}/q.tsq", f"{tmp}/r.tsr"
            with open(q, "wb") as f:
                f.write(query)
            p = subprocess.run(["openssl", "ts", "-reply", "-config", CONF, "-queryfile", q, "-out", r],
                               capture_output=True, text=True)
            if p.returncode != 0 or not os.path.isfile(r):
                log(result="error", reason=(p.stderr or "openssl ts failed").strip().splitlines()[-1][:200])
                return self._send(400, b"timestamp request rejected\n")
            with open(r, "rb") as f:
                reply = f.read()
            info = subprocess.run(["openssl", "ts", "-reply", "-in", r, "-text"], capture_output=True, text=True).stdout
        serial = next((l.split(":", 1)[1].strip() for l in info.splitlines() if l.startswith("Serial number")), "")
        alg = next((l.split(":", 1)[1].strip() for l in info.splitlines() if l.strip().startswith("Hash Algorithm")), "")
        status = "granted" if "Status: Granted" in info else "rejected"
        log(result=status, serial=serial, hash_alg=alg, client=self.client_address[0])
        self._send(200, reply, "application/timestamp-reply")

    def log_message(self, *args):  # access lines go to the JSON event log instead
        pass


if __name__ == "__main__":
    os.makedirs(f"{BASE}/state", exist_ok=True)
    if not os.path.isfile(f"{BASE}/state/serial"):
        with open(f"{BASE}/state/serial", "w") as f:
            f.write("01\n")
    print(f"[tsa] listening on :{PORT}; certificate installed: {ready()}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
