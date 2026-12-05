"""Dhrubotara branch upload API (Phase 4: behind mutual TLS).

Trust model
-----------
* nginx terminates mutual TLS for upload.dhrubotara.test. It refuses every request without a valid
  branch client certificate (missing, untrusted, expired, wrong type) before it reaches this app.
* nginx passes the VERIFIED identity in X-Client-* headers. It replaces any same-named header the
  client sent, so a branch cannot claim another branch's identity.
* Defence in depth, because the headers are only trustworthy when they come from nginx:
    - requests whose TCP peer is not the nginx container are refused (403), so another container on
      ho-net cannot forge the headers by calling this app directly;
    - X-Client-Verify must be SUCCESS and the CN must look like a branch id (BR-nn or BR-nn-Dnn).
* The branch identity is taken from the CERTIFICATE, never from the request body. A body that names
  a different branch is refused (403) and logged.
* Each upload carries a client-chosen upload_id (UUID). It is stored at most once: a resend of the
  same id returns 200 "duplicate" and stores nothing (safe retries over a flaky branch link, TC-19).

Data is SYNTHETIC lab data only (course spec: no real patient data).
"""
import base64
import hashlib
import json
import os
import re
import socket
import tempfile
import uuid
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import unquote

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

UPLOAD_DIR = "/srv/uploads"
EVENT_LOG = "/var/log/dhrubotara/upload-events.jsonl"
PROXY_HOST = os.environ.get("TRUSTED_PROXY_HOST", "nginx")
BRANCH_CN = re.compile(r"^BR-[0-9]{2}(-D[0-9]{2})?$")

app = FastAPI(
    title="Dhrubotara upload API (lab)",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


class Registration(BaseModel):
    """One synthetic patient registration from a branch."""

    model_config = ConfigDict(extra="forbid")

    upload_id: uuid.UUID
    branch_id: Optional[str] = Field(default=None, max_length=16)
    patient_ref: str = Field(pattern=r"^SYN-[0-9]{6}$")  # synthetic reference, never a real ID
    tests: list[str] = Field(min_length=1, max_length=20)
    collected_at: datetime


def log_event(event: str, **fields) -> None:
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event, **fields}
    line = json.dumps(rec, separators=(",", ":"), default=str)
    print(line, flush=True)
    try:
        with open(EVENT_LOG, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def proxy_addresses() -> set[str]:
    try:
        return {ai[4][0] for ai in socket.getaddrinfo(PROXY_HOST, None)}
    except OSError:
        return set()


def cn_from_dn(dn: str) -> str:
    # nginx $ssl_client_s_dn is RFC 2253: "CN=BR-01,OU=Branch Upload Devices,O=...,C=BD"
    m = re.search(r"(?:^|,)CN=([^,]+)", dn)
    return m.group(1) if m else ""


def cert_sha256(escaped_pem: str) -> str:
    pem = unquote(escaped_pem)
    b64 = "".join(l for l in pem.splitlines() if l and not l.startswith("-----"))
    try:
        der = base64.b64decode(b64, validate=True)
    except ValueError:
        return ""
    return hashlib.sha256(der).hexdigest().upper()


def refuse(status: int, reason: str, request: Request, **fields) -> JSONResponse:
    log_event("upload.rejected", status=status, reason=reason,
              request_id=request.headers.get("x-request-id", ""), peer=request.client.host if request.client else "",
              **fields)
    return JSONResponse({"status": "rejected", "reason": reason}, status_code=status)


@app.get("/healthz")
def healthz() -> dict:
    return {"service": "upload-app", "status": "ok", "phase": 4}


@app.get("/stats")
def stats() -> dict:
    """Stored-upload count. Used by the R6 tests to show that rejected uploads store nothing."""
    try:
        count = sum(1 for e in os.scandir(UPLOAD_DIR) if e.is_file() and e.name.endswith(".json"))
    except FileNotFoundError:
        count = 0
    return {"service": "upload-app", "stored_uploads": count}


@app.post("/upload")
async def upload(request: Request):
    peer = request.client.host if request.client else ""
    if peer not in proxy_addresses():
        return refuse(403, "request did not come through the TLS front end", request)

    verify = request.headers.get("x-client-verify", "")
    dn = request.headers.get("x-client-dn", "")
    serial = request.headers.get("x-client-serial", "")
    branch = cn_from_dn(dn)
    if verify != "SUCCESS" or not BRANCH_CN.match(branch):
        return refuse(403, "no verified branch certificate", request, client_verify=verify, client_dn=dn)
    ident = {"branch": branch, "cert_serial": serial,
             "cert_sha256": cert_sha256(request.headers.get("x-client-cert", ""))}

    try:
        reg = Registration.model_validate_json(await request.body())
    except ValidationError as exc:
        return refuse(422, f"invalid registration ({exc.error_count()} error(s))", request, **ident)
    if reg.branch_id is not None and reg.branch_id != branch:
        return refuse(403, f"body claims branch {reg.branch_id} but the certificate is {branch}", request, **ident)

    os.makedirs(UPLOAD_DIR, exist_ok=True)
    final = os.path.join(UPLOAD_DIR, f"{reg.upload_id}.json")
    record = {
        "upload_id": str(reg.upload_id),
        "received_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "request_id": request.headers.get("x-request-id", ""),
        **ident,
        "registration": json.loads(reg.model_dump_json(exclude={"upload_id", "branch_id"})),
    }
    # Write to a temp file, then link() it into place: link fails if the id already exists,
    # so two concurrent resends can never both store (exactly-once per upload_id).
    fd, tmp = tempfile.mkstemp(dir=UPLOAD_DIR, prefix=".incoming-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(record, fh, separators=(",", ":"))
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.link(tmp, final)
        except FileExistsError:
            log_event("upload.duplicate", upload_id=str(reg.upload_id), request_id=record["request_id"], **ident)
            return JSONResponse({"status": "duplicate", "upload_id": str(reg.upload_id)}, status_code=200)
    finally:
        os.unlink(tmp)

    log_event("upload.accepted", upload_id=str(reg.upload_id), request_id=record["request_id"], **ident)
    return JSONResponse({"status": "stored", "upload_id": str(reg.upload_id), "branch": branch}, status_code=201)
