"""Dhrubotara PKI lab: synthetic service monitor ("lab-probe"), seen from the branch WAN (the lab's "Internet side").

Every PROBE_INTERVAL_SEC (60 s) it opens real TLS connections to the lab's HTTPS hosts, exactly as a branch PC or a
patient's browser would, and writes what it saw to /probe/health.json for the read-only dashboard.

It ONLY does TLS handshakes and then hangs up: it never sends an HTTP request. So it adds no line to nginx's
access log (the mTLS and revocation tests read the newest access-log line) and it uploads nothing.
It holds NO private key and NO client certificate. Trust anchor: the PUBLIC lab root certificate, accepted only if its
SHA-256 fingerprint matches LAB_ROOT_SHA256 from the ceremony record.

Checks per run (each one a real handshake):
  portal / doctor   default handshake: protocol, cipher, key-exchange group, certificate chain + host name verified
                    against the lab root, days until the server certificate expires, handshake time
  portal (TLS 1.2)  a client that only speaks TLS 1.2 still gets a forward-secret AEAD suite
  portal (classic)  a client without post-quantum support (X25519 only) still connects (X3 fallback)
  upload            the server ASKS for a client certificate (mutual TLS required)
  wrong SNI         an unknown host name is refused during the handshake (TC-03)
"""
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone

OUT = os.environ.get("PROBE_OUT", "/probe")
ROOT = os.environ.get("PROBE_ROOT_CERT", "/pub/certs/root-ca.pem")
WANT_FP = os.environ.get("LAB_ROOT_SHA256", "").replace(":", "").upper()
INTERVAL = int(os.environ.get("PROBE_INTERVAL_SEC", "60"))
HISTORY = 180  # 3 hours of one-minute samples


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(args: list[str], timeout: int = 10) -> tuple[int, str, float]:
    t0 = time.perf_counter()
    try:
        p = subprocess.run(args, input=b"", capture_output=True, timeout=timeout)
        out = (p.stdout + p.stderr).decode("utf-8", "replace")
        rc = p.returncode
    except subprocess.TimeoutExpired:
        out, rc = "timeout", 124
    return rc, out, round((time.perf_counter() - t0) * 1000, 1)


def root_ok() -> tuple[bool, str]:
    rc, out, _ = run(["openssl", "x509", "-in", ROOT, "-noout", "-fingerprint", "-sha256"])
    fp = out.split("=", 1)[-1].strip().replace(":", "").upper() if rc == 0 else ""
    if not fp:
        return False, "lab root certificate not readable"
    if not WANT_FP or fp != WANT_FP:
        return False, "lab root fingerprint does not match the ceremony record"
    return True, "lab root fingerprint matches the ceremony record"


def field(out: str, pattern: str) -> str:
    m = re.search(pattern, out, re.M)
    return m.group(1).strip() if m else ""


def handshake(host: str, extra: list[str] | None = None, sni: str | None = None) -> dict:
    """One TLS handshake with full verification against the lab root. No application data is sent."""
    sni = sni or host
    args = ["openssl", "s_client", "-connect", f"{host}:443", "-servername", sni, "-CAfile", ROOT,
            "-verify_return_error", "-verify_hostname", sni, "-showcerts"] + (extra or [])
    rc, out, ms = run(args)
    r = {"rc": rc, "ms": ms,
         "protocol": field(out, r"^\s*Protocol\s*:\s*(\S+)") or field(out, r"^New, (TLSv[0-9.]+),"),
         "cipher": field(out, r"^\s*Cipher\s*:\s*(\S+)") or field(out, r"Cipher is (\S+)"),
         "group": field(out, r"^Negotiated TLS1\.3 group:\s*(\S+)") or field(out, r"^(?:Server|Peer) Temp Key:\s*([^,\n]+)"),
         "verify": field(out, r"^\s*Verify return code:\s*(\d+ \([^)]*\))"),
         "client_cert_requested": "Acceptable client certificate CA names" in out or "Client Certificate Types" in out}
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    if m:
        p =subprocess.run(["openssl", "x509", "-noout", "-subject", "-enddate", "-ext", "subjectAltName"],
                           input=m.group(0).encode(), capture_output=True, timeout=5)
        info = p.stdout.decode("utf-8", "replace")
        na = field(info, r"^notAfter=(.+)$")
        r["subject_cn"] = field(info, r"CN\s*=\s*([^,\n]+)")
        r["names"] = re.findall(r"DNS:([^,\s]+)", info)
        if na:
            exp = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            r["not_after"] = exp.strftime("%Y-%m-%d")
            r["days_left"] = (exp - datetime.now(timezone.utc)).days
    return r


def check(cid: str, name: str, ok: bool, detail: str, **kw) -> dict:
    return {"id": cid, "name": name, "ok": bool(ok), "detail": detail, **kw}


def probe_once(history: list[dict]) -> dict:
    checks, hosts = [], {}
    rok, rmsg = root_ok()
    checks.append(check("P-00", "Trust anchor", rok, rmsg))
    for h in ("portal.dhrubotara.test", "doctor.dhrubotara.test"):
        r = handshake(h)
        hosts[h] = r
        good = r["rc"] == 0 and r["verify"].startswith("0 ") and r["protocol"] == "TLSv1.3"
        checks.append(check(f"P-{h.split('.')[0]}", f"HTTPS {h}", good,
                            f'{r["protocol"] or "no TLS"}, {r["cipher"] or "-"}, group {r["group"] or "-"}, '
                            f'certificate {"verified" if r["verify"].startswith("0 ") else "NOT verified: " + (r["verify"] or "no answer")}'
                            + (f', expires in {r["days_left"]} days' if "days_left" in r else ""), ms=r["ms"]))
    up = handshake("upload.dhrubotara.test")
    hosts["upload.dhrubotara.test"] = up
    checks.append(check("P-upload", "Branch upload needs a client certificate", up["client_cert_requested"] and up["verify"].startswith("0 "),
                        f'{up["protocol"] or "no TLS"}; server '
                        + ("requests a client certificate (mutual TLS)" if up["client_cert_requested"] else "did NOT request a client certificate"),
                        ms=up["ms"]))
    t12 = handshake("portal.dhrubotara.test", ["-tls1_2"])
    checks.append(check("P-tls12", "TLS 1.2 client gets a strong suite", t12["rc"] == 0 and t12["cipher"].startswith("ECDHE-") and ("GCM" in t12["cipher"] or "CHACHA20" in t12["cipher"]),
                        f'{t12["protocol"] or "refused"}, {t12["cipher"] or "-"} (forward secrecy + AEAD required)'))
    cl = handshake("portal.dhrubotara.test", ["-groups", "X25519"])
    checks.append(check("P-classic", "Client without post-quantum support still connects", cl["rc"] == 0 and cl["group"] != "",
                        f'{cl["protocol"] or "refused"}, group {cl["group"] or "-"}'))
    hosts["portal.dhrubotara.test (classical client)"] = cl
    bad = handshake("portal.dhrubotara.test", sni="wrong.dhrubotara.test")
    checks.append(check("P-sni", "Unknown host name refused in the handshake", bad["rc"] != 0 and not bad.get("subject_cn"),
                        "handshake refused, no certificate shown" if bad["rc"] != 0 else "a certificate WAS presented"))
    history.append({"t": now(), **{k.split(".")[0]: hosts[k]["ms"] for k in ("portal.dhrubotara.test", "doctor.dhrubotara.test", "upload.dhrubotara.test")},
                    "ok": all(c["ok"] for c in checks)})
    del history[:-HISTORY]
    return {"probed_at": now(), "interval_sec": INTERVAL, "vantage": "branch WAN (wan-net), no client certificate",
            "checks": checks, "hosts": hosts, "history": history}


def write(doc: dict) -> None:
    tmp = f"{OUT}/.health.json.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1)
    os.chmod(tmp, 0o644)
    os.replace(tmp, f"{OUT}/health.json")


def main() -> None:
    try:
        with open(f"{OUT}/health.json", encoding="utf-8") as f:
            history = json.load(f).get("history", [])
    except (OSError, ValueError):
        history = []
    print(f"[probe] started: every {INTERVAL}s, handshakes only, results in {OUT}/health.json", flush=True)
    while True:
        doc = probe_once(history)
        write(doc)
        failed = [c["id"] for c in doc["checks"] if not c["ok"]]
        print(f'[probe] {doc["probed_at"]} ' + ("all checks OK" if not failed else "FAILED: " + " ".join(failed)), flush=True)
        if os.environ.get("PROBE_ONCE"):
            return
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
