"""Extension X6: client-side measurements, run INSIDE the tester container (branch WAN).

  python3 ocsp_inner.py staple <label> <n>        n TLS handshakes to portal with -status: staple present? status? time
  python3 ocsp_inner.py query  <label> <serial>   one direct OCSP query to http://ocsp.dhrubotara.test/ for a serial
  python3 ocsp_inner.py first-staple <seconds>    handshake once a second until a staple appears (or the time is up)
Prints one line per result; the host script (test-ocsp.sh) turns them into PASS/FAIL. Public material only.
"""
import re
import statistics
import subprocess
import sys
import time
import urllib.request

PORTAL = "portal.dhrubotara.test"
D = "/tmp/x6"


def sh(args: list[str], timeout: int = 15) -> tuple[int, str, float]:
    t = time.perf_counter()
    try:
        p = subprocess.run(args, input=b"", capture_output=True, timeout=timeout)
        out, rc = (p.stdout + p.stderr).decode("utf-8", "replace"), p.returncode
    except subprocess.TimeoutExpired:
        out, rc = "timeout", 124
    return rc, out, (time.perf_counter() - t) * 1000


def setup() -> None:
    import os
    os.makedirs(D, exist_ok=True)
    for name in ("root-ca.pem", "issuing-ca.pem", "ca-chain.pem"):
        urllib.request.urlretrieve(f"http://ca.dhrubotara.test/certs/{name}", f"{D}/{name}")


def handshake() -> dict:
    rc, out, ms = sh(["openssl", "s_client", "-connect", f"{PORTAL}:443", "-servername", PORTAL, "-CAfile", f"{D}/root-ca.pem",
                      "-verify_return_error", "-status"])
    stapled = "OCSP Response Status: successful" in out
    st = re.search(r"Cert Status: (\w+)", out)
    nu = re.search(r"Next Update: (.+)", out)
    return {"ok": rc == 0 and "Verify return code: 0" in out, "stapled": stapled, "status": st.group(1) if st else "-",
            "next": nu.group(1).strip() if nu else "", "ms": ms, "none": "OCSP response: no response sent" in out}


def staple(label: str, n: int) -> None:
    r = [handshake() for _ in range(n)]
    times = [x["ms"] for x in r]
    good = sum(1 for x in r if x["stapled"] and x["status"] == "good")
    print(f"RESULT staple {label} handshakes_ok={sum(x['ok'] for x in r)}/{n} stapled_good={good}/{n} "
          f"no_staple={sum(x['none'] for x in r)}/{n} median_ms={statistics.median(times):.1f} "
          f"min_ms={min(times):.1f} max_ms={max(times):.1f} next_update='{r[-1]['next']}'")


def query(label: str, serial: str) -> None:
    rc, out, ms = sh(["openssl", "ocsp", "-issuer", f"{D}/issuing-ca.pem", "-serial", f"0x{serial}",
                      "-url", "http://ocsp.dhrubotara.test/", "-CAfile", f"{D}/ca-chain.pem", "-timeout", "8", "-resp_text"], timeout=20)
    st = re.search(r"0x[0-9A-Fa-f]+: (\w+)", out)
    reason = re.search(r"Reason: (\w+)", out)
    signer = re.search(r"Responder Id: (.+)", out)
    verified = "Response verify OK" in out
    print(f"RESULT query {label} serial={serial[:16]} status={st.group(1) if st else 'none'} "
          f"reason={reason.group(1) if reason else '-'} verified={verified} ms={ms:.0f} rc={rc} "
          f"responder='{signer.group(1).strip() if signer else '-'}' error='{'' if st else (out.strip().splitlines() or ['?'])[-1][:120]}'")


def first_staple(limit: int) -> None:
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < limit:
        h = handshake()
        if h["stapled"] and h["status"] == "good":
            print(f"RESULT first-staple seconds={time.perf_counter() - t0:.1f}")
            return
        time.sleep(1)
    print(f"RESULT first-staple seconds=none limit={limit}")


if __name__ == "__main__":
    setup()
    cmd = sys.argv[1]
    if cmd == "staple":
        staple(sys.argv[2], int(sys.argv[3]))
    elif cmd == "query":
        query(sys.argv[2], sys.argv[3])
    elif cmd == "first-staple":
        first_staple(int(sys.argv[2]))
