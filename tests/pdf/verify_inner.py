"""Report check as a SIGNED-IN user (D-40: /verify needs an account). Runs INSIDE the tester over HTTPS,
trusting only the lab root. Used by tests/pdf/test-pdf.sh and tests/portal/site_inner.py.

  python3 verify_inner.py setup         throwaway doctor e-mail + random password in /tmp/pdfv (password never printed)
  python3 verify_inner.py check <pdf>   sign in, fetch the form token, upload the PDF, print the JSON verdict
"""
import http.client
import json
import os
import re
import secrets
import sys
import uuid

sys.path.insert(0, "/tests/portal")
import portal_inner as pi  # noqa: E402

D = "/tmp/pdfv"


def upload(b: "pi.Browser", path: str, fields: dict, fname: str, data: bytes, accept: str = "application/json"):
    """multipart/form-data POST with the browser's cookies; returns (status, headers, body)."""
    bd = uuid.uuid4().hex
    body = b"".join(f'--{bd}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in fields.items())
    body += (f'--{bd}\r\nContent-Disposition: form-data; name="file"; filename="{fname}"\r\n'
             f'Content-Type: application/pdf\r\n\r\n').encode() + data + f"\r\n--{bd}--\r\n".encode()
    h = {"Host": pi.HOST, "User-Agent": "pdf-tester", "Accept": accept,
         "Content-Type": f"multipart/form-data; boundary={bd}"}
    if b.cookies:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in b.cookies.items())
    c = http.client.HTTPSConnection(pi.HOST, 443, context=pi.CTX, timeout=60)
    c.request("POST", path, body=body, headers=h)
    r = c.getresponse()
    out = r.status, dict((k.lower(), v) for k, v in r.getheaders()), r.read()
    c.close()
    return out


def check_as(b: "pi.Browser", pdf_path: str) -> dict:
    _, _, page = b.get("/verify")
    m = re.search(rb'name="csrf" value="([^"]+)"', page)
    st, _, body = upload(b, "/verify", {"csrf": m.group(1).decode() if m else ""}, os.path.basename(pdf_path),
                         open(pdf_path, "rb").read())
    try:
        return json.loads(body) | {"http": st}
    except ValueError:
        return {"http": st, "error": body[:200].decode(errors="replace")}


def setup() -> None:
    os.makedirs(D, exist_ok=True)
    os.chmod(D, 0o700)
    email = f"pdf-verifier-{secrets.token_hex(3)}@staff.healthandhope.test"
    with open(f"{D}/pw", "w") as f:
        f.write("pdf " + secrets.token_urlsafe(18))
    with open(f"{D}/email", "w") as f:
        f.write(email)
    print("EMAIL " + email)


def check(pdf_path: str) -> None:
    b = pi.Browser()
    c, _, _ = pi.login(b, open(f"{D}/email").read(), open(f"{D}/pw").read())
    if c != 303:
        print(json.dumps({"error": f"sign-in failed (HTTP {c})"}))
        return
    print(json.dumps(check_as(b, pdf_path)))


if __name__ == "__main__":
    {"setup": lambda: setup(), "check": lambda: check(sys.argv[2])}[sys.argv[1]]()
