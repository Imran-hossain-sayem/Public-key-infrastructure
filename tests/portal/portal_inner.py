"""Phase 9a (TC-28): portal accounts and role-based access, client side. Runs INSIDE the tester (branch WAN),
over HTTPS to portal.dhrubotara.test, trusting only the lab root.

  python3 portal_inner.py setup     make throwaway synthetic accounts' e-mails + random passwords (/tmp/p9, never printed)
  python3 portal_inner.py stage1    public pages, registration rules, sign-in, cookies, roles, CSRF, forged session
  python3 portal_inner.py stage2    (after the host released R-0001 to patient A) own report, verify, other patient
                                    refused, sign-out, lockout
  python3 portal_inner.py stage3    (after the host unlocked B and created a doctor) unlock works, doctor role
Prints "PASS ..." / "FAIL ..." lines; the host script counts them. Passwords are never printed.
"""
import http.client
import json
import os
import re
import secrets
import ssl
import sys
import urllib.parse

HOST = "portal.dhrubotara.test"
CA = "/tester/trust/root-ca.pem"
D = "/tmp/p9"
CTX = ssl.create_default_context(cafile=CA)


def say(ok: bool, msg: str) -> None:
    print(("PASS  " if ok else "FAIL  ") + msg, flush=True)


class Browser:
    """Tiny HTTPS client with a cookie jar that keeps the raw Set-Cookie headers (to check their flags)."""

    def __init__(self):
        self.cookies: dict[str, str] = {}
        self.raw_set_cookie: list[str] = []

    def req(self, method: str, path: str, form: dict | None = None, headers: dict | None = None, cookies: dict | None = None):
        conn = http.client.HTTPSConnection(HOST, 443, context=CTX, timeout=20)
        h = {"Host": HOST, "User-Agent": "tc28-tester"}
        jar = self.cookies if cookies is None else cookies
        if jar:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            h["Content-Type"] = "application/x-www-form-urlencoded"
        h.update(headers or {})
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        data = r.read()
        for k, v in r.getheaders():
            if k.lower() == "set-cookie":
                self.raw_set_cookie.append(v)
                name, _, rest = v.partition("=")
                val = rest.split(";", 1)[0]
                if cookies is None:
                    if 'expires=thu, 01 jan 1970' in v.lower() or "max-age=0" in v.lower() or val in ('""', ""):
                        self.cookies.pop(name, None)
                    else:
                        self.cookies[name] = val
        conn.close()
        return r.status, dict((k.lower(), v) for k, v in r.getheaders()), data

    def get(self, path, **kw):
        return self.req("GET", path, **kw)

    def csrf(self, path: str) -> str:
        st, _, data = self.get(path)
        m = re.search(rb'name="csrf" value="([0-9a-f]+)"', data)
        return m.group(1).decode() if m else ""

    def post(self, path, form, page=None, **kw):
        form = dict(form)
        if "csrf" not in form:
            form["csrf"] = self.csrf(page or path)
        return self.req("POST", path, form=form, **kw)


def state() -> dict:
    with open(f"{D}/state.json") as f:
        return json.load(f)


def login(b: Browser, email: str, pw: str):
    return b.post("/login", {"email": email, "password": pw})


def setup() -> None:
    os.makedirs(D, exist_ok=True)
    os.chmod(D, 0o700)
    run = secrets.token_hex(3)
    s = {"run": run}
    for who in ("a", "b", "doc"):
        s[f"{who}_email"] = f"tc28-{who}-{run}@patients.healthandhope.test" if who != "doc" else f"tc28-doc-{run}@staff.healthandhope.test"
        s[f"{who}_pw"] = "tc28 " + secrets.token_urlsafe(18)  # throwaway, random, never printed
    with open(f"{D}/state.json", "w") as f:
        json.dump(s, f)
    with open(f"{D}/pwlist", "w") as f:  # for the host's "no password in DB or log" check (piped, never printed)
        f.write("\n".join(s[k] for k in ("a_pw", "b_pw", "doc_pw")) + "\n")
    with open(f"{D}/doc.pw", "w") as f:
        f.write(s["doc_pw"] + "\n")
    print(f"STATE a={s['a_email']} b={s['b_email']} doc={s['doc_email']}")


def register(b: Browser, email: str, pw: str, extra: dict | None = None, confirm: str | None = None):
    form = {"full_name": "Synthetic Test Patient", "email": email, "phone": "+880 1711 000000",
            "password": pw, "confirm": pw if confirm is None else confirm, "synthetic": "yes", "branch": "BR-01", **(extra or {})}
    return b.post("/register", form)


def stage1() -> None:
    s = state()
    anon = Browser()
    st, h, body = anon.get("/")
    say(st == 200 and b"/reports/R-" not in body,
        "P-01 public home page (HTTP 200) lists no report links: reports are no longer public")
    st, h, _ = anon.get("/reports/R-0001.pdf")
    say(st == 303 and h.get("location", "").startswith("/login"),
        f"P-02 anonymous download of R-0001 refused: HTTP {st} -> {h.get('location')}")

    st, _, body = register(anon, s["a_email"], "password123")
    say(st == 400 and b"commonly used" in body, f"P-03a common password refused at registration (HTTP {st})")
    st, _, body = register(anon, s["a_email"], "short1!")
    say(st == 400 and b"at least 10" in body, f"P-03b short password refused (HTTP {st})")
    st, _, body = register(anon, s["a_email"], s["a_pw"], confirm=s["a_pw"] + "x")
    say(st == 400 and b"do not match" in body, f"P-03c mismatched confirmation refused (HTTP {st})")
    st, _, body = register(anon, s["a_email"], s["a_pw"], extra={"synthetic": ""})
    say(st == 400 and b"real data" in body, f"P-03d registration without the synthetic-data confirmation refused (HTTP {st})")
    st, _, body = register(anon, s["a_email"], s["a_pw"], extra={"branch": "BR-99"})
    say(st == 400 and b"Choose your branch" in body, f"P-03e registration with an unknown branch refused (HTTP {st})")

    st1, h1, _ = register(anon, s["a_email"], s["a_pw"], extra={"role": "security_admin"})  # role injection attempt
    st2, h2, _ = register(Browser(), s["b_email"], s["b_pw"])
    say(st1 == 303 and st2 == 303, f"P-04 patients A and B registered (HTTP {st1}, {st2})")
    st3, h3, _ = register(Browser(), s["a_email"], "another " + secrets.token_urlsafe(12))
    say(st3 == st1 and h3.get("location") == h1.get("location"),
        f"P-05 registering an e-mail that already exists gives the SAME answer ({st3} -> {h3.get('location')}): "
        "the site does not reveal who is a patient")

    a = Browser()
    st, _, body = login(a, s["a_email"], s["a_pw"] + "wrong")
    st_u, _, body_u = login(Browser(), "nobody-" + s["run"] + "@patients.healthandhope.test", s["a_pw"])
    generic = b"E-mail or password is wrong"
    say(st == 401 and st_u == 401 and generic in body and generic in body_u,
        "P-06a wrong password and unknown account get the same generic refusal (HTTP 401)")
    a.raw_set_cookie.clear()
    st, h, _ = login(a, s["a_email"], s["a_pw"])
    sc = next((c for c in a.raw_set_cookie if c.startswith("__Host-dd_session=")), "")
    flags = sc.lower()
    ok = st == 303 and h.get("location") == "/patient" and all(f in flags for f in ("secure", "httponly", "samesite=strict", "path=/")) \
        and "domain=" not in flags
    say(ok, f"P-06b patient A signs in -> {h.get('location')}; session cookie __Host-dd_session is Secure, HttpOnly, "
            f"SameSite=Strict, host-only")
    say(h.get("location") == "/patient",
        "P-04b the 'role=security_admin' field sent at registration was ignored: A is a patient")
    st, _, body = a.get("/patient")
    say(st == 200 and b"No reports have been released" in body,
        "P-07a A's dashboard shows no reports before the lab releases one")
    shows01 = b'class="mybranch">BR-01 ' in body
    c1 = a.post("/patient/branch", {"branch": "BR-02"}, page="/patient")[0]
    _, _, body2 = a.get("/patient")
    c2 = a.post("/patient/branch", {"branch": "BR-09"}, page="/patient")[0]
    c3 = a.req("POST", "/patient/branch", form={"branch": "BR-03", "csrf": "0" * 40})[0]
    _, _, body3 = a.get("/patient")
    say(shows01 and c1 == 303 and b'class="mybranch">BR-02 ' in body2 and c2 == 400 and c3 == 403
        and b'class="mybranch">BR-02 ' in body3,
        f"P-07e A's branch chosen at sign-up (BR-01 Mirpur) is on the dashboard; A changes it to BR-02 ({c1}); "
        f"an unknown branch ({c2}) and a request without the form token ({c3}) are refused")
    codes = {p: a.get(p)[0] for p in ("/doctor", "/staff", "/branch", "/admin")}
    say(all(c == 403 for c in codes.values()), f"P-09 patient A cannot open other roles' portals: {codes}")

    st, _, _ = a.req("POST", "/logout", form={"csrf": "0" * 40})
    st2, _, _ = a.req("POST", "/logout", form={})
    say(st == 403 and st2 == 403, f"P-10a sign-out with a wrong or missing CSRF token refused (HTTP {st}, {st2})")
    tok = a.csrf("/patient")
    st, _, _ = a.req("POST", "/logout", form={"csrf": tok}, headers={"Origin": "https://evil.dhrubotara.test"})
    say(st == 403, f"P-10b a request from a foreign Origin is refused even with a valid token (HTTP {st})")
    st, _, _ = a.get("/patient")
    say(st == 200, "P-10c A is still signed in after the refused requests")

    forged = Browser()
    st, h, _ = forged.get("/patient", cookies={"__Host-dd_session": secrets.token_urlsafe(32)})
    say(st == 303 and h.get("location", "").startswith("/login"), f"P-13 a forged session cookie is treated as signed out (HTTP {st})")
    with open(f"{D}/a.cookies", "w") as f:
        json.dump(a.cookies, f)


def stage2() -> None:
    s = state()
    a = Browser()
    with open(f"{D}/a.cookies") as f:
        a.cookies = json.load(f)
    st, _, body = a.get("/patient")
    say(st == 200 and b"R-0001" in body, "P-07b after release by the lab, R-0001 appears on A's dashboard")
    st, h, data = a.get("/reports/R-0001.pdf")
    say(st == 200 and data.startswith(b"%PDF") and "no-store" in h.get("cache-control", ""),
        f"P-07c A downloads the signed R-0001 over HTTPS ({len(data)} bytes, Cache-Control: no-store)")
    with open(f"{D}/R-0001.pdf", "wb") as f:
        f.write(data)
    st, _, body = a.get("/patient/reports/R-0001/verify")
    v = re.search(rb'<div class="v">([A-Z ]+)</div>', body)
    verdict = v.group(1).decode() if v else "none"
    say(st == 200 and verdict == "GENUINE",
        f"P-07d in-portal check of R-0001: {verdict} (signature, timestamp and revocation checked by the lab's verifier)")

    b = Browser()
    login(b, s["b_email"], s["b_pw"])
    st1, _, b1 = b.get("/reports/R-0001.pdf")
    st2, _, _ = b.get("/patient/reports/R-0001/verify")
    st3, _, b3 = b.get("/reports/R-9999.pdf")
    say(st1 == 404 and st2 == 404, f"P-08a patient B cannot download or check A's report (HTTP {st1}, {st2})")
    say(st3 == 404 and b1 == b3, "P-08b 'not yours' and 'does not exist' look identical: report numbers cannot be probed")

    old = dict(a.cookies)
    tok = a.csrf("/patient")
    st, h, _ = a.req("POST", "/logout", form={"csrf": tok})
    st2, h2, _ = Browser().get("/patient", cookies=old)
    say(st == 303 and st2 == 303 and h2.get("location", "").startswith("/login"),
        "P-12 after sign-out the old session cookie no longer works (session deleted on the server)")

    att = Browser()
    for _ in range(5):
        login(att, s["b_email"], "wrong " + secrets.token_urlsafe(8))
    st, _, body = login(att, s["b_email"], s["b_pw"])
    say(st == 401 and b"temporarily locked" in body,
        f"P-11a after 5 wrong passwords B's account is locked: even the right password is refused (HTTP {st})")


def stage3() -> None:
    s = state()
    b = Browser()
    st, h, _ = login(b, s["b_email"], s["b_pw"])
    say(st == 303 and h.get("location") == "/patient", f"P-11b after an administrator unlocks it, B signs in (-> {h.get('location')})")
    d = Browser()
    st, h, _ = login(d, s["doc_email"], s["doc_pw"])
    st2, _, body = d.get("/doctor")
    say(st == 303 and h.get("location") == "/doctor" and st2 == 200 and b"Doctor portal" in body,
        f"P-15a a doctor account (created by an administrator, not by sign-up) lands on the doctor portal (-> {h.get('location')})")
    c1, c2 = d.get("/patient")[0], d.get("/reports/R-0001.pdf")[0]
    say(c1 == 403 and c2 == 404, f"P-15b the doctor cannot open the patient pages (HTTP {c1}) or a report nobody shared "
                                 f"with them (HTTP {c2})")


if __name__ == "__main__":
    {"setup": setup, "stage1": stage1, "stage2": stage2, "stage3": stage3}[sys.argv[1]]()
