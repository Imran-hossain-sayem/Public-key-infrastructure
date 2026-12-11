"""Phase 9c (TC-30): the whole website in one application: public project pages and the read-only security
command center for the security administrator. Runs INSIDE the tester (branch WAN), over HTTPS.

  python3 site_inner.py setup         throwaway accounts' e-mails + random passwords (/tmp/p9c, never printed)
  python3 site_inner.py public        public pages, status bar, report, evidence, path tricks
  python3 site_inner.py admin <n>     (after the host created the accounts) role checks + admin console; <n> = the
                                      'Certificates issued' number the host read from the 127.0.0.1:6081 dashboard
"""
import json
import os
import re
import secrets
import sys

sys.path.insert(0, "/tests/portal")
from portal_inner import Browser, login, register, say  # noqa: E402

D = "/tmp/p9c"
PUBLIC = ["/", "/about", "/branches", "/trust", "/evidence", "/login", "/register"]


def state() -> dict:
    with open(f"{D}/state.json") as f:
        return json.load(f)


def setup() -> None:
    os.makedirs(D, exist_ok=True)
    os.chmod(D, 0o700)
    run = secrets.token_hex(3)
    s = {"run": run}
    for who, dom in (("adm", "staff"), ("doc", "staff"), ("pat", "patients")):
        s[f"{who}_email"] = f"tc30-{who}-{run}@{dom}.healthandhope.test"
        s[f"{who}_pw"] = "tc30 " + secrets.token_urlsafe(18)
        with open(f"{D}/{who}.pw", "w") as f:
            f.write(s[f"{who}_pw"])
    with open(f"{D}/state.json", "w") as f:
        json.dump(s, f)
    with open(f"{D}/pwlist", "w") as f:
        f.write("\n".join(s[k] for k in s if k.endswith("_pw")) + "\n")
    print("STATE " + " ".join(f"{w}={s[w + '_email']}" for w in ("adm", "doc", "pat")))


def public() -> None:
    b = Browser()
    res = {p: b.get(p) for p in PUBLIC}
    bad = {p: r[0] for p, r in res.items() if r[0] != 200}
    say(not bad, f"S-01 all {len(PUBLIC)} public pages answer over HTTPS (HTTP 200){'' if not bad else ': ' + str(bad)}")
    c, h, _ = b.get("/verify")
    pc = b.req("POST", "/verify", form={"x": "1"}, headers={"Accept": "application/json"})[0]
    say(c == 303 and h.get("location") == "/login?next=/verify" and pc == 401,
        f"S-01b checking a report needs a signed-in account (D-40): GET /verify -> {c} {h.get('location')}; "
        f"anonymous POST -> {pc}")
    bar = all(b"SECURITY STATUS" in r[2] and b"Root CA: Offline" in r[2] for r in res.values())
    leak = [p for p, r in res.items() if re.search(rb"ACTION NEEDED|ELEVATED|Security threat status|Threat level", r[2])]
    say(bar and not leak, "S-02 every page shows the security status bar (root CA offline, issuing CA, TLS, mTLS); "
                          f"the live threat level is NOT public{'' if not leak else ': leaked on ' + str(leak)}")
    a = res["/about"][2]
    say(a.count(b"<svg") >= 2 and b"BR-01" in res["/branches"][2], "S-03 About shows the signing and network diagrams; Branches explains BR-01/BR-02 mTLS")
    gone = {p: b.get(p)[0] for p in ("/project", "/project/threats", "/project/outline")}
    say(all(x == 404 for x in gone.values()) and not any(b'href="/project' in r[2] for r in res.values()),
        f"S-04 the project report is no longer on the website (D-42): {gone}; no page links to it")
    codes = [b.get(p)[0] for p in ("/project/..%2f..%2fetc%2fpasswd", "/docs/threat-model.md", "/data/docs/threat-model.md")]
    say(all(x in (400, 404) for x in codes), f"S-05 the documents cannot be reached by a path trick either "
                                             f"(404 by the app, 400 when nginx already rejects the encoded path): {codes}")
    _, _, e = b.get("/evidence")
    c2, _, e33 = b.get("/evidence/E-33")
    codes = [b.get(p)[0] for p in ("/evidence/E-999", "/evidence/..%2fREADME.md", "/screenshots/..%2f..%2fdocs%2fbuild-log.md")]
    say(b"E-01" in e and b"E-33" in e and c2 == 200 and b"SUMMARY" in e33 and all(x in (400, 404) for x in codes),
        f"S-06 evidence gallery lists E-01…E-33; E-33 shows its raw TC-29 log; bad names refused {codes}")
    codes = {p: b.get(p)[0] for p in ("/admin", "/admin/pki", "/admin/portal")}
    say(all(x == 303 for x in codes.values()), f"S-07 the security console needs a sign-in: {codes}")


def admin(dash_certs: str) -> None:
    s = state()
    p, d, a = Browser(), Browser(), Browser()
    register(p, s["pat_email"], s["pat_pw"])
    login(p, s["pat_email"], s["pat_pw"])
    login(d, s["doc_email"], s["doc_pw"])
    pages = ["/admin", "/admin/pki", "/admin/comms", "/admin/signatures", "/admin/monitoring", "/admin/portal"]
    cp = {x: p.get(x)[0] for x in pages}
    cd = {x: d.get(x)[0] for x in pages}
    say(all(v == 403 for v in list(cp.values()) + list(cd.values())),
        f"S-08 patients and doctors cannot open any security console page (all 403): {len(pages) * 2} attempts")
    c, h, _ = login(a, s["adm_email"], s["adm_pw"])
    say(c == 303 and h.get("location") == "/admin", f"S-09 the security administrator signs in and lands on the console (-> {h.get('location')})")
    want = {"/admin": b"Certificates issued", "/admin/pki": b"PKI &amp; certificate authority",
            "/admin/comms": b"Secure communication", "/admin/signatures": b"Digital signatures",
            "/admin/monitoring": b"Security monitoring", "/admin/portal": b"Accounts &amp; audit log"}
    bodies = {x: a.get(x) for x in pages}
    okp = [x for x in pages if bodies[x][0] == 200 and want[x] in bodies[x][2] and b'class="soc"' in bodies[x][2]]
    say(len(okp) == len(pages), f"S-10 all {len(pages)} console sections render live lab data ({len(okp)}/{len(pages)})"
                                f"{'' if len(okp) == len(pages) else ': ' + str([x for x in pages if x not in okp])}")
    m = re.search(rb'<div class="kl">Certificates issued</div><div class="kv2">(\d+)</div>', bodies["/admin"][2])
    n = m.group(1).decode() if m else "?"
    say(n == dash_certs, f"S-11 the console shows the same numbers as the 127.0.0.1:6081 dashboard (certificates issued: {n} = {dash_certs})")
    forms = [f for x in pages for f in re.findall(rb'<form[^>]*method="post"[^>]*action="([^"]+)"', bodies[x][2])]
    say(forms and set(forms) == {b"/logout"}, f"S-12 the console is read-only: the only form on its {len(pages)} pages is sign-out")
    chain = re.search(rb'<div class="kl">Audit log chain</div><div class="kv2">(\w+)</div>', bodies["/admin/portal"][2])
    say(chain is not None and chain.group(1) == b"INTACT" and b"auth.login.ok" in bodies["/admin/portal"][2],
        "S-13 Accounts & audit log: the portal's hash-chained log verifies (INTACT) and lists the sign-in events")
    codes = {x: a.get(x)[0] for x in ("/reports/R-0001.pdf", "/staff", "/patient", "/doctor")}
    say(codes["/reports/R-0001.pdf"] == 403 and all(v == 403 for v in codes.values()),
        f"S-14 the administrator cannot read patients' reports or act as staff (least privilege): {codes}")


if __name__ == "__main__":
    {"setup": lambda: setup(), "public": lambda: public(), "admin": lambda: admin(sys.argv[2])}[sys.argv[1]]()
