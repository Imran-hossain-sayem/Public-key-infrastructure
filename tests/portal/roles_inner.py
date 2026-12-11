"""Phase 9b (TC-29): doctor, diagnostic staff and patient sharing workflows, client side. Runs INSIDE the tester.

  python3 roles_inner.py setup     throwaway e-mails + random passwords in /tmp/p9b (never printed)
  python3 roles_inner.py stage1    patient registers; staff release desk; sharing with a doctor; refusals
  python3 roles_inner.py portal-branch   branch staff credentials used on the portal (no device certificate),
                                         also with forged mTLS headers
Branch-PC checks (device certificate + password) run from branch-01 / branch-02 in the host script.
"""
import json
import os
import re
import secrets
import sys

sys.path.insert(0, "/tests/portal")
from portal_inner import Browser, login, register, say  # noqa: E402
sys.path.insert(0, "/tests/pdf")
from verify_inner import upload  # noqa: E402

D = "/tmp/p9b"


def state() -> dict:
    with open(f"{D}/state.json") as f:
        return json.load(f)


def setup() -> None:
    os.makedirs(D, exist_ok=True)
    os.chmod(D, 0o700)
    run = secrets.token_hex(3)
    s = {"run": run}
    for who, dom in (("p", "patients"), ("d1", "staff"), ("d2", "staff"), ("s", "staff"), ("b1", "staff")):
        s[f"{who}_email"] = f"tc29-{who}-{run}@{dom}.healthandhope.test"
        s[f"{who}_pw"] = "tc29 " + secrets.token_urlsafe(18)
        with open(f"{D}/{who}.pw", "w") as f:
            f.write(s[f"{who}_pw"])  # no newline: the branch PCs read it with curl --data-urlencode password@file
    with open(f"{D}/state.json", "w") as f:
        json.dump(s, f)
    with open(f"{D}/pwlist", "w") as f:
        f.write("\n".join(s[k] for k in s if k.endswith("_pw")) + "\n")
    print("STATE " + " ".join(f"{w}={s[w + '_email']}" for w in ("p", "d1", "d2", "s", "b1")))


def doctor_id(page: bytes, name: str) -> str:
    m = re.search(rb'<option value="(\d+)">' + re.escape(name.encode()) + rb"</option>", page)
    return m.group(1).decode() if m else ""


def check_upload(b: Browser, data: bytes) -> tuple[int, dict]:
    """Upload a PDF on /verify (the open report checker) and return (HTTP status, JSON answer)."""
    _, _, page = b.get("/verify")
    m = re.search(rb'name="csrf" value="([^"]+)"', page)
    st, _, body = upload(b, "/verify", {"csrf": m.group(1).decode() if m else ""}, "report.pdf", data)
    try:
        return st, json.loads(body)
    except ValueError:
        return st, {}


def stage1() -> None:
    s = state()
    p = Browser()
    register(p, s["p_email"], s["p_pw"])
    login(p, s["p_email"], s["p_pw"])
    st = Browser()
    code, h, _ = login(st, s["s_email"], s["s_pw"])
    code2, _, body = st.get("/staff")
    say(h.get("location") == "/staff" and code2 == 200 and b"R-0004" in body and b"Awaiting pathologist signature" in body
        and b"R-0001" in body, "Q-01 diagnostic staff sign in to the release desk: signed reports and R-0004 'awaiting signature' listed")
    st.post("/staff/release", {"report": "R-0004", "email": s["p_email"]}, page="/staff")
    c1 = p.get("/reports/R-0004.pdf")[0]
    _, _, pb = p.get("/patient")
    say(c1 == 404 and b"R-0004" not in pb, f"Q-02 an UNSIGNED report cannot be released or downloaded (patient gets {c1})")
    code, h, _ = st.post("/staff/release", {"report": "R-0003", "email": s["p_email"]}, page="/staff")
    _, _, pb = p.get("/patient")
    say(code == 303 and "released" in h.get("location", "") and b"R-0003" in pb,
        "Q-03 staff release the signed R-0003 to the patient: it appears on the patient's dashboard")
    _, h, _ = st.post("/staff/release", {"report": "R-0003", "email": "nobody-" + s["run"] + "@patients.healthandhope.test"}, page="/staff")
    say("noaccount" in h.get("location", ""), "Q-04 release to an e-mail without an account is refused")
    codes = {x: st.get(x)[0] for x in ("/reports/R-0003.pdf", "/patient", "/doctor", "/admin")}
    say(all(c == 403 for c in codes.values()), f"Q-05 staff cannot download reports or open other portals: {codes}")
    c = st.req("POST", "/staff/release", form={"report": "R-0003", "email": s["p_email"]})[0]
    say(c == 403, f"Q-06 a release without the CSRF token is refused (HTTP {c})")

    d1, d2 = Browser(), Browser()
    login(d1, s["d1_email"], s["d1_pw"])
    login(d2, s["d2_email"], s["d2_pw"])
    _, _, pb = p.get("/patient")
    did = doctor_id(pb, "Dr. Synthetic One " + s["run"])
    code, h, _ = p.post("/patient/reports/R-0003/share", {"doctor_id": did}, page="/patient")
    _, _, db = d1.get("/doctor")
    say(code == 303 and b"R-0003" in db and b"Synthetic Test Patient" in db and b"the patient" in db,
        "Q-07 the patient shares R-0003 with Dr. One: it appears in the doctor portal with the patient's name")
    c, hh, data = d1.get("/reports/R-0003.pdf")
    _, _, vb = d1.get("/reports/R-0003/verify")
    v = re.search(rb'<div class="v">([A-Z ]+)</div>', vb)
    say(c == 200 and data.startswith(b"%PDF") and v and v.group(1) == b"GENUINE",
        f"Q-08 the doctor downloads R-0003 ({len(data)} bytes) and the in-portal check says {v.group(1).decode() if v else 'none'}")
    st.post("/staff/release", {"report": "R-0002", "email": s["p_email"]}, page="/staff")
    _, _, vb2 = p.get("/reports/R-0002/verify")
    v2 = re.search(rb'<div class="v">([A-Z ]+)</div>', vb2)
    say(v2 is not None and v2.group(1) == b"DO NOT TRUST" and b"COMPROMISED" in vb2,
        f"Q-08b R-0002 (signed by PATH-02, key reported compromised in TC-14) is flagged in the portal: "
        f"{v2.group(1).decode() if v2 else 'none'}")
    c1, c2 = d2.get("/reports/R-0003.pdf")[0], d2.get("/reports/R-0003/verify")[0]
    say(c1 == 404 and c2 == 404, f"Q-09 another doctor it was not shared with cannot open it (HTTP {c1}, {c2})")
    code = p.post("/patient/reports/R-0001/share", {"doctor_id": did}, page="/patient")[0]
    c2 = p.req("POST", "/patient/reports/R-0003/share", form={"doctor_id": did})[0]
    say(code == 404 and c2 == 403, f"Q-10 a patient cannot share a report that is not theirs (HTTP {code}); no CSRF token -> {c2}")
    cdoc = {x: d1.get(x)[0] for x in ("/staff", "/patient", "/admin")}
    say(all(c == 403 for c in cdoc.values()), f"Q-11 the doctor cannot open other portals: {cdoc}")
    p.post("/patient/reports/R-0003/unshare", {"doctor_id": did}, page="/patient")
    c = d1.get("/reports/R-0003.pdf")[0]
    say(c == 404, f"Q-12 after the patient stops sharing, the doctor can no longer open R-0003 (HTTP {c})")
    # D-44: the patient's own report, edited, is still checked on the upload checker (and turns RED)
    e_st, e_j = check_upload(p, data.replace(b"Haemoglobin", b"Haemoglobjn", 1))
    _, _, sb = st.get("/staff")
    pid = None
    for mm in re.finditer(rb'Synthetic Test Patient \xc2\xb7 patient<form class="inline" method="post" action="/staff/revoke">'
                          rb'<input type="hidden" name="csrf" value="[0-9a-f]+"><input type="hidden" name="report" value="R-0003">'
                          rb'<input type="hidden" name="user_id" value="(\d+)">', sb):
        pid = mm.group(1).decode()
    code = st.post("/staff/revoke", {"report": "R-0003", "user_id": pid or "0"}, page="/staff")[0] if pid else 0
    c = p.get("/reports/R-0003.pdf")[0]
    say(bool(pid) and code == 303 and c == 404,
        f"Q-13 staff remove the patient's access: the patient can no longer open R-0003 (HTTP {c})")
    # D-44: on the upload checker a patient may check only the file of a report released to them.
    a1, j1 = check_upload(p, data)                      # R-0003: genuine, but no longer this patient's
    _, _, own = p.get("/reports/R-0002.pdf")            # still released to this patient (Q-08b)
    a2, j2 = check_upload(p, own)
    a3, j3 = check_upload(d2, data)                     # a doctor keeps the open checker
    a4, j4 = check_upload(p, b"%PDF-1.4 not a lab report")  # names no report number
    say(e_st == 200 and e_j.get("verdict") == "RED" and e_j.get("reason") == "content_changed"
        and a1 == 403 and j1.get("error") == "not_own_report" and a2 == 200 and j2.get("verdict") == "RED"
        and a3 == 200 and j3.get("verdict") == "GREEN" and a4 == 403,
        f"Q-24 a patient can upload-check only their own reports: own R-0003 edited -> {e_st} {e_j.get('verdict')} "
        f"{e_j.get('reason')}; another patient's genuine R-0003 -> {a1} {j1.get('error')}; own R-0002 -> {a2} "
        f"{j2.get('verdict')}; a file naming no report -> {a4}; a doctor checking R-0003 -> {a3} {j3.get('verdict')}")


def portal_branch() -> None:
    s = state()
    b = Browser()
    code, _, body = login(b, s["b1_email"], s["b1_pw"])
    say(code == 403 and b"sign in on a branch PC" in body,
        f"Q-17 branch staff credentials on the portal (no device certificate) are refused (HTTP {code})")
    f = Browser()
    tok = f.csrf("/login")
    code, _, body = f.req("POST", "/login", form={"csrf": tok, "email": s["b1_email"], "password": s["b1_pw"]},
                          headers={"X-Portal-Via": "branch-mtls", "X-Client-Verify": "SUCCESS",
                                   "X-Client-DN": "CN=BR-01,OU=Branches,O=Dhrubotara", "X-Client-Serial": "01"})
    say(code == 403 and b"sign in on a branch PC" in body,
        f"Q-18 forged mTLS headers sent to the portal are ignored (nginx clears them): still refused (HTTP {code})")
    code, _, body = Browser().get("/branch")
    say(code == 403 and b"Use a branch PC" in body, f"Q-19 /branch on the portal says 'use a branch PC' (HTTP {code})")


if __name__ == "__main__":
    {"setup": setup, "stage1": stage1, "portal-branch": portal_branch}[sys.argv[1]]()
