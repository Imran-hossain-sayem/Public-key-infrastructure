"""Dhrubotara portal (lab). Fictional organization, synthetic data only.

One application for the public site and the signed-in portals (Phase 9a, D-36):
  public       GET /  /trust  /about  /branches  /evidence
  signed in    GET/POST /verify (report check, Phase 6 / R8; since D-40 any signed-in account, with CSRF token)
  accounts     GET/POST /register (patients only; no one can register as staff)   GET/POST /login   POST /logout
  patient      GET /patient (own reports)   GET /reports/<R-nnnn>.pdf (only reports granted to this account)
               GET /patient/reports/<R-nnnn>/verify (signature + revocation check of the server's copy)
  staff roles  GET /doctor  /staff  /branch  /admin (role-checked; their tools arrive in Phase 9b / 9c)
Every page checks the role on the server. Security events go to the hash-chained audit log (store.audit).
Accounts for doctors and staff are created by an administrator with the CLI (app/admin.py), never by sign-up.
Report verification logic: app/reportcheck.py. Verify events: /var/log/dhrubotara/verify-events.jsonl.
"""
import hashlib
import html
import json
import os
import re
import secrets
from datetime import datetime, timezone
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from app import reportcheck, security as sec, site, soc, store
from app.store import ROLES, audit
from app.ui import CSS, FAVICON, JS, LOGO, console, esc, field, icon, messages, page

REPORTS = os.environ.get("REPORTS_DIR", "/reports")
LOG = "/var/log/dhrubotara/verify-events.jsonl"
ID_RE = re.compile(r"^R-[0-9]{4}$")
NEXT_RE = re.compile(r"^/[A-Za-z0-9/_.\-]*$")
NO_STORE = {"Cache-Control": "no-store"}
BRANCH_HOST = "upload.dhrubotara.test"
UPLOAD_LOG = "/var/log/dhrubotara/upload-events.jsonl"

app = FastAPI(title="Dhrubotara portal (lab)", docs_url=None, redoc_url=None, openapi_url=None)
store.init()


def log_event(**fields) -> None:
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), **fields}) + "\n")
    except OSError:
        pass


# ---- request context: who is signed in, CSRF binding -------------------------------------------------------

class Ctx:
    def __init__(self, request: Request):
        self.request = request
        self.ip = request.headers.get("x-forwarded-for", "") or (request.client.host if request.client else "")
        self.db = store.connect()
        self.key = store.meta(self.db, "csrf_key")
        self.user = None
        self.session_hash = ""
        self.new_anon = ""
        # Branch PC (Phase 9b): nginx routes /login /logout /branch of upload.dhrubotara.test here ONLY after the
        # PC's device certificate verified (mTLS); it sets these headers there and clears them on every other host.
        self.host = request.headers.get("host", "").split(":")[0]
        self.branch_pc = self.host == BRANCH_HOST and request.headers.get("x-portal-via") == "branch-mtls"
        self.device_cn = self.device_serial = ""
        if self.branch_pc and request.headers.get("x-client-verify") == "SUCCESS":
            m = re.search(r"(?:^|,)CN=([^,]+)", request.headers.get("x-client-dn", ""))
            self.device_cn = m.group(1) if m else ""
            self.device_serial = request.headers.get("x-client-serial", "")
        tok = request.cookies.get(sec.SESSION_COOKIE, "")
        if tok and len(tok) < 100:
            th = sec.token_hash(tok)
            row = self.db.execute("SELECT s.created_at, s.last_seen, s.bound, u.* FROM sessions s "
                                  "JOIN users u ON u.id = s.user_id WHERE s.token_hash=?", (th,)).fetchone()
            t = store.now()
            fresh = row and not row["disabled"] and t - row["last_seen"] <= sec.IDLE_SEC and t - row["created_at"] <= sec.ABSOLUTE_SEC
            if fresh and (row["bound"] or "") != self.device_serial:
                # a branch session works only with the device certificate it was opened with (and vice versa)
                audit("auth.session.device_mismatch", user_id=row["id"], ip=self.ip,
                      device=self.device_cn or "none")
            elif fresh:
                self.user, self.session_hash = row, th
                if t - row["last_seen"] > 30:
                    self.db.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (t, th))
            elif row:
                self.db.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
                audit("auth.session.expired", user_id=row["id"], ip=self.ip)
        self.anon = request.cookies.get(sec.ANON_COOKIE, "")
        if not self.user and not (self.anon and len(self.anon) < 100):
            self.anon = self.new_anon = secrets.token_urlsafe(24)

    @property
    def binding(self) -> str:
        return f"s:{self.session_hash}" if self.user else f"a:{self.anon}"

    @property
    def csrf(self) -> str:
        return sec.csrf_for(self.key, self.binding)

    def post_ok(self, form) -> bool:
        origin = self.request.headers.get("origin")
        host = self.request.headers.get("host", "")
        # A trailing dot ("portal.dhrubotara.test.") is the same DNS name; nginx's $host drops it, browsers keep it in
        # Origin. Compare without it: still exact-name matching, a foreign site's Origin is refused as before.
        if origin is not None and origin.rstrip(".") != f"https://{host.rstrip('.')}":
            self.why = f"origin {origin[:60]!r} for host {host[:60]!r}"  # public header values, logged for diagnosis
            return False
        if sec.csrf_ok(self.key, self.binding, str(form.get("csrf", ""))):
            return True
        self.why = ("no form token" if not form.get("csrf") else
                    "token mismatch, browser sent no csrf cookie" if not self.user and self.new_anon else
                    "token mismatch")
        return False

    why = ""

    def html(self, title: str, body: str, status: int = 200, active: str = "", side: str = "",
             soc_css: bool = False) -> HTMLResponse:
        if side and self.user is not None:  # signed-in pages: console with the role's own menu
            body = console(self.user, side, body)
        r = HTMLResponse(page(title, body, user=self.user, csrf=self.csrf, active=active, branch_pc=self.branch_pc,
                              status=soc.status_bar(), soc_css=soc_css), status_code=status, headers=NO_STORE)
        return self.finish(r)

    def finish(self, r: Response) -> Response:
        if self.new_anon:
            r.set_cookie(sec.ANON_COOKIE, self.new_anon, secure=True, httponly=True, samesite="strict", path="/")
        self.db.close()
        return r

    def redirect(self, to: str) -> Response:
        return self.finish(RedirectResponse(to, status_code=303, headers=NO_STORE))


def forbidden(cx: Ctx, what: str) -> Response:
    audit("access.denied", user_id=cx.user["id"], role=cx.user["role"], path=cx.request.url.path, ip=cx.ip)
    body = (f'<div class="card narrow"><div class="kicker">Access denied</div><h2>This page is not for your role</h2>'
            f'<p>{esc(what)}</p><p>Your account is <b>{esc(ROLES[cx.user["role"]][0])}</b>. '
            f'The attempt has been recorded in the security log.</p>'
            f'<a class="btn primary" href="{ROLES[cx.user["role"]][1]}">Go to my dashboard</a></div>')
    return cx.html("Access denied", body, status=403)


def guard(cx: Ctx, *roles: str) -> Response | None:
    """None if the signed-in user has one of the roles; otherwise the response to send."""
    if cx.user is None:
        return cx.redirect("/login?next=" + quote(cx.request.url.path))
    if cx.user["role"] not in roles:
        return forbidden(cx, "Each account only sees the features its role needs (least privilege).")
    return None


# ---- public pages ------------------------------------------------------------------------------------------

@app.get("/healthz")
def healthz() -> dict:
    return {"service": "portal-app", "status": "ok", "phase": "9c"}


@app.get("/static/portal.css")
@app.get("/static/verify.css")
def css():
    return Response(CSS, media_type="text/css", headers={"Cache-Control": "max-age=300"})


@app.get("/static/portal.js")
def js():
    return Response(JS, media_type="text/javascript", headers={"Cache-Control": "max-age=300"})


@app.get("/static/favicon.svg")
@app.get("/favicon.ico")
def favicon():
    return Response(FAVICON, media_type="image/svg+xml", headers={"Cache-Control": "max-age=86400"})


@app.get("/")
def index(request: Request):
    if "application/json" in request.headers.get("accept", ""):
        return {"service": "portal-app", "host": request.headers.get("host", ""),
                "message": "Signed-in users check a report at /verify"}
    cx = Ctx(request)
    start = (f'<a class="btn primary" href="{ROLES[cx.user["role"]][1]}">{icon("dashboard")}Go to my dashboard</a>' if cx.user else
             f'<a class="btn primary" href="/register">{icon("user-plus")}Create patient account</a>'
             f'<a class="btn" href="/login">{icon("login")}Sign in</a>')
    body = f"""
<section class="hero solo"><div>
<div class="kicker">Diagnostic reports you can trust</div>
<h1>Your results, signed by your pathologist.</h1>
<p>Every report carries the approving pathologist's digital signature. Any change to the file is detected.</p>
<div class="actions">{start}<a class="btn" href="/verify">{icon("check-file")}Verify a report</a></div></div>
</section>"""
    return cx.html("Home", body, active="home")


def crl_rows() -> str:
    """Public CRL facts. Never fails the page: any problem is shown, not hidden."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID
        with open(f"{reportcheck.PUB}/crl/issuing-ca.crl.pem", "rb") as f:
            crl = x509.load_pem_x509_crl(f.read())
        num = crl.extensions.get_extension_for_oid(ExtensionOID.CRL_NUMBER).value.crl_number
        nxt = crl.next_update_utc
        state = "fresh" if nxt > datetime.now(timezone.utc) else "STALE: uploads are refused until it is re-signed"
        rows = [("CRL number", f"0x{num:X}"),
                ("Last update", crl.last_update_utc.strftime("%Y-%m-%d %H:%M UTC")),
                ("Next update", nxt.strftime("%Y-%m-%d %H:%M UTC") + f" ({state})"),
                ("Certificates revoked or on hold", str(len(list(crl))))]
    except Exception as e:  # noqa: BLE001  (shown to the reader, not swallowed)
        rows = [("CRL status", f"could not be read ({type(e).__name__})")]
    return "".join(f"<tr><th>{html.escape(k)}</th><td>{html.escape(v)}</td></tr>" for k, v in rows)


@app.get("/trust")
def trust(request: Request):
    cx = Ctx(request)
    body = f"""<div class="dhead"><div><div class="kicker">Certificates & trust</div><h1>How Health &amp; Hope protects your data</h1>
<p>Everything on this page is public. None of it is secret, and you can check it yourself.</p></div></div>
<div class="grid2"><div class="card"><h2>What protects you</h2><ul class="steps">
<li><b>Encrypted connection (HTTPS, TLS 1.3)</b> with a certificate from our own certificate authority.</li>
<li><b>Signed reports</b>: each PDF is signed by the approving pathologist and timestamped; any change breaks the signature.</li>
<li><b>Revocation</b>: a lost or stolen certificate is put on the revocation list (CRL) and stops being trusted.</li>
<li><b>Branch devices</b> prove who they are with their own certificate before they may upload anything (mutual TLS).</li>
<li><b>Accounts</b>: patients see only their own reports; every sign-in and download is recorded in a tamper-evident log.</li>
</ul></div>
<div class="card"><h2>Certificate information</h2><table class="kv">
<tr><th>Root certificate fingerprint (SHA-256)</th><td><code>{esc(os.environ.get("LAB_ROOT_SHA256", "(not set)"))}</code></td></tr>
<tr><th>Root CA certificate</th><td><a href="http://ca.dhrubotara.test/certs/root-ca.crt">root-ca.crt</a></td></tr>
<tr><th>Issuing CA certificate</th><td><a href="http://ca.dhrubotara.test/certs/issuing-ca.crt">issuing-ca.crt</a></td></tr>
<tr><th>Revocation list (CRL)</th><td><a href="http://ca.dhrubotara.test/crl/issuing-ca.crl">issuing-ca.crl</a></td></tr>
{crl_rows()}
<tr><th>Certificate status (OCSP)</th><td><code>http://ocsp.dhrubotara.test/</code> (stapled to every connection)</td></tr>
</table></div></div>"""
    return cx.html("Certificates & trust", body, active="trust")


# ---- report check (public, Phase 6) -----------------------------------------------------------------------

WORDS = {"GREEN": "GENUINE", "RED": "DO NOT TRUST", "AMBER": "CANNOT CONFIRM NOW"}


VICON = {"GREEN": "check-circle", "RED": "x-circle", "AMBER": "alert"}


def verdict_box(res: dict) -> str:
    notes = "".join(f"<p>{esc(res[k])}</p>" for k in ("signer_note", "tsa_note") if res.get(k))
    who = (f"<p><small>Pathologist: {esc(res.get('signer', ''))} · Signed: {esc(res.get('signed_at', ''))}</small></p>"
           if res.get("signed_at") else "")
    return (f'<div class="box {res["verdict"]}"><div class="vh">{icon(VICON[res["verdict"]])}'
            f'<div class="v">{WORDS[res["verdict"]]}</div></div>'
            f'<p>{esc(res["headline"])}</p>{notes}<p><b>{esc(res["advice"])}</b></p>{who}</div>')


def verify_body(cx: Ctx, res: dict | None, errors: list[str] | None = None) -> str:
    own = ('<p class="hint">As a patient you can check only your own reports (the PDF you downloaded from '
           '<a href="/patient">My reports</a>).</p>') if cx.user and cx.user["role"] == "patient" else ""
    return f"""<div class="narrow"><div class="kicker">Report check</div>
<h1>Check a Health &amp; Hope report</h1>
<div class="card">{own}{messages(errors)}
<form method="post" action="/verify" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{esc(cx.csrf)}">
<label class="drop">{icon("upload")}<b>Drop the PDF here or click to choose</b><span>Signature, timestamp and revocation are checked</span>
<input type="file" name="file" accept="application/pdf" required><span class="fname">{icon("file")} </span></label>
<button class="btn primary" type="submit" data-busy="Checking signature…">{icon("shield")}Check report</button></form>
{verdict_box(res) if res else ""}
<p class="hint">The file is not stored; only the result and its fingerprint are logged.</p></div></div>"""


@app.get("/verify", response_class=HTMLResponse)
def verify_form(request: Request):
    # D-40: checking a report needs a signed-in account (team decision 2026-12-05; revises D-24's public page).
    cx = Ctx(request)
    if (g := guard(cx, *ROLES)) is not None:
        return g
    return cx.html("Check a report", verify_body(cx, None), active="verify", side="/verify")


@app.post("/verify")
async def verify(request: Request):
    form = await request.form()
    cx = Ctx(request)
    json_wanted = "application/json" in request.headers.get("accept", "")
    if cx.user is None:
        cx.db.close()
        return (JSONResponse({"error": "sign_in_required"}, status_code=401) if json_wanted
                else RedirectResponse("/login?next=/verify", status_code=303, headers=NO_STORE))
    if not cx.post_ok(form):
        audit("csrf.rejected", path="/verify", user_id=cx.user["id"], reason=cx.why, ip=cx.ip)
        return cx.html("Refused", '<div class="card narrow"><h2>Request refused</h2><p>The form expired or did not come '
                                  'from this site.</p><a class="btn primary" href="/verify">Try again</a></div>', status=403)
    file = form.get("file")
    if not hasattr(file, "read"):
        return cx.html("Check a report", verify_body(cx, None), status=400, active="verify", side="/verify")
    data = await file.read(reportcheck.MAX_PDF + 1)
    # Patients may check only their OWN reports here (team decision D-44, revised): every report number the file
    # names must be one released to this account. An edited copy of their own report is still checked (and turns
    # RED), so patients can see tampering detection; another patient's report is refused. Relabelling someone
    # else's report with your own number gains nothing: the signature covers the number, so the check says RED.
    # Doctors and staff keep the open checker, because checking reports patients hand them is what the page is for.
    if cx.user["role"] == "patient" and not own_report_file(cx, data):
        audit("report.check.refused", user_id=cx.user["id"], role="patient", reason="not_own_report",
              pdf_sha256=hashlib.sha256(data).hexdigest()[:16], ip=cx.ip)
        msg = "You can only check your own reports."
        if json_wanted:
            cx.db.close()
            return JSONResponse({"error": "not_own_report", "message": msg}, status_code=403)
        return cx.html("Check a report", verify_body(cx, None, [msg]), status=403, active="verify", side="/verify")
    # pyHanko's synchronous API runs its own asyncio loop: do it in a worker thread, not in this event loop.
    res = await run_in_threadpool(reportcheck.check, data)
    log_event(event="report.verify", verdict=res["verdict"], reason=res.get("reason"), signer=res.get("signer"),
              signer_serial=res.get("signer_serial"), pdf_sha256=res.get("pdf_sha256"), user_id=cx.user["id"],
              role=cx.user["role"], client=request.headers.get("x-forwarded-for", ""),
              request_id=request.headers.get("x-request-id", ""))
    audit("report.check", user_id=cx.user["id"], role=cx.user["role"], verdict=res["verdict"],
          pdf_sha256=str(res.get("pdf_sha256", ""))[:16], ip=cx.ip)
    if json_wanted:
        cx.db.close()
        return JSONResponse(res)
    return cx.html("Check a report", verify_body(cx, res), active="verify", side="/verify")


REPORT_NO_RE = re.compile(rb"synthetic report (R-\d{4})")  # the report number in every lab PDF's title


def own_report_file(cx: Ctx, data: bytes) -> bool:
    """True if the file names at least one report number and every number it names is released to this user.
    Works for genuine and edited copies alike; a file with no report number, or with anyone else's, is refused."""
    named = {m.decode() for m in REPORT_NO_RE.findall(data)}
    return bool(named) and named <= set(store.reports_of(cx.db, cx.user["id"]))


def branch_select(current: str = "", label: str = "Your branch") -> str:
    opts = "".join(f'<option value="{c}"{" selected" if c == current else ""}>{c} · {a}, Dhaka</option>'
                   for c, a in site.BRANCH_AREA.items())
    return (f'<div class="field"><label for="branch">{label} <span class="req">*</span></label>'
            f'<select id="branch" name="branch" required><option value="">Choose the branch near you</option>{opts}</select></div>')


def branch_name(code: str | None) -> str:
    return f"{code} · {site.BRANCH_AREA[code]}" if code in site.BRANCH_AREA else ""


# ---- registration (patients only) --------------------------------------------------------------------------

def register_body(cx: Ctx, errors: list[str] | None = None, v: dict | None = None) -> str:
    v = v or {}
    return f"""<div class="authwrap"><div class="auth">{LOGO}
<h1>Create Patient Account</h1><p class="sub">See your signed test results securely</p>
{messages(errors)}
<form method="post" action="/register" novalidate><input type="hidden" name="csrf" value="{esc(cx.csrf)}">
{field("full_name", "Full Name", value=v.get("full_name", ""), placeholder="e.g. Md. Tanvir Ahmed", autocomplete="name", maxlength=80)}
<div class="row2">{field("email", "Email Address", "email", value=v.get("email", ""), placeholder="you@example.test", autocomplete="username", maxlength=120)}
{field("phone", "Phone Number", "tel", value=v.get("phone", ""), required=False, placeholder="+880 17XX XXX XXX", autocomplete="tel", maxlength=20)}</div>
{branch_select(v.get("branch", ""))}
<div class="row2">{field("password", "Password", "password", placeholder="Min. 10 characters", autocomplete="new-password")}
{field("confirm", "Confirm Password", "password", placeholder="Re-enter password", autocomplete="new-password")}</div>
<div class="hint">Tip: a long phrase beats a short complicated word.</div><br>
<label class="check"><input type="checkbox" name="synthetic" value="yes"> I will not enter real personal or medical data.</label>
<button class="btn primary full" type="submit" data-busy="Creating account…">{icon("user-plus")}Create My Account</button></form>
<p class="foot">Already have an account? <a href="/login">Sign In</a></p>
<p class="foot">Doctors and staff: your administrator creates your account.</p></div></div>"""


def name_problem(name: str) -> str | None:
    if not 2 <= len(name) <= 80 or not any(ch.isalpha() for ch in name):
        return "Enter your full name (2 to 80 characters)."
    if any(not (ch.isalpha() or ch in " .'-") for ch in name):
        return "Use letters, spaces, dots, apostrophes and hyphens only in your name."
    return None


@app.get("/register")
def register_form(request: Request):
    cx = Ctx(request)
    if cx.user:
        return cx.redirect(ROLES[cx.user["role"]][1])
    return cx.html("Create account", register_body(cx))


@app.post("/register")
async def register(request: Request):
    form = await request.form()
    cx = Ctx(request)
    if not cx.post_ok(form):
        audit("csrf.rejected", path="/register", reason=cx.why, ip=cx.ip)
        return cx.html("Create account", register_body(cx, ["Your form expired. Please try again."]), status=403)
    v = {k: str(form.get(k, "")).strip() for k in ("full_name", "email", "phone", "branch")}
    v["email"] = v["email"].lower()
    pw, confirm = str(form.get("password", "")), str(form.get("confirm", ""))
    errors = [e for e in (
        name_problem(v["full_name"]),
        None if sec.EMAIL_RE.match(v["email"]) and len(v["email"]) <= 120 else "Enter a valid e-mail address.",
        None if not v["phone"] or sec.PHONE_RE.match(v["phone"]) else "Enter the phone number with digits only, e.g. +880 1711 000000.",
        sec.password_problem(pw, v["email"]),
        None if pw == confirm else "The two passwords do not match.",
        None if v["branch"] in site.BRANCH_AREA else "Choose your branch.",
        None if form.get("synthetic") == "yes" else "Please confirm that you will not enter real data.",
    ) if e]
    if errors:
        return cx.html("Create account", register_body(cx, errors, v), status=400)
    pw_hash = await run_in_threadpool(sec.hash_password, pw)
    # role is fixed: whatever else the form sends, self-registration only ever creates a patient account
    uid = store.create_user(cx.db, v["email"], v["full_name"], v["phone"], "patient", pw_hash, "self-registration",
                            branch=v["branch"])
    if uid is None:
        audit("auth.register.duplicate", email_sha256=sec.token_hash(v["email"])[:16], ip=cx.ip)
    else:
        audit("auth.register", user_id=uid, role="patient", branch=v["branch"], ip=cx.ip)
    # Same answer either way: the page must not reveal whether someone is already a patient of the lab.
    return cx.redirect("/login?registered=1")


# ---- sign in / sign out -------------------------------------------------------------------------------------

GENERIC_FAIL = "E-mail or password is wrong, or the account is temporarily locked. Try again, or wait 15 minutes."


def login_body(cx: Ctx, errors: list[str] | None = None, email: str = "", nxt: str = "", info: str = "") -> str:
    return f"""<div class="authwrap"><div class="auth">{LOGO}
<h1>Sign In</h1><p class="sub">{"Branch staff sign-in (device certificate verified)" if cx.branch_pc else "Patients, doctors and staff"}</p>
{messages(errors, info=info)}
<form method="post" action="/login"><input type="hidden" name="csrf" value="{esc(cx.csrf)}">
<input type="hidden" name="next" value="{esc(nxt)}">
{field("email", "Email Address", "email", value=email, placeholder="you@example.test", autocomplete="username", maxlength=120)}
{field("password", "Password", "password", placeholder="Your password", autocomplete="current-password")}
<button class="btn primary full" type="submit" data-busy="Signing in…">{icon("login")}Sign In</button></form>
{BRANCH_FOOT if cx.branch_pc else PORTAL_FOOT}</div></div>"""


PORTAL_FOOT = ('<p class="foot">New patient? <a href="/register">Create an account</a></p>'
               '<p class="foot">Forgot your password? Ask the lab front desk.</p>')
BRANCH_FOOT = ('<p class="foot">Branch PC: this computer has already proved itself with its device certificate. '
               'Sign in with your own branch staff account.</p>')


@app.get("/login")
def login_form(request: Request, next: str = "", registered: str = ""):
    cx = Ctx(request)
    if cx.user:
        return cx.redirect(ROLES[cx.user["role"]][1])
    info = ("If this e-mail address was not registered before, your account is ready. Sign in below."
            if registered else "")
    return cx.html("Sign in", login_body(cx, nxt=next if NEXT_RE.match(next or "-") and not next.startswith("//") else "",
                                         info=info))


@app.post("/login")
async def login(request: Request):
    form = await request.form()
    cx = Ctx(request)
    email = str(form.get("email", "")).strip().lower()[:120]
    nxt = str(form.get("next", ""))
    if not cx.post_ok(form):
        audit("csrf.rejected", path="/login", reason=cx.why, ip=cx.ip)
        return cx.html("Sign in", login_body(cx, ["Your form expired. Please try again."], email), status=403)
    if sec.ip_throttle.blocked(cx.ip):
        audit("auth.login.throttled", ip=cx.ip)
        return cx.html("Sign in", login_body(cx, [GENERIC_FAIL], email), status=429)
    u = store.user_by_email(cx.db, email)
    t = store.now()
    good = await run_in_threadpool(sec.check_password, str(form.get("password", ""))[:256], u["pw_hash"] if u else None)
    if u and good and not u["disabled"] and u["locked_until"] <= t:
        # Branch staff: two factors = this branch PC's device certificate (checked by nginx, mTLS) + the password.
        # Everyone else signs in on the portal, never on a branch PC.
        refusal = ""
        if u["role"] == "branch_staff" and not cx.branch_pc:
            refusal = ("Branch staff sign in on a branch PC at https://upload.dhrubotara.test/login: the PC proves "
                       "itself with its device certificate first.")
            reason = "branch_staff_needs_device_certificate"
        elif u["role"] == "branch_staff" and cx.device_cn != u["branch"]:
            refusal = (f"This account belongs to another branch. Sign in from a PC of your own branch "
                       f"(this PC is {cx.device_cn or 'unknown'}).")
            reason = "device_certificate_of_other_branch"
        elif u["role"] != "branch_staff" and cx.branch_pc:
            refusal = "Only branch staff sign in on a branch PC. Use https://portal.dhrubotara.test/login."
            reason = "role_not_allowed_on_branch_pc"
        if refusal:
            audit("auth.login.refused", reason=reason, user_id=u["id"], role=u["role"], device=cx.device_cn or "none",
                  ip=cx.ip)
            return cx.html("Sign in", login_body(cx, [refusal], email, nxt), status=403)
        tok = secrets.token_urlsafe(32)
        cx.db.execute("DELETE FROM sessions WHERE user_id=? AND (?-last_seen>? OR ?-created_at>?)",
                      (u["id"], t, sec.IDLE_SEC, t, sec.ABSOLUTE_SEC))
        cx.db.execute("INSERT INTO sessions(token_hash, user_id, created_at, last_seen, ip, bound) VALUES(?,?,?,?,?,?)",
                      (sec.token_hash(tok), u["id"], t, t, cx.ip, cx.device_serial or None))
        cx.db.execute("UPDATE users SET failed=0, locked_until=0, prev_login_at=last_login_at, prev_login_ip=last_login_ip,"
                      " last_login_at=?, last_login_ip=? WHERE id=?", (t, cx.ip, u["id"]))
        audit("auth.login.ok", user_id=u["id"], role=u["role"], ip=cx.ip,
              **({"device": cx.device_cn, "device_serial": cx.device_serial} if cx.branch_pc else {}))
        dest = nxt if NEXT_RE.match(nxt or "-") and not nxt.startswith("//") and nxt else ROLES[u["role"]][1]
        r = RedirectResponse(dest, status_code=303, headers=NO_STORE)
        r.set_cookie(sec.SESSION_COOKIE, tok, secure=True, httponly=True, samesite="strict", path="/")
        r.delete_cookie(sec.ANON_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        cx.db.close()
        return r
    sec.ip_throttle.fail(cx.ip)
    if u is None:
        audit("auth.login.fail", reason="unknown_account", email_sha256=sec.token_hash(email)[:16], ip=cx.ip)
    elif u["disabled"]:
        audit("auth.login.fail", reason="disabled", user_id=u["id"], ip=cx.ip)
    elif u["locked_until"] > t:
        audit("auth.login.fail", reason="locked", user_id=u["id"], ip=cx.ip)
    else:
        failed = u["failed"] + 1
        locked = t + sec.LOCK_SEC if failed >= sec.LOCK_AFTER else 0
        cx.db.execute("UPDATE users SET failed=?, locked_until=? WHERE id=?", (0 if locked else failed, locked, u["id"]))
        audit("auth.login.fail", reason="bad_password", user_id=u["id"], failures=failed, ip=cx.ip)
        if locked:
            audit("auth.lockout", user_id=u["id"], minutes=sec.LOCK_SEC // 60, ip=cx.ip)
    return cx.html("Sign in", login_body(cx, [GENERIC_FAIL], email, nxt), status=401)


@app.post("/logout")
async def logout(request: Request):
    form = await request.form()
    cx = Ctx(request)
    if cx.user is None:
        return cx.redirect("/login")
    if not cx.post_ok(form):
        audit("csrf.rejected", path="/logout", user_id=cx.user["id"], reason=cx.why, ip=cx.ip)
        return cx.html("Sign out", '<div class="card narrow"><h2>Sign-out request refused</h2>'
                                   '<p>The request did not come from this site\'s own sign-out button.</p></div>', status=403)
    cx.db.execute("DELETE FROM sessions WHERE token_hash=?", (cx.session_hash,))
    audit("auth.logout", user_id=cx.user["id"], ip=cx.ip)
    r = RedirectResponse("/login", status_code=303, headers=NO_STORE)
    r.delete_cookie(sec.SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    cx.db.close()
    return r


# ---- reports: shared helpers ---------------------------------------------------------------------------------

def signed_path(rid: str) -> str:
    return f"{REPORTS}/signed/{rid}.pdf"


def when(ts: int | float | None) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%d %b %Y, %H:%M UTC") if ts else "never"


def day(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%d %b %Y")


def hidden(cx: Ctx, **fields) -> str:
    return f'<input type="hidden" name="csrf" value="{esc(cx.csrf)}">' + "".join(
        f'<input type="hidden" name="{k}" value="{esc(str(v))}">' for k, v in fields.items())


def accessible(cx: Ctx, name: str) -> str | None:
    """The report id if the signed-in patient or doctor may open it; otherwise None (and an audit event)."""
    rid = name[:-4] if name.endswith(".pdf") else name
    if not ID_RE.match(rid) or not os.path.isfile(signed_path(rid)) or not store.has_access(cx.db, cx.user["id"], rid):
        audit("report.denied", user_id=cx.user["id"], role=cx.user["role"], report=rid if ID_RE.match(rid) else "?", ip=cx.ip)
        return None
    return rid


def not_found(cx: Ctx) -> Response:
    home = ROLES[cx.user["role"]][1]
    return cx.html("Not found", '<div class="card narrow"><h2>Report not found</h2><p>There is no report with this '
                                f'number on your account.</p><a class="btn primary" href="{home}">Back to my dashboard</a></div>',
                   status=404)


def report_actions(rid: str) -> str:
    return (f'<a class="btn sm" href="/reports/{rid}/verify">{icon("shield")}Verify</a> '
            f'<a class="btn sm primary" href="/reports/{rid}.pdf">{icon("download")}Download PDF</a>')


# ---- patient dashboard ---------------------------------------------------------------------------------------

@app.get("/patient")
def patient(request: Request, msg: str = ""):
    cx = Ctx(request)
    if (g := guard(cx, "patient")) is not None:
        return g
    u = cx.user
    docs = store.doctors(cx.db)
    rows = ""
    for rid in store.reports_of(cx.db, u["id"]):
        p = signed_path(rid)
        if not os.path.isfile(p):
            continue
        shared = [h for h in store.holders(cx.db, rid) if h["role"] == "doctor"]
        chips = "".join(
            f'<span class="chip">{esc(h["full_name"])}<form class="inline" method="post" action="/patient/reports/{rid}/unshare" data-confirm="Stop sharing this report with {esc(h['full_name'])}?">'
            f'{hidden(cx, doctor_id=h["id"])}<button class="btn link" type="submit" title="Stop sharing">stop</button></form></span>'
            for h in shared) or '<span class="muted">not shared</span>'
        options = "".join(f'<option value="{d["id"]}">{esc(d["full_name"])}</option>' for d in docs
                          if d["id"] not in {h["id"] for h in shared})
        share = (f'<form class="share" method="post" action="/patient/reports/{rid}/share">{hidden(cx)}'
                 f'<select name="doctor_id" aria-label="Doctor">{options}</select>'
                 f'<button class="btn sm" type="submit">Share with doctor</button></form>') if options else ""
        rows += (f'<tr><td><b>{rid}</b><div class="muted">released {day(os.path.getmtime(p))}</div></td>'
                 f'<td><span class="pill grey">Signed PDF</span><div class="muted">press Verify to check it</div></td>'
                 f'<td><div class="chips">{chips}</div>{share}</td><td class="act">{report_actions(rid)}</td></tr>')
    table = (f'<table class="t"><tr><th>Report</th><th>Status</th><th>Shared with</th><th></th></tr>{rows}</table>' if rows else
             '<p class="empty">No reports have been released to your account yet. When your results are ready, the lab '
             'links them to your account and they appear here.</p>')
    prev = (f'{when(u["prev_login_at"])} from {esc(u["prev_login_ip"] or "?")}' if u["prev_login_at"] else
            "this is your first sign-in")
    note = {"shared": "Report shared. The doctor can now open it in the doctor portal.",
            "unshared": "Sharing stopped. The doctor can no longer open this report.",
            "branch": "Your branch is saved."}.get(msg, "")
    body = f"""<div class="dhead"><div><div class="kicker">Patient dashboard</div><h1>Hello, {esc(u["full_name"])}</h1>
<p>Only you and the doctors you choose can open your reports.</p></div></div>
{messages(ok=note)}
<div class="dash"><div class="card"><h2>{icon("file")}My reports</h2>{table}</div>
<div><div class="card"><h3>My account</h3><table class="kv">
<tr><th>E-mail</th><td>{esc(u["email"])}</td></tr><tr><th>Phone</th><td>{esc(u["phone"] or "not given")}</td></tr>
<tr><th>Previous sign-in</th><td>{prev}</td></tr></table></div><br>
<div class="card"><h3>{icon("map")} My branch</h3>
<p class="mybranch">{esc(branch_name(u["branch"])) + ", Dhaka" if u["branch"] in site.BRANCH_AREA else "Not chosen yet."}</p>
<form method="post" action="/patient/branch" class="branchform">{hidden(cx)}{branch_select(u["branch"] or "", "Change branch")}
<button class="btn sm" type="submit">{icon("check-circle")}Save</button></form>
<p class="hint"><a href="/branches">See all branches</a></p>
<p class="hint">Not you? Sign out and tell the lab.</p></div><br>
<div class="card"><h3>{icon("share")} Sharing</h3><p>Pick a doctor next to a report. You can stop sharing at any time.</p></div></div></div>"""
    return cx.html("My reports", body, active="account", side="/patient")


async def patient_share_change(request: Request, rid: str, share: bool):
    form = await request.form()
    cx = Ctx(request)
    if (g := guard(cx, "patient")) is not None:
        return g
    if not cx.post_ok(form):
        audit("csrf.rejected", path=request.url.path, user_id=cx.user["id"], reason=cx.why, ip=cx.ip)
        return cx.html("Refused", '<div class="card narrow"><h2>Request refused</h2><p>The form expired or did not come '
                                  'from this site. Go back and try again.</p></div>', status=403)
    if accessible(cx, rid) is None:
        return not_found(cx)
    try:
        doc = store.user_by_id(cx.db, int(str(form.get("doctor_id", ""))))
    except ValueError:
        doc = None
    if doc is None or doc["role"] != "doctor" or doc["disabled"]:
        return cx.html("Refused", '<div class="card narrow"><h2>Unknown doctor</h2><p>Choose a doctor from the list.</p>'
                                  '<a class="btn primary" href="/patient">Back</a></div>', status=400)
    if share:
        store.grant(cx.db, rid, doc["id"], f"patient:{cx.user['id']}")
        audit("report.share", user_id=cx.user["id"], report=rid, doctor_id=doc["id"], ip=cx.ip)
    else:
        store.ungrant(cx.db, rid, doc["id"])
        audit("report.unshare", user_id=cx.user["id"], report=rid, doctor_id=doc["id"], ip=cx.ip)
    return cx.redirect(f"/patient?msg={'shared' if share else 'unshared'}")


@app.post("/patient/branch")
async def patient_branch(request: Request):
    form = await request.form()
    cx = Ctx(request)
    if (g := guard(cx, "patient")) is not None:
        return g
    if not cx.post_ok(form):
        audit("csrf.rejected", path=request.url.path, user_id=cx.user["id"], reason=cx.why, ip=cx.ip)
        return cx.html("Refused", '<div class="card narrow"><h2>Request refused</h2><p>The form expired or did not come '
                                  'from this site. Go back and try again.</p></div>', status=403)
    code = str(form.get("branch", ""))
    if code not in site.BRANCH_AREA:
        return cx.html("Refused", '<div class="card narrow"><h2>Unknown branch</h2><p>Choose a branch from the list.</p>'
                                  '<a class="btn primary" href="/patient">Back</a></div>', status=400)
    store.set_branch(cx.db, cx.user["id"], code)
    audit("patient.branch", user_id=cx.user["id"], branch=code, ip=cx.ip)
    return cx.redirect("/patient?msg=branch")


@app.post("/patient/reports/{rid}/share")
async def patient_share(rid: str, request: Request):
    return await patient_share_change(request, rid, True)


@app.post("/patient/reports/{rid}/unshare")
async def patient_unshare(rid: str, request: Request):
    return await patient_share_change(request, rid, False)


# ---- report download and in-portal verification (patients and doctors with access) ------------------------------

@app.get("/reports/{name}")
def report(name: str, request: Request):
    cx = Ctx(request)
    if (g := guard(cx, "patient", "doctor")) is not None:
        return g
    rid = accessible(cx, name)
    if rid is None:  # same answer for "does not exist" and "not yours": report numbers cannot be probed
        return not_found(cx)
    audit("report.download", user_id=cx.user["id"], role=cx.user["role"], report=rid, ip=cx.ip)
    cx.db.close()
    return FileResponse(signed_path(rid), media_type="application/pdf", filename=f"{rid}.pdf", headers=NO_STORE)


@app.get("/reports/{rid}/verify")
@app.get("/patient/reports/{rid}/verify")
async def report_verify(rid: str, request: Request):
    cx = Ctx(request)
    if (g := guard(cx, "patient", "doctor")) is not None:
        return g
    if accessible(cx, rid) is None:
        return not_found(cx)
    with open(signed_path(rid), "rb") as f:
        data = f.read(reportcheck.MAX_PDF + 1)
    res = await run_in_threadpool(reportcheck.check, data)
    audit("report.verify", user_id=cx.user["id"], role=cx.user["role"], report=rid, verdict=res["verdict"],
          reason=res.get("reason"), ip=cx.ip)
    back = ROLES[cx.user["role"]][1]
    body = (f'<div class="narrow"><div class="kicker">Report {rid}</div><h1>Signature check</h1><div class="card">'
            f'<p>The lab checked the stored copy: the pathologist\'s signature, the timestamp, and whether the '
            f'signing certificate is on the revocation list.</p>{verdict_box(res)}'
            f'<a class="btn primary" href="/reports/{rid}.pdf">Download PDF</a> <a class="btn" href="{back}">Back</a></div></div>')
    return cx.html(f"Check {rid}", body, active="account", side=ROLES[cx.user["role"]][1])


# ---- doctor portal ------------------------------------------------------------------------------------------------

@app.get("/doctor")
def doctor(request: Request):
    cx = Ctx(request)
    if (g := guard(cx, "doctor")) is not None:
        return g
    rows = ""
    for rid in store.reports_of(cx.db, cx.user["id"]):
        p = signed_path(rid)
        if not os.path.isfile(p):
            continue
        hs = store.holders(cx.db, rid)
        patients = ", ".join(esc(h["full_name"]) for h in hs if h["role"] == "patient") or "—"
        mine = next((h for h in hs if h["id"] == cx.user["id"]), None)
        by = "the patient" if mine and str(mine["granted_by"]).startswith("patient:") else "the lab"
        rows += (f'<tr><td><b>{rid}</b><div class="muted">signed {day(os.path.getmtime(p))}</div></td><td>{patients}</td>'
                 f'<td>{by}<div class="muted">{when(mine["granted_at"]) if mine else ""}</div></td>'
                 f'<td class="act">{report_actions(rid)}</td></tr>')
    table = (f'<table class="t"><tr><th>Report</th><th>Patient</th><th>Shared by</th><th></th></tr>{rows}</table>' if rows else
             '<p class="empty">No reports have been shared with you yet. A patient shares a report from their dashboard, '
             'or the lab releases it to you.</p>')
    body = f"""<div class="dhead"><div><div class="kicker">Doctor</div><h1>Doctor portal</h1>
<p>Reports your patients or the lab shared with you.</p></div></div>
<div class="dash"><div class="card"><h2>{icon("stethoscope")}Reports shared with me</h2>{table}</div>
<div><a class="card" href="/verify"><div class="badge g">{icon("check-file")}</div><h3>Got a report by e-mail or chat?</h3>
<p>Upload it and see if it is genuine.</p><span class="more">Check a report {icon("arrow")}</span></a></div></div>"""
    return cx.html("Doctor portal", body, active="account", side="/doctor")


# ---- diagnostic staff portal -------------------------------------------------------------------------------------

def report_ids() -> list[str]:
    ids = set()
    for sub in ("signed", "unsigned"):
        try:
            ids |= {n[:-4] for n in os.listdir(f"{REPORTS}/{sub}") if n.endswith(".pdf") and ID_RE.match(n[:-4])}
        except OSError:
            pass
    return sorted(ids)


STAFF_MSG = {"released": ("ok", "Report released."), "removed": ("ok", "Access removed."),
             "noaccount": ("err", "No patient or doctor account has that e-mail address."),
             "unsigned": ("err", "Only signed reports can be released. The pathologist must sign it first."),
             "already": ("info", "That account can already open this report.")}


def btag(h) -> str:
    return (f'<span class="btag">{icon("map")}{esc(site.BRANCH_AREA[h["branch"]])}</span>'
            if h["role"] == "patient" and h["branch"] in site.BRANCH_AREA else "")


@app.get("/staff")
def staff(request: Request, msg: str = ""):
    cx = Ctx(request)
    if (g := guard(cx, "lab_staff")) is not None:
        return g
    rows, n_signed, n_wait = "", 0, 0
    for rid in report_ids():
        signed = os.path.isfile(signed_path(rid))
        n_signed += signed
        n_wait += not signed
        if signed:
            status = f'<span class="pill good">Signed</span><div class="muted">{when(os.path.getmtime(signed_path(rid)))}</div>'
            hs = store.holders(cx.db, rid)
            chips = "".join(
                f'<span class="chip">{btag(h)}{esc(h["full_name"])} · {esc(ROLES[h["role"]][0].lower())}'
                f'<form class="inline" method="post" action="/staff/revoke">{hidden(cx, report=rid, user_id=h["id"])}'
                f'<button class="btn link" type="submit" title="Remove access">remove</button></form></span>' for h in hs
            ) or '<span class="muted">not released</span>'
            release = (f'<form class="share" method="post" action="/staff/release">{hidden(cx, report=rid)}'
                       f'<input class="sm" type="email" name="email" required maxlength="120" placeholder="patient or doctor e-mail">'
                       f'<button class="btn sm primary" type="submit">Release</button></form>')
            access = f'<div class="chips">{chips}</div>{release}'
        else:
            status = '<span class="pill warn">Awaiting pathologist signature</span>'
            access = '<span class="muted">cannot be released until signed</span>'
        rows += f'<tr><td><b>{rid}</b></td><td>{status}</td><td>{access}</td></tr>'
    kind, text = STAFF_MSG.get(msg, ("", ""))
    note = messages(**({"errors": [text]} if kind == "err" else {kind: text})) if kind else ""
    body = f"""<div class="dhead"><div><div class="kicker">Diagnostic staff</div><h1>Report release desk</h1>
<p>Signed in as {esc(cx.user["full_name"])}. {n_signed} signed, {n_wait} awaiting signature.</p></div></div>{note}
<div class="dash"><div class="card"><h2>{icon("flask")}Reports</h2>
<table class="t"><tr><th>Report</th><th>Status</th><th>Who can open it</th></tr>{rows}</table></div>
<div><div class="card"><h3>{icon("signature")} Signing stays with the pathologist</h3><p>This portal holds no signing key;
only signed reports can be released.</p></div><br>
<div class="card"><h3>Before you release</h3><ul class="steps"><li>Check the patient's identity.</li>
<li>Release to the patient's own account.</li><li>Every action is logged.</li></ul></div></div></div>"""
    return cx.html("Release desk", body, active="account", side="/staff")


@app.post("/staff/release")
@app.post("/staff/revoke")
async def staff_change(request: Request):
    form = await request.form()
    cx = Ctx(request)
    if (g := guard(cx, "lab_staff")) is not None:
        return g
    if not cx.post_ok(form):
        audit("csrf.rejected", path=request.url.path, user_id=cx.user["id"], reason=cx.why, ip=cx.ip)
        return cx.html("Refused", '<div class="card narrow"><h2>Request refused</h2><p>The form expired or did not come '
                                  'from this site.</p><a class="btn primary" href="/staff">Back</a></div>', status=403)
    rid = str(form.get("report", ""))
    if not ID_RE.match(rid):
        return cx.redirect("/staff")
    if request.url.path.endswith("/revoke"):
        try:
            uid = int(str(form.get("user_id", "")))
        except ValueError:
            return cx.redirect("/staff")
        if store.ungrant(cx.db, rid, uid):
            audit("staff.report.remove", user_id=cx.user["id"], report=rid, target_user_id=uid, ip=cx.ip)
        return cx.redirect("/staff?msg=removed")
    if not os.path.isfile(signed_path(rid)):
        audit("staff.report.release.refused", user_id=cx.user["id"], report=rid, reason="unsigned", ip=cx.ip)
        return cx.redirect("/staff?msg=unsigned")
    target = store.user_by_email(cx.db, str(form.get("email", "")))
    if target is None or target["role"] not in ("patient", "doctor") or target["disabled"]:
        return cx.redirect("/staff?msg=noaccount")
    if not store.grant(cx.db, rid, target["id"], f"staff:{cx.user['id']}"):
        return cx.redirect("/staff?msg=already")
    audit("staff.report.release", user_id=cx.user["id"], report=rid, target_user_id=target["id"],
          target_role=target["role"], ip=cx.ip)
    return cx.redirect("/staff?msg=released")


# ---- branch portal (only on a branch PC: upload.dhrubotara.test, device certificate + password) ---------------------

def device_cert_rows(request: Request) -> str:
    rows = []
    try:
        from cryptography import x509
        from urllib.parse import unquote
        cert = x509.load_pem_x509_certificate(unquote(request.headers.get("x-client-cert", "")).encode())
        cn = lambda name: ", ".join(a.value for a in name if a.oid.dotted_string == "2.5.4.3")  # noqa: E731
        left = (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
        rows = [("Device", cn(cert.subject)), ("Issued by", cn(cert.issuer)), ("Serial", f"{cert.serial_number:X}"),
                ("Valid until", cert.not_valid_after_utc.strftime("%d %b %Y") + f" ({left} days left)")]
    except Exception as e:  # noqa: BLE001
        rows = [("Device certificate", f"could not be read ({type(e).__name__})")]
    return "".join(f"<tr><th>{esc(k)}</th><td>{esc(str(v))}</td></tr>" for k, v in rows)


def branch_uploads(branch: str, limit: int = 15) -> tuple[list[dict], int, int]:
    events = []
    try:
        with open(UPLOAD_LOG, encoding="utf-8") as f:
            for line in f.readlines()[-3000:]:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("branch") == branch:
                    events.append(e)
    except OSError:
        pass
    acc = sum(e.get("event") == "upload.accepted" for e in events)
    return events[-limit:][::-1], acc, len(events) - acc


@app.get("/branch")
def branch(request: Request):
    cx = Ctx(request)
    if not cx.branch_pc:
        body = ('<div class="card narrow"><div class="kicker">Branch staff</div><h2>Use a branch PC</h2><p>The branch '
                'portal opens only on a branch PC, at <code>https://upload.dhrubotara.test/branch</code>. The PC proves '
                'itself with its own device certificate (mutual TLS) before anyone can sign in: a stolen password alone '
                'is not enough.</p></div>')
        if cx.user is not None:
            audit("access.denied", user_id=cx.user["id"], role=cx.user["role"], path="/branch", ip=cx.ip,
                  reason="not_on_branch_pc")
        return cx.html("Branch portal", body, status=403)
    if (g := guard(cx, "branch_staff")) is not None:
        return g
    br = cx.user["branch"]
    events, acc, rej = branch_uploads(br)
    rows = "".join(
        f'<tr><td>{esc(str(e.get("ts", ""))[:19].replace("T", " "))}</td>'
        f'<td>{"<span class=\"pill good\">accepted</span>" if e.get("event") == "upload.accepted" else "<span class=\"pill bad\">refused</span>"}</td>'
        f'<td class="muted">{esc(str(e.get("upload_id") or e.get("reason") or ""))[:70]}</td></tr>' for e in events
    ) or '<tr><td colspan="3" class="empty">No uploads from this branch yet.</td></tr>'
    body = f"""<div class="dhead"><div><div class="kicker">Branch {esc(br)}</div><h1>Branch portal</h1>
<p>Signed in as {esc(cx.user["full_name"])} on PC <b>{esc(cx.device_cn)}</b>: device certificate + your password.</p></div></div>
<div class="dash"><div class="card"><h2>Sample uploads from this branch</h2>
<p class="muted">{acc} accepted, {rej} refused (head office log). Uploads are sent by the branch PC's upload service over
mutual TLS; a refused upload stays in the PC's queue and is retried.</p>
<table class="t"><tr><th>Time (UTC)</th><th>Result</th><th>Upload ID / reason</th></tr>{rows}</table></div>
<div><div class="card"><h3>This PC's device certificate</h3><table class="kv">{device_cert_rows(request)}</table>
<p class="hint">If this PC is lost or stolen, call head office: its certificate is revoked and it can no longer connect.</p></div><br>
<div class="card"><h3>Head office revocation list</h3><table class="kv">{crl_rows()}</table></div></div></div>"""
    return cx.html("Branch portal", body, active="account", side="/branch")


# ---- public project pages (Phase 9c) --------------------------------------------------------------------------

@app.get("/static/soc.css")
def soc_css():
    return Response(soc.SOC_CSS, media_type="text/css", headers={"Cache-Control": "max-age=300"})


@app.get("/about")
def about(request: Request):
    cx = Ctx(request)
    return cx.html("About", site.about_body(), active="about", soc_css=True)


@app.get("/branches")
def branches(request: Request):
    cx = Ctx(request)
    return cx.html("Branches", site.branches_body(), active="branches")


@app.get("/evidence")
def evidence(request: Request):
    cx = Ctx(request)
    if soc.dash is None:
        return cx.html("Evidence", f'<div class="card">{esc(soc.dash_error())}</div>', status=503, active="evidence")
    side = "/evidence" if cx.user is not None and cx.user["role"] == "security_admin" else ""
    return cx.html("Tests & evidence", site.evidence_body(), active="evidence", soc_css=True, side=side)


@app.get("/evidence/{eid}")
def evidence_item(eid: str, request: Request):
    cx = Ctx(request)
    body = soc.evidence_detail_html(eid) if soc.dash and re.fullmatch(r"E-\d{2,3}", eid) else None
    if body is None:
        return cx.html("Not found", '<div class="card narrow"><h2>No such evidence item</h2>'
                                    '<a class="btn primary" href="/evidence">All evidence</a></div>', status=404, active="evidence")
    return cx.html(f"Evidence {eid}", f'<p><a href="/evidence">← all evidence</a></p>{body}', active="evidence", soc_css=True)


@app.get("/screenshots/{name}")
def screenshot(name: str):
    r = soc.screenshot(name) if soc.dash and re.fullmatch(r"[A-Za-z0-9._-]+\.(png|jpe?g)", name) else None
    if r is None:
        return JSONResponse({"detail": "not found"}, status_code=404)
    return Response(r[0], media_type=r[1], headers={"Cache-Control": "max-age=300"})


# ---- security administration: the command center, read-only (Phase 9c) -------------------------------------------

def admin_view(request: Request, key: str):
    cx = Ctx(request)
    if (g := guard(cx, "security_admin")) is not None:
        return g
    title, lead, html_ = soc.admin_section(key)
    audit("admin.view", user_id=cx.user["id"], section=key or "overview", ip=cx.ip)
    body = (f'<div class="dhead"><div><div class="kicker">Security administration · read-only</div><h1>{esc(title)}</h1>'
            f'<p>{esc(lead)}</p></div></div>{html_}')
    return cx.html(title, body, active="account", side=soc.SECTIONS[key][0], soc_css=True)


@app.get("/admin")
def admin_overview(request: Request):
    return admin_view(request, "")


@app.get("/admin/{section}")
def admin_section(section: str, request: Request):
    if section == "portal":
        return admin_portal(request)
    if section not in soc.SECTIONS or not section:
        cx = Ctx(request)
        if (g := guard(cx, "security_admin")) is not None:
            return g
        return cx.html("Not found", '<div class="card narrow"><h2>No such section</h2></div>', status=404, side="/admin")
    return admin_view(request, section)


def admin_portal(request: Request):
    cx = Ctx(request)
    if (g := guard(cx, "security_admin")) is not None:
        return g
    audit("admin.view", user_id=cx.user["id"], section="portal", ip=cx.ip)
    ok, n, head = store.verify_audit()
    t = store.now()
    users = cx.db.execute("SELECT * FROM users ORDER BY role, id").fetchall()
    counts = {r: sum(1 for u in users if u["role"] == r) for r in ROLES}
    events = []
    try:
        with open(store.AUDIT, encoding="utf-8") as f:
            events = [json.loads(x) for x in f.readlines()[-400:] if x.strip()]
    except (OSError, ValueError):
        pass
    day = [e for e in events if e.get("ts", "") >= store.iso(t - 86400)]
    k = lambda ev: sum(1 for e in day if e.get("event") == ev)  # noqa: E731
    kpis = [("Accounts", str(len(users)), " · ".join(f"{v} {ROLES[r][0].lower()}" for r, v in counts.items() if v), "info"),
            ("Sign-ins (24 h)", str(k("auth.login.ok")), f'{k("auth.login.fail")} failed · {k("auth.lockout")} lockouts',
             "warn" if k("auth.lockout") else "ok"),
            ("Refused (24 h)", str(k("access.denied") + k("report.denied") + k("auth.login.refused") + k("csrf.rejected")),
             "wrong role, not-yours reports, wrong device, forged forms", "info"),
            ("Audit log chain", "INTACT" if ok else "BROKEN", f"{n} entries" if ok else head, "ok" if ok else "bad")]
    kp = '<div class="kpis">' + "".join(f'<div class="kpi {s}"><div class="kl">{esc(a)}</div><div class="kv2">{esc(b)}</div>'
                                        f'<div class="kn">{esc(c)}</div></div>' for a, b, c, s in kpis) + "</div>"
    urows = "".join(
        f'<tr><td>{u["id"]}</td><td>{esc(u["full_name"])}</td><td>{esc(u["email"])}</td><td>{esc(ROLES[u["role"]][0])}'
        f'{" · " + esc(u["branch"]) if u["branch"] else ""}</td><td>{"disabled" if u["disabled"] else ("locked" if u["locked_until"] > t else "active")}</td>'
        f'<td>{when(u["last_login_at"])}</td><td>{esc(u["created_by"])}</td></tr>' for u in users)
    sev = {"auth.login.fail": "warn", "auth.lockout": "bad", "access.denied": "warn", "report.denied": "warn",
           "auth.login.refused": "bad", "csrf.rejected": "bad", "auth.session.device_mismatch": "bad", "auth.login.throttled": "bad"}
    erows = "".join(
        f'<tr><td>{e.get("seq")}</td><td>{esc(str(e.get("ts", "")).replace("T", " ")[:19])}</td>'
        f'<td><span class="b {sev.get(e.get("event"), "info")}">{esc(str(e.get("event")))}</span></td>'
        f'<td>{esc(str(e.get("user_id", "")))}</td>'
        f'<td class="muted">{esc(", ".join(f"{a}={b}" for a, b in e.items() if a not in ("seq", "ts", "event", "user_id", "prev", "hash")))[:140]}</td></tr>'
        for e in events[-60:][::-1])
    body = (f'<div class="dhead"><div><div class="kicker">Security administration · read-only</div><h1>Accounts & audit log</h1>'
            f'<p>Portal accounts and the hash-chained security audit log (sign-ins, refusals, downloads, releases).</p></div></div>'
            f'<div class="soc"><div class="grid">{kp}'
            f'<div class="panel wide"><div class="ph"><h2>Security events (newest first)</h2><span class="sub">chain '
            f'{"verified" if ok else "BROKEN: " + esc(head)} · head {esc(head[:16]) if ok else ""}</span></div><div class="tw"><table>'
            f'<tr><th>#</th><th>Time (UTC)</th><th>Event</th><th>User</th><th>Details</th></tr>{erows}</table></div></div>'
            f'<div class="panel wide"><div class="ph"><h2>Accounts</h2><span class="sub">changes only through the admin CLI '
            f'(two people: the operator and this log)</span></div><div class="tw"><table><tr><th>ID</th><th>Name</th><th>E-mail</th>'
            f'<th>Role</th><th>State</th><th>Last sign-in</th><th>Created by</th></tr>{urows}</table></div></div></div></div>')
    return cx.html("Accounts & audit log", body, active="account", side="/admin/portal", soc_css=True)
