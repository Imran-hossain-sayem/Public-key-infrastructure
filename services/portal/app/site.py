"""Phase 9c (D-38): public pages of the Dhrubotara website: About, Branches, Evidence.
The Project report page was removed from the website on team request (D-42); the report lives in docs/.
"""
from app import soc
from app.ui import esc, icon


def about_body() -> str:
    d = soc.diagrams()
    return f"""<div class="dhead"><div><div class="kicker">About Health &amp; Hope Diagnostic Center</div>
<h1>A diagnostic laboratory that can prove its reports are genuine</h1></div></div>
<div class="grid3">
<div class="card lift"><div class="badge">{icon("building")}</div><h3>Dhaka head office + 3 branches</h3>
<p>About 140 staff, 12 pathologists and 1,200 samples a day.</p></div>
<div class="card lift"><div class="badge g">{icon("signature")}</div><h3>Results online, signed</h3>
<p>Branches upload over mutual TLS; pathologists sign every report; patients download and share.</p></div>
<div class="card lift"><div class="badge w">{icon("shield")}</div><h3>From weak to verifiable</h3>
<p>Shared passwords, a self-signed certificate and scanned signatures were replaced by certificate-based controls.</p></div></div>
<div class="grid2">
<div class="card"><h2>How a report reaches you</h2><div class="soc">{d.get("signing", "")}</div></div>
<div class="card"><h2>How the networks are separated</h2><div class="soc">{d.get("network", "")}</div></div></div>
<br><div class="card"><h2>The security behind the website</h2><div class="grid3 tight">
<div><h3>{icon("key")}Two-tier certificate authority</h3><p>An offline root CA signs only the issuing CA, which issues
every other certificate.</p></div>
<div><h3>{icon("users")}Two-person approval</h3><p>No certificate without two approvers, so one faked call or deep-fake
voice is not enough.</p></div>
<div><h3>{icon("activity")}Monitoring</h3><p>An auditor checks every certificate; revocation lists and OCSP flag the
ones no longer trusted.</p></div></div>
<p><a class="btn" href="/evidence">{icon("clipboard")}Test evidence</a></p></div>"""


# Branch areas are a team scenario choice (the course spec only says "three sample-collection branches"
# and a central lab in Dhaka); see docs/design-decisions.md D-41. Areas only, no street addresses.
BRANCHES = [
    ("br-01", "BR-01", "Mirpur", "Mirpur, Dhaka", "ok", "Live in the lab",
     "Branch PC <code>branch-01</code> uploads over mutual TLS with its own device certificate.",
     ["Device certificate: active", "Refused upload waits in the local queue", "Sign-in session bound to this PC's certificate"]),
    ("br-02", "BR-02", "Uttara", "Uttara, Dhaka", "warn", "Revoked, then re-keyed",
     "Its device certificate was revoked in the revocation test (TC-11); uploads stopped at once. "
     "A new key and certificate brought it back.",
     ["Old certificate on the revocation list", "New certificate after two-person approval",
      "Copied session cookie from BR-01 does not work here"]),
    ("br-03", "BR-03", "Jatrabari", "Jatrabari, Dhaka", "plan", "Same design, not in the lab",
     "Not built as a container. It would join exactly like BR-01: own key, own certificate, two-person approval.",
     ["No shared password", "No certificate, no upload", "Same TLS 1.3 policy as every branch"]),
]
BRANCH_AREA = {b[1]: b[2] for b in BRANCHES}  # "BR-01" -> "Mirpur": the branch a patient picks
_PIN = {"br-01": (110, 110), "br-02": (196, 46), "br-03": (300, 196)}
_LBL = {"br-01": -18, "br-02": -18, "br-03": 28}
_STATE = {"ok": ("g", "check-circle"), "warn": ("w", "key"), "plan": ("", "clock")}


def _branch_map() -> str:
    hx, hy = 196, 150
    lines = "".join(f'<line class="lk {b[4]}" x1="{hx}" y1="{hy}" x2="{_PIN[b[0]][0]}" y2="{_PIN[b[0]][1]}"/>' for b in BRANCHES)
    pins = "".join(
        f'<a href="#{b[0]}" class="pin {b[4]}"><circle cx="{_PIN[b[0]][0]}" cy="{_PIN[b[0]][1]}" r="11"/>'
        f'<text x="{_PIN[b[0]][0]}" y="{_PIN[b[0]][1] + _LBL[b[0]]}" text-anchor="middle">{b[1]} · {b[2]}</text></a>' for b in BRANCHES)
    return (f'<svg class="bmap" viewBox="0 0 400 260" role="img" aria-label="Schematic map: head office in central Dhaka '
            f'linked to branches in Mirpur, Uttara and Jatrabari">'
            f'<path class="river" d="M20 250 C 70 200, 40 120, 90 60 S 60 10, 70 0"/>'
            f'<path class="river" d="M400 120 C 340 170, 330 230, 300 260"/>{lines}{pins}'
            f'<g class="ho"><rect x="{hx - 15}" y="{hy - 15}" width="30" height="30" rx="7"/>'
            f'<text x="{hx}" y="{hy + 32}" text-anchor="middle">Head office · central lab</text></g>'
            f'<text class="cap" x="392" y="254" text-anchor="end">Schematic · not to scale</text></svg>')


def branches_body() -> str:
    cards = ""
    for bid, code, area, place, st, label, desc, facts in BRANCHES:
        cls, ic = _STATE[st]
        li = "".join(f"<li>{icon('check-circle')}{f}</li>" for f in facts)
        cards += (f'<article class="card bcard {st}" id="{bid}"><div class="bh"><div class="badge {cls}">{icon("map")}</div>'
                  f'<div><div class="kicker">{code}</div><h3>{area} branch</h3><div class="place">{icon("map")}{place}</div></div>'
                  f'<span class="bstate {st}">{icon(ic)}{label}</span></div><p>{desc}</p><ul class="facts">{li}</ul></article>')
    return f"""<div class="dhead"><div><div class="kicker">Branches</div><h1>Our sample collection branches</h1>
<p>Give a sample at a branch near you; your report is made and signed at the Dhaka central lab.</p></div></div>
<div class="bstats">
<div><b>3</b><span>branches in Dhaka</span></div><div><b>1</b><span>central lab</span></div>
<div><b>TLS 1.3</b><span>mutual TLS on every upload</span></div><div><b>0</b><span>shared passwords</span></div></div>
<div class="bwrap"><div class="card mapcard"><h2>{icon("map")}Where we are</h2>{_branch_map()}
<p class="hint">Click a branch to see it.</p></div>
<div class="blist">{cards}</div></div>
<div class="grid2"><div class="card"><h2>{icon("lock")}How every branch upload is protected</h2><ol class="bflow">
<li><b>Server checked</b><span>The PC connects to <code>upload.dhrubotara.test</code> over TLS 1.3 and checks the lab's certificate.</span></li>
<li><b>PC checked</b><span>The server asks for the PC's device certificate and checks the revocation list.</span></li>
<li><b>Wrong certificate, no data</b><span>Missing, untrusted, expired, revoked or wrong-type: refused before any data is read.</span></li>
<li><b>Right branch only</b><span>Data must belong to the branch named in the certificate.</span></li>
<li><b>Link down?</b><span>The upload waits in the local queue and is sent later.</span></li></ol></div>
<div class="card"><h2>{icon("user")}For branch staff</h2>
<p>Your PC proves itself with its certificate first, then you sign in. A stolen password alone is not enough.</p>
<p><code>https://upload.dhrubotara.test/login</code><br><span class="hint">Works on branch PCs only.</span></p>
<h3>{icon("alert")}Old branch PC</h3>
<p>The one PC that only speaks TLS 1.0 is taken off upload duty until it is replaced. The lab never lowers its TLS settings for it.</p></div></div>"""


def evidence_body() -> str:
    return ('<div class="dhead"><div><div class="kicker">Tests & evidence</div><h1>Every test, its result and the log behind it</h1>'
            '<p>A test is marked PASS only after it was run in the lab. Click an evidence ID to read the raw log.</p></div></div>'
            + soc.evidence_html())
