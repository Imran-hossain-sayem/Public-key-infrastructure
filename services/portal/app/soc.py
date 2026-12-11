"""Phase 9c (D-38): the security command center inside the portal.

The portal does not copy the dashboard: it imports the SAME file (services/lab-dashboard/dashboard.py, mounted
read-only at /srv/soc) and the same read-only data mounts (/data/ca, /data/pki-public, /data/approvals,
/data/audit, /data/probe, /data/reports, /data/evidence, /data/docs). So the admin console and the 127.0.0.1:6081
dashboard always show the same live numbers. Nothing here writes anything.

  status_bar()        coarse public status (root CA, issuing CA, TLS, branch mTLS) for the bar on every page
  admin_section(key)  the dashboard's sections, links rewritten to /admin/..., for the security administrator only
  SOC_CSS             the dashboard stylesheet with every selector scoped under .soc (no clash with the portal's)
"""
import re
import sys
import time

sys.path.insert(0, "/srv/soc")
try:
    import dashboard as dash  # noqa: E402  (services/lab-dashboard/dashboard.py, read-only mount)
    LOAD_ERROR = ""
except Exception as e:  # noqa: BLE001  (the site must still work without it; the problem is shown to the admin)
    dash = None
    LOAD_ERROR = f"{type(e).__name__}: {e}"

SECTIONS = {  # key -> (portal path, title, dashboard function name, lead)
    "": ("/admin", "Security overview", "overview", "Live state of the Health & Hope PKI: who is trusted, what is protected and what was blocked."),
    "pki": ("/admin/pki", "PKI & certificate authority", "pki_page", "Offline root, online issuing CA, every certificate it has signed, expiry and revocation."),
    "comms": ("/admin/comms", "Secure communication", "comms_page", "TLS 1.3 for patients and doctors; mutual TLS for every branch upload."),
    "signatures": ("/admin/signatures", "Digital signatures", "signatures_page", "Reports signed by the pathologist and timestamped, checkable by any doctor."),
    "monitoring": ("/admin/monitoring", "Security monitoring", "monitoring_page", "Expiry, revocation, AI-impersonation attempts, two-person approvals and the independent issuance audit."),
}


def _relink(html: str) -> str:
    """Dashboard links -> portal links (/pki -> /admin/pki ...; evidence and screenshots are public portal pages)."""
    html = re.sub(r'href="/(pki|comms|signatures|monitoring)"', r'href="/admin/\1"', html)
    html = html.replace('href="/"', 'href="/admin"')
    return html


def _scope(css: str, scope: str = ".soc") -> str:
    out, i = [], 0
    for m in re.finditer(r"([^{}]+)\{([^{}]*)\}|(@media[^{]+)\{|\}", css):
        if m.group(3):
            out.append(m.group(3).strip() + "{")
        elif m.group(0) == "}":
            out.append("}")
        else:
            sels = []
            for s in m.group(1).split(","):
                s = s.strip()
                if s in ("html", "body", "*"):
                    s = scope if s != "*" else f"{scope} *"
                elif s.startswith(("html", "body")):
                    s = scope + s[4:] if s.startswith("body") else scope + s[4:]
                else:
                    s = f"{scope} {s}"
                sels.append(s)
            out.append(",".join(sels) + "{" + m.group(2) + "}")
    return "\n".join(out)


SOC_CSS = (_scope(dash.CSS) if dash else "") + """
.soc{font-size:15px;color:#0f1f3d}.soc .status{margin-bottom:1rem}.soc .grid{margin-top:.2rem}
.soc h1{font-size:1.4rem}"""

_cache: dict = {}


def status_bar() -> list[tuple[str, str, str]]:
    """[(label, value, state)] for the public bar. Cached 30 s: reading certificates on every request is wasteful."""
    hit = _cache.get("bar")
    if hit and time.time() - hit[0] < 30:
        return hit[1]
    bar = [("Root CA", "Offline", "ok"), ("Issuing CA", "unknown", "warn"), ("Portal TLS", "TLS 1.3 · HSTS", "ok"),
           ("Branch uploads", "mTLS enforced", "ok")]
    if dash:
        try:
            cards = {c["t"]: c for c in dash.status_cards()}
            r, i, t = cards.get("Root CA"), cards.get("Issuing CA 1"), cards.get("TLS protocol (live)")
            bar[0] = ("Root CA", "Offline (air-gapped)", r["s"] if r else "warn")
            bar[1] = ("Issuing CA", i["v"].title() if i else "unknown", i["s"] if i else "warn")
            if t and t["s"] == "ok":
                bar[2] = ("Portal TLS", "TLS 1.3 · HSTS", "ok")
            elif t:
                bar[2] = ("Portal TLS", "TLS 1.3 · HSTS (no live probe)", "warn")
        except Exception:  # noqa: BLE001
            pass
    _cache["bar"] = (time.time(), bar)
    return bar


def cards_html() -> str:
    cards = dash.status_cards()
    return '<div class="status">' + "".join(
        f'<a class="sc {c["s"]}" href="{"/admin" + (c["href"] if c["href"] != "/" else "")}"><div class="sct"><span aria-hidden="true">'
        f'{dash.E(c["icon"])}</span> {dash.E(c["t"])}</div><div class="scv">{dash.badge(c["s"], c["v"])}</div>'
        f'<div class="scn">{dash.E(c["n"])}</div></a>' for c in cards) + "</div>"


def admin_section(key: str) -> tuple[str, str, str]:
    """(title, lead, html) for one command-center section."""
    path, title, fn, lead = SECTIONS[key]
    if dash is None:
        return title, lead, f'<div class="card"><h2>Security data unavailable</h2><p>{dash_error()}</p></div>'
    try:
        body = getattr(dash, fn)()
        stamp = dash.E(dash.read(f"{dash.CA}/exported_at.txt", "not yet").strip())
        html = (f'<div class="soc"><div class="live"><span class="dot" aria-hidden="true"></span>Live · CA status exported '
                f'{stamp} · read-only</div><br>{cards_html()}<div class="grid">{body}</div></div>')
        return title, lead, _relink(html)
    except Exception as e:  # noqa: BLE001
        return title, lead, f'<div class="card"><h2>Could not read lab data</h2><p>{dash.E(type(e).__name__)}: {dash.E(str(e))}</p></div>'


def dash_error() -> str:
    return f"The command-center module could not be loaded ({LOAD_ERROR}). Check the /srv/soc mount."


def evidence_html() -> str:
    return '<div class="soc"><div class="grid">' + dash.evidence_page() + "</div></div>"


def evidence_detail_html(eid: str) -> str | None:
    body = dash.evidence_detail(eid)
    return None if body is None else '<div class="soc"><div class="grid">' + body + "</div></div>"


def screenshot(name: str) -> tuple[bytes, str] | None:
    if name not in dash.screenshots():
        return None
    try:
        with open(f"{dash.EV}/screenshots/{name}", "rb") as f:
            return f.read(), ("image/png" if name.endswith(".png") else "image/jpeg")
    except OSError:
        return None


def diagrams() -> dict:
    return {"network": dash.network_svg(), "signing": dash.signing_svg()} if dash else {}
