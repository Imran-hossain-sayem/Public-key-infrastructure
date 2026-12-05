"""Dhrubotara PKI lab: Security Command Center, a READ-ONLY dashboard (host loopback only, 127.0.0.1:6081).

One place for the team, the demo video and the presentation to see the whole PKI: CA hierarchy, certificates,
TLS / mTLS health, signed reports, security monitoring, tests and evidence. Every number on it is read live from
the lab; nothing is typed in by hand.

It can NOT issue, revoke, approve or change anything: there is no POST handler, and every mount is read-only.

Data it reads (all public or synthetic; mounts are read-only):
  /data/ca          PUBLIC status exported every minute by the issuing CA (pki/scripts/export-dashboard.sh):
                    index.txt, ca-events.jsonl, alerts.jsonl, expiry-report.txt, approvals-used.txt, exported_at.txt
  /data/pki-public  root / issuing CA certificates and CRLs (the same files served at ca.dhrubotara.test)
  /data/approvals   approval requests, approval signatures and approver PUBLIC keys (no private key: APR-L1c)
  /data/audit       X4 issuance auditor: hash-chained issuance log and its alerts (re-verified here)
  /data/probe       lab-probe: TLS handshakes to the lab's HTTPS hosts from the branch WAN, every minute
  /data/reports     names of the signed synthetic reports
  /data/evidence    test logs, the evidence index (E-01...) and screenshots/
  /data/docs        requirements traceability and the test plan
It never mounts issuing-ca-state, so the issuing-CA private key is out of its reach.
Content-Security-Policy allows no script at all: charts and diagrams are plain SVG, tooltips are SVG <title>.
"""
import hashlib
import html
import json
import os
import re
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtensionOID

CA, PUB, APR, REP, EV, DOCS, AUD, PRB = ("/data/ca", "/data/pki-public", "/data/approvals", "/data/reports",
                                         "/data/evidence", "/data/docs", "/data/audit", "/data/probe")
E = html.escape
NOW = lambda: datetime.now(timezone.utc)  # noqa: E731

# Colours. Status colours are reserved for state and always come with a text label (never colour alone).
GOOD, WARN, SERIOUS, CRIT = "#0aac23", "#fbb315", "#f18a59", "#dc3c3d"
S1, S2, S3 = "#257de0", "#f47230", "#00b894"   # categorical slots 1-3 (fixed order)
INK, INK2, GRID, SURF = "#0f1f3d", "#5b6478", "#e3e7ef", "#ffffff"


# =============================================================================================== data
def read(path: str, default: str = "") -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def jsonl(path: str) -> list[dict]:
    out = []
    for line in read(path).splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


def parse_ts(s: str) -> datetime | None:
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def idx_time(s: str) -> datetime | None:
    try:
        return datetime.strptime(s, "%y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def ago(t: datetime | None) -> str:
    if not t:
        return "never"
    s = int((NOW() - t).total_seconds())
    return f"{s} s ago" if s < 120 else (f"{s // 60} min ago" if s < 7200 else f"{s // 3600} h ago")


def certificates() -> list[dict]:
    """Issued certificates from the CA database (index.txt): public facts only."""
    rows = []
    for line in read(f"{CA}/index.txt").splitlines():
        p = line.split("\t")
        if len(p) < 6:
            continue
        st, exp, rev, serial, subject = p[0], idx_time(p[1]), p[2], p[3], p[5]
        cn = subject.split("/CN=")[-1]
        ou = re.search(r"/OU=([^/]+)", subject)
        reason = rev.split(",", 1)[1] if "," in rev else ""
        if st == "R" and reason == "certificateHold":
            status = "ON HOLD"
        elif st == "R":
            status = "REVOKED"
        elif exp and exp < NOW():
            status = "EXPIRED"
        else:
            status = "VALID"
        days = (exp - NOW()).days if exp else None
        rows.append({"cn": cn, "ou": ou.group(1) if ou else "", "serial": serial, "status": status,
                     "expires": exp.strftime("%Y-%m-%d") if exp else "?", "days": days, "reason": reason,
                     "revoked": idx_time(rev.split(",")[0]).strftime("%Y-%m-%d %H:%M") if rev else ""})
    return rows


def kind(c: dict) -> str:
    n = c["cn"]
    if n.startswith("BR-9"):
        return "Test identity"
    if n.startswith("BR-"):
        return "Branch device"
    if n.startswith("PATH-"):
        return "Pathologist signing"
    if n.startswith("TSA-"):
        return "Timestamp authority"
    if n.startswith("OCSP-"):
        return "OCSP responder"
    return "Web server"


def load_cert(path: str):
    try:
        with open(path, "rb") as f:
            return x509.load_pem_x509_certificate(f.read())
    except (OSError, ValueError):
        return None


def cert_facts(c) -> list[tuple[str, str]]:
    if c is None:
        return [("Status", "not found")]
    def ext(oid):
        try:
            return c.extensions.get_extension_for_oid(oid).value
        except x509.ExtensionNotFound:
            return None
    bc, nc = ext(ExtensionOID.BASIC_CONSTRAINTS), ext(ExtensionOID.NAME_CONSTRAINTS)
    pk = c.public_key()
    alg = f"ECDSA {pk.curve.name}" if hasattr(pk, "curve") else type(pk).__name__
    facts = [("Subject", c.subject.rfc4514_string()), ("Issuer", c.issuer.rfc4514_string()),
             ("Valid from", c.not_valid_before_utc.strftime("%Y-%m-%d")),
             ("Valid until", c.not_valid_after_utc.strftime("%Y-%m-%d")), ("Key", alg),
             ("Signature", c.signature_hash_algorithm.name.upper() if c.signature_hash_algorithm else "?")]
    if bc:
        facts.append(("Basic constraints", f"CA={bc.ca}" + (f", pathlen={bc.path_length}" if bc.path_length is not None else "")))
    if nc and nc.permitted_subtrees:
        facts.append(("Name constraints", ", ".join(str(g.value) for g in nc.permitted_subtrees)))
    facts.append(("SHA-256 fingerprint", c.fingerprint(hashes.SHA256()).hex(":").upper()))
    return facts


def crl_info(name: str = "issuing-ca") -> dict:
    try:
        with open(f"{PUB}/crl/{name}.crl.pem", "rb") as f:
            crl = x509.load_pem_x509_crl(f.read())
    except (OSError, ValueError) as e:
        return {"error": type(e).__name__}
    num = crl.extensions.get_extension_for_oid(ExtensionOID.CRL_NUMBER).value.crl_number
    entries = []
    for r in crl:
        try:
            reason = r.extensions.get_extension_for_oid(x509.oid.CRLEntryExtensionOID.CRL_REASON).value.reason.name
        except x509.ExtensionNotFound:
            reason = "unspecified"
        entries.append({"serial": f"{r.serial_number:X}", "date": r.revocation_date_utc.strftime("%Y-%m-%d %H:%M"),
                        "reason": reason})
    nxt = crl.next_update_utc
    return {"number": f"0x{num:X}", "last": crl.last_update_utc.strftime("%Y-%m-%d %H:%M UTC"),
            "next": nxt.strftime("%Y-%m-%d %H:%M UTC"), "fresh": nxt > NOW(),
            "hours_left": int((nxt - NOW()).total_seconds() // 3600), "entries": entries}


def evidence() -> list[dict]:
    """Evidence index rows from evidence/README.md, with the PASS/FAIL summary read from each log."""
    rows = []
    for line in read(f"{EV}/README.md").splitlines():
        m = re.match(r"^\| (E-\d+) \| ([^|]+) \| ([^|]+) \| [^|]+ \| `evidence/raw/([A-Za-z0-9._-]+)` \| ([^|]+) \|", line)
        if not m:
            continue
        log = read(f"{EV}/raw/{m.group(4)}")
        s = re.findall(r"SUMMARY\s+pass=(\d+)\s+fail=(\d+)", log)
        p, f = (int(s[-1][0]), int(s[-1][1])) if s else (None, None)
        rows.append({"id": m.group(1), "tests": m.group(2).strip(), "date": m.group(3).strip(),
                     "file": m.group(4), "desc": m.group(5).strip(), "pass": p, "fail": f})
    return rows


def test_cases() -> list[dict]:
    """Test cases from docs/test-plan.md: ID, requirement, threat and the first word of the observed result."""
    rows = []
    for line in read(f"{DOCS}/test-plan.md").splitlines():
        if not line.startswith("| TC-"):
            continue
        cols = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cols) < 6:
            continue
        obs = cols[5].replace("*", "").strip()   # columns: ID | Req. | Threat | Test | Expected | Observed | Evidence | Script | Phase
        word = (obs.split() or ["PENDING"])[0].rstrip(":").upper()
        status = word if word in ("PASS", "FAIL", "PENDING") else "PENDING"
        rows.append({"id": cols[0], "req": cols[1], "title": cols[2], "status": status, "observed": obs})
    return rows


def requirements() -> list[dict]:
    rows, txt = [], read(f"{DOCS}/requirements-traceability.md")
    for line in txt.split("## 3.")[0].splitlines():
        m = re.match(r"^\| ((?:R|X)\d+) \| ([^|]+) \|", line)
        if m:
            cols = [c.strip() for c in line.strip().strip("|").split("|")]
            rows.append({"id": m.group(1), "name": m.group(2).strip(), "status": cols[-1]})
    return rows


def approval_requests() -> list[dict]:
    used = set(read(f"{CA}/approvals-used.txt").split())
    refused = {a.get("request") for a in jsonl(f"{CA}/alerts.jsonl") if a.get("request")}
    try:
        sigs = os.listdir(f"{APR}/signatures")
    except OSError:
        sigs = []
    try:
        names = sorted(os.listdir(f"{APR}/requests"), reverse=True)
    except OSError:
        names = []
    out = []
    for n in names:
        if not re.match(r"^REQ-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}\.json$", n):
            continue
        try:
            r = json.loads(read(f"{APR}/requests/{n}"))
        except ValueError:
            continue
        rid = r.get("id", n[:-5])
        roles = sorted(s[len(rid) + 1:-4] for s in sigs if s.startswith(rid + ".") and s.endswith(".sig"))
        if rid in used:
            st = "CARRIED OUT"
        elif rid in refused:
            st = "REFUSED"
        elif int(r.get("expires_epoch", 0)) < NOW().timestamp():
            st = "EXPIRED"
        else:
            st = "OPEN"
        op = r.get("op", {})
        out.append({"id": rid, "action": op.get("action", "?"), "cn": op.get("cn", "?"),
                    "by": r.get("requested_by", "?"), "channel": r.get("channel", "?"), "why": r.get("why", ""),
                    "needed": r.get("approvals_needed", "?"), "roles": roles, "status": st,
                    "created": r.get("created", "")})
    return out


def approver_keys() -> list[tuple[str, str]]:
    out = []
    try:
        names = sorted(os.listdir(f"{APR}/keys"))
    except OSError:
        names = []
    for n in names:
        if not n.endswith(".pub.pem"):
            continue
        try:
            with open(f"{APR}/keys/{n}", "rb") as f:
                k = serialization.load_pem_public_key(f.read())
            der = k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            out.append((n[:-8], hashlib.sha256(der).hexdigest()))
        except (OSError, ValueError):
            out.append((n[:-8], "unreadable"))
    return out


def audit_chain() -> dict:
    """Re-verify the X4 auditor's hash chain HERE, independently: hash = SHA-256(prev | canonical entry)."""
    entries, prev = [], "0" * 64
    for n, line in enumerate(read(f"{AUD}/issuance-log.jsonl").splitlines(), 1):
        try:
            o = json.loads(line)
        except ValueError:
            return {"ok": False, "why": f"line {n} is not valid JSON", "entries": entries}
        body = {k: v for k, v in o.items() if k != "hash"}
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if o.get("prev") != prev or o.get("seq") != n:
            return {"ok": False, "why": f"line {n}: link to the previous entry is wrong", "entries": entries}
        if hashlib.sha256(f"{prev}|{canon}".encode()).hexdigest() != o.get("hash"):
            return {"ok": False, "why": f"line {n}: hash does not match (entry was edited)", "entries": entries}
        prev = o["hash"]
        entries.append(o)
    last = read(f"{AUD}/state/last-head").strip()
    if last and last not in {e["hash"] for e in entries}:
        return {"ok": False, "why": "the last known head is missing (log truncated or replaced)", "entries": entries}
    return {"ok": True, "why": f"{len(entries)} entries, head {prev[:16]}…", "entries": entries, "head": prev}


def probe() -> dict:
    try:
        d = json.loads(read(f"{PRB}/health.json", "{}"))
    except ValueError:
        d = {}
    t = parse_ts(d.get("probed_at", ""))
    d["age_s"] = int((NOW() - t).total_seconds()) if t else None
    d["fresh"] = d["age_s"] is not None and d["age_s"] <= 3 * int(d.get("interval_sec", 60))
    return d


def screenshots() -> list[str]:
    try:
        return sorted(n for n in os.listdir(f"{EV}/screenshots") if re.fullmatch(r"[A-Za-z0-9._-]+\.(png|jpe?g)", n))
    except OSError:
        return []


# ------------------------------------------------------------------------------- derived status (cards)
def status_cards() -> list[dict]:
    certs, crl, rcrl, pr = certificates(), crl_info(), crl_info("root-ca"), probe()
    exp_t = parse_ts(read(f"{CA}/exported_at.txt").strip())
    # 1. Root CA: offline by design (network none, ceremony profile); its CRL must still be valid.
    if "error" in rcrl:
        root = ("warn", "OFFLINE", "root CRL not readable")
    elif rcrl["fresh"]:
        root = ("ok", "OFFLINE", f"air-gapped by design · root CRL {rcrl['number']} valid until {rcrl['next'][:10]}")
    else:
        root = ("bad", "OFFLINE", "root CRL EXPIRED: a root ceremony is needed")
    # 2. Issuing CA: heartbeat = the CA's one-minute status export; CRL must be fresh (uploads fail closed otherwise).
    beat = (NOW() - exp_t).total_seconds() if exp_t else None
    if beat is None or beat > 300:
        iss = ("bad", "NO HEARTBEAT", f"last status export {ago(exp_t)}")
    elif "error" in crl or not crl["fresh"]:
        iss = ("bad", "CRL STALE", "uploads are refused until a new CRL is signed")
    else:
        iss = ("ok" if crl["hours_left"] > 12 else "warn", "OPERATIONAL",
               f"heartbeat {ago(exp_t)} · CRL {crl['number']}, {crl['hours_left']} h left")
    # 3. TLS: what a real client negotiated a moment ago (lab-probe).
    p = (pr.get("hosts") or {}).get("portal.dhrubotara.test", {})
    if not pr.get("fresh"):
        tls = ("warn", "NO PROBE DATA", "start: docker compose --profile dashboard up -d lab-probe")
    elif p.get("protocol") == "TLSv1.3":
        tls = ("ok", "TLS 1.3", f"{p.get('group', '?')} · {p.get('cipher', '?')}")
    else:
        tls = ("bad", p.get("protocol") or "NO TLS", "portal handshake did not give TLS 1.3")
    # 4. Threat status
    th = threat()
    return [
        {"t": "Root CA", "v": root[1], "n": root[2], "s": root[0], "href": "/pki", "icon": "◎"},
        {"t": "Issuing CA 1", "v": iss[1], "n": iss[2], "s": iss[0], "href": "/pki", "icon": "◉"},
        {"t": "TLS protocol (live)", "v": tls[1], "n": tls[2], "s": tls[0], "href": "/comms", "icon": "🔒"},
        {"t": "Security threat status", "v": th["level"], "n": th["summary"], "s": th["state"], "href": "/monitoring", "icon": "⚑"},
    ]


def threat() -> dict:
    """NORMAL / ELEVATED / ACTION NEEDED from live signals. Each reason is listed on the monitoring page."""
    certs = {c["serial"].upper(): c for c in certificates()}
    crit, warn = [], []
    chain = audit_chain()
    if not chain["ok"]:
        crit.append(f"Issuance log tampered: {chain['why']}")
    day_ago = NOW().timestamp() - 86400
    for a in jsonl(f"{AUD}/alerts.jsonl"):
        c = certs.get(str(a.get("serial", "")).upper())
        if a.get("alert") == "out_of_policy_issuance" and c and c["status"] == "VALID":
            crit.append(f"Out-of-policy certificate {a.get('cn')} is still VALID: revoke or hold it")
        elif (parse_ts(a.get("ts")) or NOW()).timestamp() > day_ago:
            warn.append(f"Auditor alert {a.get('alert')} for {a.get('cn')}: contained ({c['status'] if c else 'not in CA database'})")
    for a in jsonl(f"{CA}/alerts.jsonl"):
        if (parse_ts(a.get("ts")) or NOW()).timestamp() > day_ago:
            warn.append(f"{CA_ALERT_TEXT.get(a.get('alert'), 'CA refused a request: ' + str(a.get('alert')))} (blocked, logged {a.get('ts', '')})")
    crl = crl_info()
    if "error" in crl or not crl.get("fresh"):
        crit.append("Issuing-CA CRL is stale or unreadable: uploads are refused (fail-closed)")
    elif crl["hours_left"] <= 12:
        warn.append(f"CRL expires in {crl['hours_left']} h: re-sign it (gen-crl.sh)")
    for c in certs.values():
        if c["status"] == "VALID" and c["days"] is not None and c["days"] <= 30 and not c["cn"].startswith("BR-9"):
            warn.append(f"{c['cn']} expires in {c['days']} days")
    pr = probe()
    if pr.get("fresh"):
        crit += [f"Service check failed: {c['name']}" for c in pr.get("checks", []) if not c["ok"]]
    if crit:
        return {"level": "ACTION NEEDED", "state": "bad", "summary": crit[0], "crit": crit, "warn": warn}
    if warn:
        return {"level": "ELEVATED", "state": "warn", "summary": f"{len(warn)} event(s) in 24 h, all contained", "crit": crit, "warn": warn}
    return {"level": "NORMAL", "state": "ok", "summary": "no open alerts; all service checks pass", "crit": crit, "warn": warn}


CA_ALERT_TEXT = {"approval_missing": "CA operation refused: no valid two-person approval",
                 "approval_replay": "Re-used (replayed) approval refused",
                 "no_such_operation": "Request to export a private key refused: no such operation"}


def activity() -> list[dict]:
    """CA events, CA alerts and auditor alerts merged, newest first."""
    out = []
    for e in jsonl(f"{CA}/ca-events.jsonl"):
        act, cn = e.get("action", ""), e.get("cn") or (e.get("subject", "").split("/CN=")[-1] if e.get("subject") else "")
        text = {"issue": f"Certificate issued: {cn}", "revoke": f"Certificate revoked: {cn} ({e.get('reason', '')})",
                "hold": f"Certificate put on hold: {cn}", "release-hold": f"Hold released: {cn}",
                "crl_published": f"CRL {e.get('crl_number', '')} published ({e.get('revoked_count', '?')} revoked)",
                "approval_request": f"Approval request {e.get('request', '')} by {e.get('requested_by', '')} via {e.get('channel', '')}",
                "approver_registry": "Approver registry signed", "alert": "CA refused a request"}.get(act, act.replace("_", " "))
        if act == "alert":
            continue  # shown from alerts.jsonl with its detail
        if e.get("approved_by"):
            text += f" · approved by {e['approved_by']}"
        out.append({"ts": e.get("ts", ""), "sev": "info" if e.get("result") == "ok" else "bad", "src": "Issuing CA", "text": text})
    for a in jsonl(f"{CA}/alerts.jsonl"):
        out.append({"ts": a.get("ts", ""), "sev": "warn", "src": "Approval gate",
                    "text": CA_ALERT_TEXT.get(a.get("alert"), a.get("alert", "alert")) + (f" ({a.get('request')})" if a.get("request") else "")})
    for a in jsonl(f"{AUD}/alerts.jsonl"):
        out.append({"ts": a.get("ts", ""), "sev": "bad", "src": "Issuance auditor (X4)",
                    "text": f"Out-of-policy certificate {a.get('cn')}: {a.get('reasons')}" if a.get("alert") == "out_of_policy_issuance"
                    else f"Issuance log integrity: {a.get('reasons')}"})
    return sorted(out, key=lambda x: x["ts"], reverse=True)


# =============================================================================================== HTML
NAV = [("/", "Overview", "▦"), ("/pki", "PKI & CA", "◎"), ("/comms", "Secure Communication", "🔒"),
       ("/signatures", "Digital Signatures", "✎"), ("/monitoring", "Security Monitoring", "⚑"),
       ("/evidence", "Reports & Evidence", "▤")]
ALIASES = {"/ca": "/pki", "/certificates": "/pki", "/branches": "/comms", "/reports": "/signatures",
           "/ai": "/monitoring", "/activity": "/monitoring", "/tests": "/evidence", "/requirements": "/evidence"}

BADGE = {"VALID": "ok", "PASS": "ok", "CARRIED OUT": "ok", "OK": "ok", "fresh": "ok", "OPEN": "info", "ok": "ok",
         "ON HOLD": "warn", "EXPIRED": "warn", "PENDING": "warn", "STALE": "bad", "ALERT": "bad",
         "REVOKED": "bad", "REFUSED": "bad", "FAIL": "bad", "info": "info", "warn": "warn", "bad": "bad"}
ICON = {"ok": "✓", "warn": "!", "bad": "✕", "info": "i"}


def badge(s: str, label: str | None = None) -> str:
    c = BADGE.get(s, "info")
    return f'<span class="b {c}"><span aria-hidden="true">{ICON[c]}</span> {E(label or s)}</span>'


def table(head: list[str], rows: list[list[str]], raw: bool = False, cls: str = "") -> str:
    if not rows:
        return '<p class="muted">Nothing yet.</p>'
    th = "".join(f"<th>{E(h)}</th>" for h in head)
    tr = "".join("<tr>" + "".join(f"<td>{c if raw else E(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="tw"><table class="{cls}"><thead><tr>{th}</tr></thead><tbody>{tr}</tbody></table></div>'


def panel(title: str, body: str, sub: str = "", wide: bool = False) -> str:
    return (f'<section class="panel{" wide" if wide else ""}"><div class="ph"><h2>{E(title)}</h2>'
            f'{f"<span class=sub>{E(sub)}</span>" if sub else ""}</div>{body}</section>')


def kv(rows: list[tuple[str, str]]) -> str:
    return '<dl class="kv">' + "".join(f"<dt>{E(k)}</dt><dd>{E(v)}</dd>" for k, v in rows) + "</dl>"


def tests_table(ids: list[str]) -> str:
    rows = [[f"<b>{E(t['id'])}</b>", E(t["title"]), E(t["req"]), badge(t["status"])]
            for t in test_cases() if t["id"] in ids]
    return table(["Test", "Threat / scenario", "Requirement", "Result"], rows, raw=True)


def evidence_links(prefixes: list[str]) -> str:
    rows = []
    for e in evidence():
        if any(p in e["tests"] for p in prefixes):
            res = "PASS" if e["fail"] == 0 else ("FAIL" if e["fail"] else "PENDING")
            rows.append([f'<a href="/evidence/{E(e["id"])}">{E(e["id"])}</a>', E(e["tests"]), E(e["desc"]),
                         badge(res, f'{res} {e["pass"]}/{e["pass"] + e["fail"]}' if e["pass"] is not None else res)])
    return table(["Evidence", "Test", "What it shows", "Result"], rows, raw=True)


# ------------------------------------------------------------------------------------------ SVG charts
def svg(w: int, h: int, body: str, label: str, cls: str = "chart") -> str:
    return (f'<svg class="{cls}" viewBox="0 0 {w} {h}" role="img" aria-label="{E(label)}" '
            f'xmlns="http://www.w3.org/2000/svg">{body}</svg>')


def t(x, y, s, cls="lbl", anchor="start") -> str:
    return f'<text x="{x}" y="{y}" class="{cls}" text-anchor="{anchor}">{E(str(s))}</text>'


def proportion(parts: list[tuple[str, int, str]], label: str) -> str:
    """One stacked bar (share of a whole) + a legend with counts. parts = (name, count, colour)."""
    total = sum(n for _, n, _ in parts) or 1
    w, x, body = 640, 0.0, ""
    shown = [(nm, n, col) for nm, n, col in parts if n > 0]
    for i, (nm, n, col) in enumerate(shown):
        seg = w * n / total - (2 if i < len(shown) - 1 else 0)
        body += (f'<rect x="{x:.1f}" y="4" width="{max(seg, 2):.1f}" height="22" rx="4" fill="{col}">'
                 f'<title>{E(nm)}: {n} of {total}</title></rect>')
        x += w * n / total
    lx = 0
    for nm, n, col in parts:
        body += f'<rect x="{lx}" y="40" width="12" height="12" rx="3" fill="{col}"/>' + t(lx + 18, 50, f"{nm}  {n}")
        lx += 30 + 8.2 * len(f"{nm}  {n}")
    return svg(w, 58, body, label)


def hbars(rows: list[tuple[str, float, str, str]], label: str, unit: str = "", marker: tuple[float, str] | None = None,
          vmax: float | None = None) -> str:
    """Horizontal bars. rows = (name, value, colour, tooltip). Values labelled at the bar end."""
    if not rows:
        return '<p class="muted">Nothing yet.</p>'
    lw, w, bh, gap = 190, 640, 16, 8
    vmax = vmax or max(v for _, v, _, _ in rows) or 1
    pw = w - lw - 70
    h = len(rows) * (bh + gap) + 24
    body = f'<line x1="{lw}" y1="0" x2="{lw}" y2="{h - 20}" stroke="{GRID}" stroke-width="1"/>'
    if marker:
        mx = lw + pw * marker[0] / vmax
        body += (f'<line x1="{mx:.1f}" y1="0" x2="{mx:.1f}" y2="{h - 20}" stroke="{INK2}" stroke-width="1" stroke-dasharray="3 3"/>'
                 + t(f"{mx:.1f}", h - 6, marker[1], "axis", "middle"))
    for i, (nm, v, col, tip) in enumerate(rows):
        y = i * (bh + gap) + 2
        bw = max(pw * max(v, 0) / vmax, 3)
        body += (t(lw - 8, y + 12, nm, "lbl", "end")
                 + f'<rect x="{lw}" y="{y}" width="{bw:.1f}" height="{bh}" rx="4" fill="{col}"><title>{E(tip)}</title></rect>'
                 + t(f"{lw + bw + 6:.1f}", y + 12, f"{v:g}{unit}", "val"))
    return svg(w, h, body, label)


def line_chart(series: list[tuple[str, list[float | None], str]], times: list[str], label: str, unit: str) -> str:
    """Multi-series line chart, one y axis. Hover a column for the values (SVG <title>)."""
    if not times:
        return '<p class="muted">No probe history yet: the probe writes one sample a minute.</p>'
    w, h, l, r, top, bot = 640, 200, 44, 104, 10, 26
    vals = [v for _, ys, _ in series for v in ys if v is not None]
    vmax = max(vals + [1]) * 1.15
    pw, ph, n = w - l - r, h - top - bot, len(times)
    X = lambda i: l + (pw * i / (n - 1) if n > 1 else pw / 2)  # noqa: E731
    Y = lambda v: top + ph - ph * v / vmax  # noqa: E731
    body = ""
    for k in range(5):
        v = vmax * k / 4
        body += (f'<line x1="{l}" y1="{Y(v):.1f}" x2="{w - r}" y2="{Y(v):.1f}" stroke="{GRID}" stroke-width="1"/>'
                 + t(l - 6, f"{Y(v) + 4:.1f}", f"{v:.0f}", "axis", "end"))
    body += t(l, h - 6, times[0][11:16] + " UTC", "axis") + t(w - r, h - 6, times[-1][11:16] + " UTC", "axis", "end")
    ends = []
    for name, ys, col in series:
        pts = " ".join(f"{X(i):.1f},{Y(v):.1f}" for i, v in enumerate(ys) if v is not None)
        body += f'<polyline points="{pts}" fill="none" stroke="{col}" stroke-width="2" stroke-linejoin="round"/>'
        last = next(((i, v) for i, v in reversed(list(enumerate(ys))) if v is not None), None)
        if last:
            body += f'<circle cx="{X(last[0]):.1f}" cy="{Y(last[1]):.1f}" r="4" fill="{col}" stroke="{SURF}" stroke-width="2"/>'
            ends.append([Y(last[1]) + 4, f"{name} {last[1]:.0f}{unit}"])
    ends.sort()
    for k in range(1, len(ends)):  # keep end labels at least 14 px apart
        ends[k][0] = max(ends[k][0], ends[k - 1][0] + 14)
    for y, txt in ends:
        body += t(w - r + 8, f"{y:.1f}", txt, "val")
    cw = pw / max(n - 1, 1)
    for i, tm in enumerate(times):
        tip = f"{tm[11:16]} UTC: " + ", ".join(f"{nm} {ys[i]:.0f}{unit}" for nm, ys, _ in series if ys[i] is not None)
        body += f'<rect x="{X(i) - cw / 2:.1f}" y="{top}" width="{cw:.1f}" height="{ph}" fill="transparent"><title>{E(tip)}</title></rect>'
    legend = '<div class="legend">' + "".join(f'<span><i class="sw" data-c="{i}"></i>{E(nm)}</span>' for i, (nm, _, _) in enumerate(series)) + "</div>"
    return legend + svg(w, h, body, label)


# ------------------------------------------------------------------------------------------ diagrams
ARROW = (f'<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
         f'<path d="M0,0 L10,5 L0,10 z" fill="{INK2}"/></marker></defs>')


def box(x, y, w, h, title, sub="", cls="node") -> str:
    s = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" class="{cls}"/>'
    s += t(x + w / 2, y + (h / 2 if not sub else h / 2 - 4), title, "nt", "middle")
    if sub:
        s += t(x + w / 2, y + h / 2 + 13, sub, "ns", "middle")
    return s


def arrow(x1, y1, x2, y2, label="", dashed=False) -> str:
    s = (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{INK2}" stroke-width="1.5" marker-end="url(#ah)"'
         + (' stroke-dasharray="5 4"' if dashed else "") + "/>")
    if label:
        s += t((x1 + x2) / 2 + 6, (y1 + y2) / 2 - 4, label, "el", "start" if x1 == x2 else "middle")
    return s


def hierarchy_svg(certs: list[dict]) -> str:
    cnt = lambda k: sum(1 for c in certs if kind(c) == k and c["status"] == "VALID")  # noqa: E731
    leaves = [("Web servers", f"{cnt('Web server')} valid · TLS"), ("Branch devices", f"{cnt('Branch device')} valid · mTLS"),
              ("Pathologists", f"{cnt('Pathologist signing')} valid · PDF signing"), ("Timestamp authority", f"{cnt('Timestamp authority')} valid · RFC 3161")]
    b = ARROW + box(250, 6, 200, 52, "Root CA R1", "offline · air-gapped · P-384", "node dark")
    b += arrow(350, 58, 350, 92, "signs (root ceremony)")
    b += box(230, 94, 240, 52, "Issuing CA 1", "online · pathlen 0 · two-person rule", "node accent")
    for i, (tt, sub) in enumerate(leaves):
        x = 8 + i * 174
        b += f'<path d="M350,146 L350,166 L{x + 80},166 L{x + 80},184" fill="none" stroke="{INK2}" stroke-width="1.5" marker-end="url(#ah)"/>'
        b += box(x, 186, 160, 50, tt, sub)
    return svg(700, 242, b, cls="diagram", label="Two-tier CA hierarchy: offline root, online issuing CA, four kinds of leaf certificate")


def network_svg() -> str:
    b = ARROW
    b += t(10, 16, "BRANCHES (wan-net)", "zone") + t(450, 16, "HEAD OFFICE (ho-net, internal)", "zone")
    b += f'<rect x="436" y="24" width="258" height="250" rx="12" class="zonebox"/>'
    b += box(10, 30, 150, 46, "Branch 01 PC", "own key + BR-01 cert") + box(10, 92, 150, 46, "Branch 02 PC", "own key + BR-02 cert")
    b += box(10, 170, 150, 46, "Patient / doctor", "browser, lab root trusted") + box(10, 228, 150, 40, "lab-probe", "health checks", "node muted")
    b += box(230, 90, 160, 80, "nginx gateway", "TLS 1.3 · X25519MLKEM768", "node accent")
    b += t(310, 158, "CRL check · fail-closed", "ns", "middle")
    b += arrow(160, 53, 228, 110, "mTLS") + arrow(160, 115, 228, 125, "mTLS") + arrow(160, 193, 228, 150, "HTTPS")
    b += arrow(160, 246, 228, 165, "", True)
    b += box(452, 36, 226, 44, "upload-app", "stores branch uploads") + box(452, 96, 226, 44, "portal-app", "portal + report verify")
    b += box(452, 156, 226, 44, "Issuing CA 1", "CRL every change, 48 h max") + box(452, 216, 226, 44, "issuance-auditor", "no network · hash-chained log", "node muted")
    b += arrow(390, 112, 450, 60) + t(404, 70, "verified", "el") + t(404, 82, "cert only", "el") + arrow(390, 130, 450, 118) + arrow(450, 178, 392, 155, "CRL")
    return svg(700, 280, b, cls="diagram", label="Head office and branch network: branches reach the head office only through nginx with mutual TLS")


def signing_svg() -> str:
    b = ARROW
    b += box(6, 40, 140, 56, "Pathologist", "PATH-xx key, PAdES") + arrow(146, 68, 186, 68)
    b += box(188, 40, 140, 56, "Timestamp", "lab TSA, RFC 3161") + arrow(328, 68, 368, 68)
    b += box(370, 40, 140, 56, "Signed PDF", "sent to doctor / employer", "node accent") + arrow(510, 68, 550, 68)
    b += box(552, 40, 140, 56, "Verify page", "doctor.dhrubotara.test")
    for i, (lab, cls) in enumerate((("GREEN genuine", "pill ok"), ("RED do not trust", "pill bad"), ("AMBER cannot confirm", "pill warn"))):
        b += f'<rect x="{552 + 0}" y="{108 + i * 26}" width="140" height="20" rx="10" class="{cls}"/>' + t(622, 122 + i * 26, lab, "pt", "middle")
    return svg(700, 186, b, cls="diagram", label="Report signing: pathologist signs, timestamp added, doctor verifies GREEN, RED or AMBER")


# ------------------------------------------------------------------------------------------ layout
def page(path: str, title: str, body: str, sub: str = "") -> str:
    nav = "".join(f'<a href="{h}"{" class=on" if h == path else ""}><span class="ni" aria-hidden="true">{i}</span>{E(t_)}</a>'
                  for h, t_, i in NAV)
    cards = "".join(f'<a class="sc {c["s"]}" href="{c["href"]}"><div class="sct"><span aria-hidden="true">{E(c["icon"])}</span> {E(c["t"])}</div>'
                    f'<div class="scv">{badge(c["s"], c["v"])}</div><div class="scn">{E(c["n"])}</div></a>' for c in status_cards())
    stamp = E(read(f"{CA}/exported_at.txt", "not yet").strip())
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="60"><title>{E(title)} · Dhrubotara Security Command Center</title>
<link rel="stylesheet" href="/style.css"></head><body><div class="shell">
<aside><div class="brand"><span class="logo">D</span><div><b>Dhrubotara Diagnostics</b><small>Security Command Center</small></div></div>
<nav>{nav}</nav><div class="ro">Read-only · loopback only<br>Fictional company · synthetic data</div></aside>
<div class="main"><header class="top"><div><h1>{E(title)}</h1>{f"<p class=lead>{sub}</p>" if sub else ""}</div>
<div class="live"><span class="dot" aria-hidden="true"></span>Live · CA status exported {stamp}</div></header>
<div class="status">{cards}</div><div class="grid">{body}</div>
<footer>CSE487 Track 2 PKI lab · every value is read live from the lab · page refreshes every 60 s · nothing here can change the lab</footer>
</div></div></body></html>"""


def kpi(label: str, value: str, note: str, state: str = "info") -> str:
    return f'<div class="kpi {state}"><div class="kl">{E(label)}</div><div class="kv2">{E(value)}</div><div class="kn">{E(note)}</div></div>'


# ------------------------------------------------------------------------------------------ pages
def cert_status_chart(certs: list[dict]) -> str:
    n = lambda s: sum(1 for c in certs if c["status"] == s)  # noqa: E731
    return proportion([("Valid", n("VALID"), GOOD), ("On hold", n("ON HOLD"), WARN), ("Expired", n("EXPIRED"), SERIOUS),
                       ("Revoked", n("REVOKED"), CRIT)], "Certificates by status")


def overview() -> str:
    certs, ev, tc, pr = certificates(), evidence(), test_cases(), probe()
    valid = [c for c in certs if c["status"] == "VALID"]
    soon = sorted((c for c in valid if not c["cn"].startswith("BR-9")), key=lambda c: c["days"])
    passed = sum(1 for x in tc if x["status"] == "PASS")
    chain = audit_chain()
    kpis = ('<div class="kpis">'
            + kpi("Certificates issued", str(len(certs)), f"{len(valid)} valid now", "info")
            + kpi("Revoked / on hold", str(sum(1 for c in certs if c["status"] in ("REVOKED", "ON HOLD"))), "on the published CRL", "info")
            + kpi("Next expiry", f"{soon[0]['days']} d" if soon else "-", soon[0]["cn"] if soon else "", "warn" if soon and soon[0]["days"] <= 30 else "ok")
            + kpi("Test cases passed", f"{passed}/{len(tc)}", "from the test plan", "ok" if passed == len(tc) else "warn")
            + kpi("Issuance log", "INTACT" if chain["ok"] else "BROKEN", chain["why"], "ok" if chain["ok"] else "bad")
            + "</div>")
    by_kind: dict[str, int] = {}
    for c in valid:
        by_kind[kind(c)] = by_kind.get(kind(c), 0) + 1
    health = [[E(c["name"]), badge("ok" if c["ok"] else "bad", "UP" if c["ok"] else "FAIL"), E(c["detail"])]
              for c in pr.get("checks", [])] if pr.get("fresh") else []
    act = [[E(a["ts"][5:16].replace("T", " ")), badge(a["sev"], {"info": "EVENT", "warn": "BLOCKED", "bad": "ALERT"}[a["sev"]])
            + f'<div class="src">{E(a["src"])}</div>', E(a["text"])] for a in activity()[:8]]
    return (kpis
            + panel("CA hierarchy", hierarchy_svg(certs), "two-tier, name-constrained to dhrubotara.test")
            + panel("Certificate statistics", cert_status_chart(certs)
                    + hbars([(k, v, S1, f"{k}: {v} valid") for k, v in sorted(by_kind.items(), key=lambda x: -x[1])], "Valid certificates by type"),
                    f"{len(certs)} issued by Issuing CA 1")
            + panel("Service health", table(["Check", "State", "What a client saw"], health, raw=True) if health
                    else '<p class="muted">No probe data yet. Start the monitor: <code>docker compose --profile dashboard up -d lab-probe</code></p>',
                    f"TLS handshakes from the branch WAN · {pr.get('age_s', '?')} s ago" if pr.get("fresh") else "probe not running")
            + panel("Recent security activity", table(["UTC", "Type", "Event"], act, raw=True, cls="compact")
                    + '<p class="more"><a href="/monitoring">Full audit log →</a></p>', "newest first"))


def pki_page() -> str:
    certs, crl, rcrl = certificates(), crl_info(), crl_info("root-ca")
    serial_cn = {c["serial"].lstrip("0"): c["cn"] for c in certs}
    issued = [e for e in jsonl(f"{CA}/ca-events.jsonl") if e.get("action") == "issue" and e.get("result") == "ok"]
    inv = [[E(c["cn"]), E(kind(c)), badge(c["status"]), E(c["expires"]),
            E(str(c["days"]) if c["status"] == "VALID" else "-"), E(c["reason"] or "-"), f'<code>{E(c["serial"][:12])}…</code>']
           for c in sorted(certs, key=lambda c: (kind(c), c["cn"]))]
    valid = sorted((c for c in certs if c["status"] == "VALID"), key=lambda c: c["days"])
    exp_rows = [(c["cn"], c["days"], WARN if c["days"] <= 30 else S1, f'{c["cn"]}: expires {c["expires"]} ({c["days"]} days)') for c in valid]
    crl_body = (f'<p>{badge("STALE")} CRL not readable</p>' if "error" in crl else
                kv([("CRL number", crl["number"]), ("Last update", crl["last"]), ("Next update", f'{crl["next"]} ({crl["hours_left"]} h left)'),
                    ("Rule", "uploads are refused if it passes without a re-signed CRL (fail-closed, D-05)")])
                + table(["Serial", "Certificate", "Revoked at (UTC)", "Reason"],
                        [[e["serial"][:16] + "…", serial_cn.get(e["serial"].lstrip("0"), "?"), e["date"], e["reason"]] for e in crl["entries"]]))
    root_crl = "" if "error" in rcrl else f'<p class="muted">Root CRL {E(rcrl["number"])} valid until {E(rcrl["next"])} (covers Issuing CA 1; signed at a root ceremony).</p>'
    iss_rows = [[E(e.get("ts", "").replace("T", " ").rstrip("Z")), E(e.get("cn", "")), E(e.get("profile", e.get("type", "")) or "-"),
                 E(e.get("request", "") or "before the approval gate"), E(e.get("approved_by", "") or "-")] for e in reversed(issued)]
    return (panel("Two-tier hierarchy", hierarchy_svg(certs), "root offline, issuing CA online", wide=True)
            + panel("Root CA R1 (offline)", kv(cert_facts(load_cert(f"{PUB}/certs/root-ca.pem"))) + root_crl)
            + panel("Issuing CA 1 (online)", kv(cert_facts(load_cert(f"{PUB}/certs/issuing-ca.pem"))))
            + panel("Certificate inventory", table(["Name", "Type", "Status", "Expires", "Days left", "Revocation reason", "Serial"], inv, raw=True),
                    f"{len(certs)} certificates in the CA database", wide=True)
            + panel("Expiry outlook", hbars(exp_rows, "Days until each valid certificate expires", " d", (30, "30-day warning")),
                    "amber: inside the 30-day warning window")
            + panel("Revocation (CRL)", crl_body, "published at http://ca.dhrubotara.test/crl/")
            + panel("Issuance history", table(["Issued (UTC)", "Certificate", "Profile", "Approval request", "Approved by"], iss_rows, raw=True),
                    "every issue event in the CA log", wide=True)
            + panel("Expiry monitor report", f'<pre>{E(read(f"{CA}/expiry-report.txt", "not exported yet"))}</pre>', "the CA prints this every hour", wide=True)
            + panel("Tests", tests_table(["TC-04", "TC-05", "TC-11", "TC-12", "TC-16", "TC-23", "TC-25", "TC-26", "TC-27"]), wide=True))


def comms_page() -> str:
    pr, certs = probe(), certificates()
    hosts = pr.get("hosts", {}) if pr.get("fresh") else {}
    trows = [[E(h), badge("ok" if r.get("protocol") == "TLSv1.3" else "warn", r.get("protocol") or "none"), E(r.get("cipher", "-")),
              E(r.get("group", "-")), badge("ok" if str(r.get("verify", "")).startswith("0 ") else "bad", "verified" if str(r.get("verify", "")).startswith("0 ") else "not verified"),
              E(str(r.get("days_left", "-"))), E(f'{r.get("ms", "-")} ms')] for h, r in hosts.items()]
    checks = [[E(c["name"]), badge("ok" if c["ok"] else "bad", "PASS" if c["ok"] else "FAIL"), E(c["detail"])]
              for c in pr.get("checks", [])] if pr.get("fresh") else []
    hist = pr.get("history", [])[-120:]
    chart = line_chart([("portal", [x.get("portal") for x in hist], S1), ("doctor", [x.get("doctor") for x in hist], S2),
                        ("upload", [x.get("upload") for x in hist], S3)], [x["t"] for x in hist],
                       "TLS handshake time per host, last two hours", " ms")
    br = [[E(c["cn"]), E(kind(c)), badge(c["status"]), E(c["expires"]), E(c["reason"] or "-")]
          for c in certs if c["cn"].startswith("BR-")]
    policy = kv([("Protocols", "TLS 1.3 preferred, TLS 1.2 only with ECDHE + AEAD; TLS 1.0/1.1 refused"),
                 ("Key exchange", "X25519MLKEM768 (hybrid post-quantum) first, then X25519, P-256, P-384"),
                 ("Server certificate", "ECDSA, 90-day maximum, names on an allow-list"),
                 ("HTTP", "port 80 only redirects (301) to HTTPS; HSTS max-age one year on every HTTPS answer"),
                 ("Unknown host name", "handshake refused, no certificate shown"),
                 ("Branch uploads", "mutual TLS: branch-client certificate, chain to the lab root, not expired, not on the CRL")])
    return (panel("Live TLS sessions", table(["Host", "Protocol", "Cipher suite", "Key exchange", "Certificate", "Days to expiry", "Handshake"], trows, raw=True)
                  if trows else '<p class="muted">No probe data. Start: <code>docker compose --profile dashboard up -d lab-probe</code></p>',
                  f"real handshakes from the branch WAN, {pr.get('age_s', '?')} s ago", wide=True)
            + panel("Head office ↔ branch network", network_svg(), "branches never reach the head office directly", wide=True)
            + panel("Service checks", table(["Check", "Result", "Detail"], checks, raw=True), "every minute")
            + panel("Handshake time", chart, "includes starting the TLS client; one sample a minute")
            + panel("TLS policy (nginx)", policy, "docs/tls-policy.md")
            + panel("Branch device certificates (mTLS)", table(["Device", "Type", "Status", "Expires", "Revocation reason"], br, raw=True))
            + panel("Tests", tests_table(["TC-01", "TC-02", "TC-03", "TC-06", "TC-07", "TC-08", "TC-09", "TC-10", "TC-17", "TC-18", "TC-19", "TC-21", "TC-24", "TC-28", "TC-29", "TC-30", "TC-X3", "TC-X6"]), wide=True))


def signatures_page() -> str:
    try:
        names = sorted(n for n in os.listdir(f"{REP}/signed") if n.endswith(".pdf"))
    except OSError:
        names = []
    signers = [[E(c["cn"]), E(kind(c)), badge(c["status"]), E(c["expires"]), E(c["reason"] or "-")]
               for c in certificates() if c["cn"].startswith(("PATH-", "TSA-"))]
    return (panel("How a report is signed and checked", signing_svg(), "PAdES signature + RFC 3161 timestamp", wide=True)
            + panel("Signers", table(["Certificate", "Type", "Status", "Expires", "Reason"], signers, raw=True), "pathologists and the timestamp authority")
            + panel("Signed reports in the lab", table(["File (synthetic patient data)"], [[n] for n in names]), f"{len(names)} PDF(s)")
            + panel("Verification for doctors", kv([("Where", "https://doctor.dhrubotara.test/verify (in the lab's doctor PC: http://127.0.0.1:6080)"),
                                                    ("GREEN", "signature valid, signer trusted, document unchanged"),
                                                    ("RED", "edited, wrong signer, revoked signer or untrusted: do not trust"),
                                                    ("AMBER", "cannot confirm right now (e.g. revocation data unavailable)")]))
            + panel("Tests", tests_table(["TC-13", "TC-14", "TC-22"]), wide=True)
            + panel("Evidence", evidence_links(["TC-13", "TC-14"]), wide=True))


def monitoring_page() -> str:
    th, certs, chain, crl = threat(), certificates(), audit_chain(), crl_info()
    reasons = ([[badge("bad", "ACTION"), E(x)] for x in th["crit"]] + [[badge("warn", "CONTAINED"), E(x)] for x in th["warn"]])
    expiring = [[E(c["cn"]), E(kind(c)), E(c["expires"]), badge("warn" if c["days"] <= 30 else "ok", f'{c["days"]} days')]
                for c in sorted((c for c in certs if c["status"] == "VALID"), key=lambda c: c["days"])[:6]]
    if "error" not in crl:
        expiring.insert(0, [E(f"CRL {crl['number']}"), "Revocation list", E(crl["next"]),
                            badge("ok" if crl["hours_left"] > 12 else "warn", f'{crl["hours_left"]} hours')])
    revoked = [[E(c["cn"]), E(kind(c)), badge(c["status"]), E(c["revoked"]), E(c["reason"])] for c in certs if c["status"] in ("REVOKED", "ON HOLD")]
    reqs = [[f"<code>{E(r['id'])}</code>", E(r["action"]), E(r["cn"]), E(f"{r['by']} ({r['channel']})"),
             E(", ".join(r["roles"]) or "none") + f" <small>of {E(str(r['needed']))}</small>", badge(r["status"])] for r in approval_requests()]
    ca_alerts = [[E(a.get("ts", "").replace("T", " ").rstrip("Z")), badge("warn", "BLOCKED"), E(CA_ALERT_TEXT.get(a.get("alert"), a.get("alert", ""))),
                  E(a.get("request", a.get("requested_action", ""))), E(a.get("why", ""))] for a in reversed(jsonl(f"{CA}/alerts.jsonl"))]
    dual = [[E(e.get("ts", "").replace("T", " ").rstrip("Z")), E(e.get("action", "")),
             E(e.get("cn") or e.get("subject", "").split("/CN=")[-1]), f"<code>{E(e.get('request', ''))}</code>", E(e.get("approved_by", ""))]
            for e in reversed(jsonl(f"{CA}/ca-events.jsonl")) if e.get("approved_by")]
    keys = [[E(r), f"<code>{E(fp[:16])}…{E(fp[-8:])}</code>"] for r, fp in approver_keys()]
    status_of = {c["serial"].upper(): c["status"] for c in certs}
    aud = [[E(str(e.get("seq"))), E(e.get("first_seen", "").replace("T", " ").rstrip("Z")), E(e.get("cn", "")), E(e.get("profile", "")),
            E(str(e.get("days", ""))), E(e.get("approval", "")), badge("ok" if e.get("verdict") == "ok" else "ALERT", e.get("verdict", "?")),
            badge(status_of.get(str(e.get("serial", "")).upper(), "info"), status_of.get(str(e.get("serial", "")).upper(), "?")),
            f'<code>{E(e.get("hash", "")[:12])}…</code>'] for e in reversed(chain["entries"])]
    aud_alerts = [[E(a.get("ts", "").replace("T", " ").rstrip("Z")), badge("bad", a.get("alert", "")), E(a.get("cn", "")), E(a.get("reasons", ""))]
                  for a in reversed(jsonl(f"{AUD}/alerts.jsonl"))]
    acts: dict[str, int] = {}
    for e in jsonl(f"{CA}/ca-events.jsonl"):
        if e.get("action") != "alert":
            acts[e.get("action", "?")] = acts.get(e.get("action", "?"), 0) + 1
    log = [[E(a["ts"].replace("T", " ").rstrip("Z")), badge(a["sev"], {"info": "EVENT", "warn": "BLOCKED", "bad": "ALERT"}[a["sev"]]),
            E(a["src"]), E(a["text"])] for a in activity()[:60]]
    return (panel(f"Threat status: {th['level']}", (table(["", "Reason"], reasons, raw=True) if reasons else
                  f'<p>{badge("ok", "NORMAL")} No open alerts in the last 24 hours and every service check passes.</p>'),
                  "red = needs action now · amber = detected and contained", wide=True)
            + panel("Expiry alerts", table(["Item", "Type", "Expires", "Time left"], expiring, raw=True), "soonest first; warning at 30 days (CRL: 12 h)")
            + panel("Revoked and held certificates", table(["Certificate", "Type", "Status", "Since (UTC)", "Reason"], revoked, raw=True), "as on the CA database / CRL")
            + panel("AI-impersonation defence: approval requests", table(["Request", "Action", "Certificate", "Requested by (channel)", "Signed by", "Status"], reqs, raw=True),
                    "a voice, video or e-mail cannot sign: two approver keys are needed", wide=True)
            + panel("Refused requests (approval gate)", table(["Time (UTC)", "Outcome", "What happened", "Request", "Detail"], ca_alerts, raw=True), "attacks and mistakes, blocked and logged", wide=True)
            + panel("Dual-approval events", table(["Time (UTC)", "Operation", "Certificate", "Request", "Approved by"], dual, raw=True), "operations carried out with signed approvals", wide=True)
            + panel("Registered approvers", table(["Role", "Public-key SHA-256"], keys, raw=True), "public keys only")
            + panel("CA operations", hbars([(k.replace("_", " "), v, S1, f"{k}: {v}") for k, v in sorted(acts.items(), key=lambda x: -x[1])], "CA operations by type"),
                    "count of each event in the CA log")
            + panel("Independent issuance auditor (X4)", f'<p>{badge("ok" if chain["ok"] else "bad", "CHAIN INTACT" if chain["ok"] else "CHAIN BROKEN")} '
                    f'{E(chain["why"])} <span class="muted">· re-verified by this dashboard on every page load (SHA-256 of previous hash | entry)</span></p>'
                    + table(["Alert time (UTC)", "Alert", "Certificate", "Why"], aud_alerts, raw=True)
                    + table(["#", "First seen (UTC)", "Certificate", "Profile", "Days", "Approval", "Verdict", "Status now", "Hash"], aud, raw=True),
                    "every certificate the CA ever signed, checked against the policy on its own", wide=True)
            + panel("Audit log (all sources)", table(["Time (UTC)", "Type", "Source", "Event"], log, raw=True), "newest 60; CA log, approval gate and auditor", wide=True)
            + panel("Tests", tests_table(["TC-05", "TC-15", "TC-12", "TC-X4a", "TC-X4b"]), wide=True))


def evidence_page() -> str:
    tc, ev, reqs, shots = test_cases(), evidence(), requirements(), screenshots()
    n = lambda s: sum(1 for x in tc if x["status"] == s)  # noqa: E731
    tc_rows = [[f"<b>{E(x['id'])}</b>", E(x["title"]), E(x["req"]), badge(x["status"])] for x in tc]
    ev_rows = [[f'<a href="/evidence/{E(e["id"])}">{E(e["id"])}</a>', E(e["tests"]), E(e["desc"]), E(e["date"]),
                badge("PASS" if e["fail"] == 0 else "FAIL", f'{"PASS" if e["fail"] == 0 else "FAIL"} {e["pass"]}/{e["pass"] + e["fail"]}')
                if e["pass"] is not None else badge("PENDING")] for e in ev]
    rq_rows = [[f"<b>{E(r['id'])}</b>", E(r["name"]), E(r["status"])] for r in reqs]
    gallery = ('<div class="gallery">' + "".join(f'<figure><a href="/screenshots/{E(s)}"><img src="/screenshots/{E(s)}" alt="{E(s)}" loading="lazy"></a>'
                                                 f'<figcaption>{E(s)}</figcaption></figure>' for s in shots) + "</div>") if shots else \
        '<p class="muted">No screenshots yet. Save them as <code>evidence/screenshots/E-NN-short-name.png</code> (NN = the next free E-ID in evidence/README.md) and they appear here.</p>'
    checks = sum((e["pass"] or 0) for e in ev)
    return ('<div class="kpis">' + kpi("Test cases", str(len(tc)), "in the test plan", "info")
            + kpi("Passed", str(n("PASS")), "run and observed", "ok") + kpi("Pending", str(n("PENDING")), "not yet run", "warn" if n("PENDING") else "ok")
            + kpi("Failed", str(n("FAIL")), "open failures", "bad" if n("FAIL") else "ok")
            + kpi("Evidence items", str(len(ev)), f"{checks} individual checks passed", "info") + "</div>"
            + panel("Test results", proportion([("Pass", n("PASS"), GOOD), ("Pending", n("PENDING"), WARN), ("Fail", n("FAIL"), CRIT)], "Test cases by result"), "docs/test-plan.md", wide=True)
            + panel("Test cases", table(["Test", "Threat / scenario", "Requirement", "Result"], tc_rows, raw=True), "a test is PASS only after it was run", wide=True)
            + panel("Evidence index", table(["Evidence", "Tests", "What it shows", "Date", "Result"], ev_rows, raw=True), "click an ID to read the raw log", wide=True)
            + panel("Screenshots", gallery, "evidence/screenshots/", wide=True)
            + panel("Requirements and extensions", table(["ID", "Requirement", "Status"], rq_rows, raw=True), "docs/requirements-traceability.md", wide=True))


def evidence_detail(eid: str) -> str | None:
    for e in evidence():
        if e["id"] == eid:
            return panel(f'{e["id"]} · {e["tests"]}', f'<p>{E(e["desc"])}</p><p class="muted">evidence/raw/{E(e["file"])}</p>'
                         f'<pre>{E(read(f"{EV}/raw/{e["file"]}", "log not found"))}</pre>', "raw test log", wide=True)
    return None


ROUTES = {
    "/": ("Security overview", overview, "Live state of the Dhrubotara PKI: who is trusted, what is protected and what was blocked."),
    "/pki": ("PKI & certificate authority", pki_page, "Offline root, online issuing CA, every certificate it has signed, expiry and revocation."),
    "/comms": ("Secure communication", comms_page, "TLS 1.3 for patients and doctors; mutual TLS for every branch upload."),
    "/signatures": ("Digital signatures", signatures_page, "Laboratory reports signed by the pathologist and timestamped, checkable by any doctor."),
    "/monitoring": ("Security monitoring", monitoring_page, "Expiry, revocation, AI-impersonation attempts, two-person approvals and the independent issuance audit."),
    "/evidence": ("Reports & evidence", evidence_page, "Every test case, its result and the raw log behind it."),
}

CSS = """*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;font-family:"Segoe UI",system-ui,-apple-system,Roboto,sans-serif;color:#0f1f3d;background:#f4f6fa;line-height:1.45;font-size:15px}
a{color:#1f5fbf}code{font-family:Consolas,"SFMono-Regular",monospace;font-size:.85em;word-break:break-all}
.shell{display:grid;grid-template-columns:240px 1fr;min-height:100vh}
aside{background:#0f1f3d;color:#dbe3f3;padding:1.1rem .8rem;position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:1.2rem}
.brand{display:flex;gap:.6rem;align-items:center;padding:0 .4rem}.brand b{display:block;color:#fff;font-size:.98rem}.brand small{color:#9fb0d0;font-size:.78rem}
.logo{background:#fff;color:#0f1f3d;border-radius:9px;width:38px;height:38px;display:grid;place-items:center;font-weight:800;font-size:1.1rem;flex:none}
nav{display:flex;flex-direction:column;gap:.15rem}
nav a{color:#c9d4ea;text-decoration:none;padding:.55rem .7rem;border-radius:8px;font-size:.92rem;display:flex;gap:.6rem;align-items:center}
nav a:hover{background:#1b2f57;color:#fff}nav a.on{background:#fff;color:#0f1f3d;font-weight:600}.ni{width:1.2rem;text-align:center}
.ro{margin-top:auto;font-size:.75rem;color:#8a9bbd;padding:.4rem}
.main{padding:1.1rem 1.6rem 2rem;min-width:0}
.top{display:flex;justify-content:space-between;gap:1rem;align-items:flex-start;flex-wrap:wrap;margin-bottom:.9rem}
h1{font-size:1.5rem;margin:.1rem 0 .2rem}.lead{margin:0;color:#5b6478;max-width:760px}
.live{font-size:.8rem;color:#5b6478;background:#fff;border:1px solid #e3e7ef;border-radius:99px;padding:.3rem .8rem;display:flex;gap:.45rem;align-items:center}
.dot{width:8px;height:8px;border-radius:50%;background:#0aac23}
.status{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.8rem;margin-bottom:1rem}
.sc{background:#fff;border:1px solid #e3e7ef;border-top:4px solid #98a2b3;border-radius:10px;padding:.75rem .9rem;text-decoration:none;color:inherit;display:flex;flex-direction:column;gap:.3rem}
.sc.ok{border-top-color:#0aac23}.sc.warn{border-top-color:#fbb315}.sc.bad{border-top-color:#dc3c3d}.sc:hover{box-shadow:0 2px 10px rgba(15,31,61,.08)}
.sct{font-size:.78rem;color:#5b6478;text-transform:uppercase;letter-spacing:.04em;font-weight:600}.scv .b{font-size:.95rem;padding:.15rem .6rem}
.scn{font-size:.8rem;color:#3d4863}
.kpis{grid-column:1/-1;display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:.8rem}
.kpi{background:#fff;border:1px solid #e3e7ef;border-radius:10px;padding:.7rem .9rem}.kl{font-size:.78rem;color:#5b6478}
.kv2{font-size:1.55rem;font-weight:700;margin:.1rem 0}.kn{font-size:.78rem;color:#5b6478;overflow-wrap:anywhere}
.kpi.ok .kv2{color:#1e7b3a}.kpi.warn .kv2{color:#8a5a00}.kpi.bad .kv2{color:#b3261e}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem}
.panel{background:#fff;border:1px solid #e3e7ef;border-radius:12px;padding:.9rem 1rem;min-width:0}.panel.wide{grid-column:1/-1}
.ph{display:flex;justify-content:space-between;align-items:baseline;gap:.8rem;flex-wrap:wrap;margin-bottom:.5rem;border-bottom:1px solid #eef1f6;padding-bottom:.45rem}
h2{font-size:1rem;margin:0}.sub{font-size:.78rem;color:#5b6478}.muted,small{color:#5b6478}
.tw{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:.86rem;margin:.3rem 0 .6rem}
th,td{text-align:left;padding:.42rem .6rem;border-bottom:1px solid #eef1f6;vertical-align:top}th{background:#f6f8fb;font-weight:600;color:#3d4863;font-size:.8rem;white-space:nowrap}
tbody tr:hover{background:#fafbfd}
.b{display:inline-flex;gap:.25rem;align-items:center;padding:.06rem .5rem;border-radius:99px;font-size:.75rem;font-weight:700;white-space:nowrap}
.b.ok{background:#e6f6ea;color:#1e7b3a}.b.warn{background:#fff3d6;color:#7a4f00}.b.bad{background:#fdeaea;color:#b3261e}.b.info{background:#e8f0fb;color:#1f5fbf}
dl.kv{display:grid;grid-template-columns:minmax(120px,max-content) 1fr;gap:.3rem .9rem;margin:.2rem 0 .6rem;font-size:.86rem}
dt{color:#5b6478}dd{margin:0;overflow-wrap:anywhere}
pre{background:#0f1f3d;color:#e2e8f0;padding:.9rem;border-radius:8px;overflow:auto;font-size:.78rem;white-space:pre-wrap;max-height:520px}
svg.diagram{width:100%;max-width:760px;height:auto;display:block;margin:0 auto;font-family:"Segoe UI",system-ui,sans-serif}
svg.chart{width:100%;height:auto;display:block;font-family:"Segoe UI",system-ui,sans-serif}
.lbl{font-size:13px;fill:#0f1f3d}.val{font-size:13px;fill:#3d4863;font-weight:600}.axis{font-size:11px;fill:#5b6478}
.legend{display:flex;gap:1rem;font-size:.8rem;color:#3d4863;margin-bottom:.2rem}.legend span{display:flex;gap:.35rem;align-items:center}
.sw{width:12px;height:12px;border-radius:3px;display:inline-block}.sw[data-c="0"]{background:#257de0}.sw[data-c="1"]{background:#f47230}.sw[data-c="2"]{background:#00b894}
rect.node{fill:#fff;stroke:#1f5fbf;stroke-width:1.5}rect.node.dark{fill:#0f1f3d;stroke:#0f1f3d}rect.node.accent{fill:#e8f0fb;stroke:#1f5fbf;stroke-width:2}
rect.node.muted{fill:#f6f8fb;stroke:#98a2b3;stroke-dasharray:4 3}rect.zonebox{fill:#f6f8fb;stroke:#d5dbe6}
.nt{font-size:14px;font-weight:700;fill:#0f1f3d}.ns{font-size:11.5px;fill:#5b6478}.el{font-size:11px;fill:#5b6478}.zone{font-size:10.5px;font-weight:700;fill:#5b6478;letter-spacing:.06em}
rect.node.dark+text.nt,rect.node.dark+text.nt+text.ns{fill:#fff}
rect.pill.ok{fill:#e6f6ea;stroke:#0aac23}rect.pill.bad{fill:#fdeaea;stroke:#dc3c3d}rect.pill.warn{fill:#fff3d6;stroke:#fbb315}.pt{font-size:11px;font-weight:700;fill:#0f1f3d}
.gallery{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:.8rem}figure{margin:0;border:1px solid #e3e7ef;border-radius:8px;overflow:hidden;background:#f6f8fb}
.src{font-size:.72rem;color:#5b6478;margin-top:.15rem}table.compact td{padding:.35rem .5rem}.more{margin:.2rem 0 0;font-size:.85rem}
figure img{width:100%;display:block}figcaption{font-size:.75rem;padding:.35rem .5rem;color:#3d4863}
footer{text-align:center;color:#5b6478;font-size:.78rem;padding:1.4rem 0 0}
@media (max-width:1100px){.status{grid-template-columns:repeat(2,minmax(0,1fr))}.grid{grid-template-columns:1fr}}
@media (max-width:760px){.shell{grid-template-columns:minmax(0,1fr)}aside{position:static;height:auto;flex-direction:column;gap:.6rem;min-width:0}.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
nav{flex-direction:row;overflow-x:auto}nav a{white-space:nowrap}.ro{display:none}.main{padding:.9rem}.status{grid-template-columns:1fr}}
@media print{aside{display:none}.shell{display:block}.panel{break-inside:avoid}}"""


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-dashboard"
    sys_version = ""

    def send(self, code: int, body: str | bytes, ctype: str = "text/html; charset=utf-8") -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802  (only GET exists: the dashboard cannot change anything)
        path = self.path.split("?", 1)[0]
        if path == "/style.css":
            return self.send(200, CSS, "text/css; charset=utf-8")
        path = ALIASES.get(path, path)
        if path in ROUTES:
            title, fn, sub = ROUTES[path]
            try:
                return self.send(200, page(path, title, fn(), E(sub)))
            except Exception as e:  # noqa: BLE001  (show the problem, never a blank page)
                return self.send(500, page(path, title, panel("Could not read lab data", f"<p>{E(type(e).__name__)}: {E(str(e))}</p>", wide=True)))
        m = re.fullmatch(r"/evidence/(E-\d{2,3})", path)
        if m and (body := evidence_detail(m.group(1))) is not None:
            return self.send(200, page("/evidence", f"Evidence {m.group(1)}", body))
        m = re.fullmatch(r"/screenshots/([A-Za-z0-9._-]+\.(png|jpe?g))", path)
        if m and m.group(1) in screenshots():
            try:
                with open(f"{EV}/screenshots/{m.group(1)}", "rb") as f:
                    return self.send(200, f.read(), "image/png" if m.group(2) == "png" else "image/jpeg")
            except OSError:
                pass
        self.send(404, page("", "Not found", panel("Not found", '<p><a href="/">Back to the overview</a></p>', wide=True)))

    def log_message(self, fmt: str, *args) -> None:  # keep container logs short
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
