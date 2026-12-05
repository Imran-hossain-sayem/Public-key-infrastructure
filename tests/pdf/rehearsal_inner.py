"""PDF signing rehearsal: runs INSIDE a throwaway pdf-signer container (--network none, read-only, tmpfs).

Builds a throwaway CA from the REAL profile file (pki/profiles/issuing-ca.cnf: doc_signing_cert, tsa_cert,
branch_client_cert), runs the REAL TSA (services/tsa/tsa.py on 127.0.0.1), signs with the REAL tool
(report-sign, rehearsal mode: unencrypted throwaway keys, no password) and checks with the REAL verifier
(services/portal/app/reportcheck.py). Nothing touches the lab's volumes. All keys vanish with the container.
"""
import datetime as dt
import json
import os
import subprocess
import sys
import time
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ReasonFlags

W = "/tmp/w"
PUB = "/tmp/pub"
SIGN = "/tmp/signing"
REP = "/tmp/reports"
PROFILE = "/pki/profiles/issuing-ca.cnf"
PASS = FAIL = 0


def ok(c, msg):
    global PASS, FAIL
    if c:
        PASS += 1; print(f"RESULT PASS  {msg}", flush=True)
    else:
        FAIL += 1; print(f"RESULT FAIL  {msg}", flush=True)


def sh(*cmd, env=None, input=None, check=True):
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, input=input)
    if check and p.returncode:
        print("CMD FAILED:", " ".join(cmd), p.stdout[-800:], p.stderr[-800:], flush=True)
        raise SystemExit(2)
    return p


for d in (W, f"{PUB}/certs", f"{PUB}/crl", SIGN, REP, "/tmp/tsa/tls"):
    os.makedirs(d, exist_ok=True)
os.chdir(W)

# ---------------------------------------------------------------- throwaway CA (openssl + real leaf profiles)
sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-noenc", "-keyout", "root.key",
   "-subj", "/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)/CN=Rehearsal Root", "-days", "30", "-sha384",
   "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", "root.pem")
sh("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-noenc", "-keyout", "iss.key",
   "-subj", "/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)/CN=Rehearsal Issuing CA", "-out", "iss.csr")
open("iss.ext", "w").write("basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n"
                           "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
sh("openssl", "x509", "-req", "-in", "iss.csr", "-CA", "root.pem", "-CAkey", "root.key", "-days", "20", "-sha384",
   "-extfile", "iss.ext", "-out", "iss.pem")


def leaf(name, subj, section, days=10):
    sh("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-keyout", f"{name}.key",
       "-subj", subj, "-out", f"{name}.csr")
    sh("openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", "iss.pem", "-CAkey", "iss.key", "-days", str(days),
       "-sha384", "-extfile", PROFILE, "-extensions", section, "-out", f"{name}.pem")


S = "/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)"
for p in ("PATH-01", "PATH-02", "PATH-03"):
    leaf(p, f"{S}/OU=Pathology/CN={p}", "doc_signing_cert")
leaf("TSA-01", f"{S}/OU=Head Office Services/CN=TSA-01", "tsa_cert")
leaf("BR-01", f"{S}/OU=Branch Upload Devices/CN=BR-01", "branch_client_cert")

ld = lambda f: x509.load_pem_x509_certificate(open(f, "rb").read())  # noqa: E731
key = lambda f: serialization.load_pem_private_key(open(f, "rb").read(), None)  # noqa: E731
root, iss = ld("root.pem"), ld("iss.pem")
root_fp = root.fingerprint(hashes.SHA256()).hex().upper()


def write_crls(revoked=(), issuing_valid=dt.timedelta(hours=48)):
    """revoked: [(cert, ReasonFlags, revocation datetime)]"""
    now = dt.datetime.now(dt.timezone.utc)
    for name, ca, k, entries, valid in (("root-ca", root, key("root.key"), [], dt.timedelta(days=30)),
                                        ("issuing-ca", iss, key("iss.key"), revoked, issuing_valid)):
        b = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
             .last_update(now - dt.timedelta(seconds=5)).next_update(now + valid))
        for c, reason, when in entries:
            b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(c.serial_number)
                                          .revocation_date(when).add_extension(x509.CRLReason(reason), False).build())
        crl = b.sign(k, hashes.SHA384())
        open(f"{PUB}/crl/{name}.crl.pem", "wb").write(crl.public_bytes(serialization.Encoding.PEM))


for src, dst in (("root.pem", "root-ca.pem"), ("iss.pem", "issuing-ca.pem")):
    open(f"{PUB}/certs/{dst}", "wb").write(open(src, "rb").read())
write_crls()

# ---------------------------------------------------------------- TSA (real code) on loopback
os.replace("TSA-01.key", "/tmp/tsa/tls/tsa.key"); os.chmod("/tmp/tsa/tls/tsa.key", 0o600)
open("/tmp/tsa/tls/tsa.pem", "wb").write(open("TSA-01.pem", "rb").read())
open("/tmp/tsa/tls/issuing-ca.pem", "wb").write(open("iss.pem", "rb").read())
tsa_env = dict(os.environ, TSA_DIR="/tmp/tsa", TSA_CONF="/opt/tsa/tsa.cnf", TSA_PORT="8318")
tsa = subprocess.Popen(["python3", "/opt/tsa/tsa.py"], env=tsa_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(50):
    try:
        urllib.request.urlopen("http://127.0.0.1:8318/healthz", timeout=1); break
    except Exception:  # noqa: BLE001
        time.sleep(0.2)

# PDF-R01: TSA answers a real query; the token verifies against the chain; wrong content type refused
sh("sh", "-c", "head -c 1000 /dev/urandom > data.bin && openssl ts -query -data data.bin -sha256 -cert -out q.tsq")
req = urllib.request.Request("http://127.0.0.1:8318/", data=open("q.tsq", "rb").read(),
                             headers={"Content-Type": "application/timestamp-query"})
open("r.tsr", "wb").write(urllib.request.urlopen(req, timeout=5).read())
open("chain.pem", "w").write(open("iss.pem").read() + open("root.pem").read())
v = sh("openssl", "ts", "-verify", "-data", "data.bin", "-in", "r.tsr", "-CAfile", "chain.pem", "-untrusted", "/tmp/tsa/tls/tsa.pem", check=False)
try:
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8318/", data=b"x", headers={"Content-Type": "text/plain"}), timeout=5)
    wrong = "accepted"
except urllib.error.HTTPError as e:
    wrong = str(e.code)
ok("Verification: OK" in v.stdout and wrong == "415",
   f"PDF-R01 TSA (tsa_cert profile, critical EKU timeStamping) issues RFC 3161 tokens that verify; wrong content type -> {wrong}")

# ---------------------------------------------------------------- signer setup (real report-sign)
env = dict(os.environ, SIGNING_DIR=SIGN, REPORTS_DIR=REP, PKI_PUBLIC_DIR=PUB, TSA_URL="http://127.0.0.1:8318/",
           LAB_ROOT_SHA256=root_fp, REPORT_SIGN_REHEARSAL="1")
for p in ("PATH-01", "PATH-02", "PATH-03"):
    os.makedirs(f"{SIGN}/{p}", mode=0o700, exist_ok=True)
    os.replace(f"{p}.key", f"{SIGN}/{p}/key.pem")
    os.replace(f"{p}.csr", f"{SIGN}/{p}/request.csr")
    r = sh("report-sign", "install-cert", p, env=env, input=open(f"{p}.pem").read(), check=False)
    ok(r.returncode == 0, f"PDF-R02 install-cert {p}: {r.stdout.strip().splitlines()[0] if r.stdout else r.stderr.strip()}")
# install-cert refuses a certificate for another pathologist (PATH-02's cert into PATH-01)
r = sh("report-sign", "install-cert", "PATH-01", env=env, input=open("PATH-02.pem").read(), check=False)
ok(r.returncode != 0 and "expected CN=PATH-01" in r.stderr, f"PDF-R03 install-cert refuses PATH-02's certificate for PATH-01: {r.stderr.strip()}")

for rid, pid in (("R-0001", "PATH-01"), ("R-0002", "PATH-02"), ("R-0003", "PATH-03"), ("R-0009", "PATH-01")):
    sh("report-sign", "make-report", "--id", rid, "--patient", "SYN-000001", "--pathologist", pid, env=env)
for rid, pid in (("R-0001", "PATH-01"), ("R-0002", "PATH-02"), ("R-0003", "PATH-03")):
    r = sh("report-sign", "sign", "--signer", pid, "--report", rid, env=env, check=False)
    ok(r.returncode == 0, f"PDF-R04 sign {rid} as {pid}: {(r.stdout or r.stderr).strip().splitlines()[0]}")
r = sh("report-sign", "sign", "--signer", "PATH-01", "--report", "R-0001", env=env, check=False)
ok(r.returncode != 0 and "never overwritten" in r.stderr, "PDF-R05 a signed report is never overwritten")

# ---------------------------------------------------------------- verifier (real reportcheck)
venv = dict(os.environ, PKI_PUBLIC_DIR=PUB, LAB_ROOT_SHA256=root_fp, PYTHONPATH="/opt/portal")


def check(path, env_=None):
    r = sh("python3", "-m", "app.reportcheck", path, env=env_ or venv, check=False)
    try:
        return json.loads(r.stdout)
    except Exception:  # noqa: BLE001
        return {"verdict": "ERROR", "reason": (r.stderr or r.stdout)[-400:]}


def expect(label, path, verdict, reason, env_=None, extra=None):
    res = check(path, env_)
    good = res.get("verdict") == verdict and res.get("reason") == reason and (extra is None or extra(res))
    ok(good, f"{label}: {res.get('verdict')} / {res.get('reason')} / \"{res.get('headline', '')}\""
             + ("" if good else f"  FULL={json.dumps(res)[:600]}"))
    return res


g = expect("TC-13a genuine R-0001 (PATH-01)", f"{REP}/signed/R-0001.pdf", "GREEN", "ok",
           extra=lambda r: r.get("signer") == "PATH-01" and r.get("tsa") == "TSA-01" and r.get("modification_level") == "LTA_UPDATES")
print("      details:", json.dumps({k: g.get(k) for k in ("signer", "signed_at", "tsa", "coverage", "modification_level")}))

data = open(f"{REP}/signed/R-0001.pdf", "rb").read()
ok(data.count(b"Haemoglobin: 13.5") == 1, "PDF-R06 report text is plain in the file (tamper test can find the value)")
open("edited-bytes.pdf", "wb").write(data.replace(b"Haemoglobin: 13.5", b"Haemoglobin: 15.5"))
expect("TC-13b byte-edited copy (Hb 13.5 -> 15.5)", "edited-bytes.pdf", "RED", "content_changed")

# incremental update after signing: a forger "re-saves" with an added text box over the value
sh("python3", "-c", f"""
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.generic import pdf_name, NameObject
w = IncrementalPdfFileWriter(open('{REP}/signed/R-0001.pdf','rb'))
page = w.root['/Pages']['/Kids'][0].get_object()
annot = generic.DictionaryObject({{pdf_name('/Type'): pdf_name('/Annot'), pdf_name('/Subtype'): pdf_name('/FreeText'),
  pdf_name('/Rect'): generic.ArrayObject([generic.FloatObject(x) for x in (130, 600, 260, 620)]),
  pdf_name('/Contents'): generic.TextStringObject('15.5'), pdf_name('/DA'): generic.TextStringObject('/Helv 11 Tf 0 g')}})
ref = w.add_object(annot)
annots = page.get('/Annots', generic.ArrayObject()); annots.append(ref); page[pdf_name('/Annots')] = annots
w.update_container(page)
w.write(open('edited-incremental.pdf','wb'))
""")
expect("TC-13c edited copy saved as an incremental update (text box over the value)", "edited-incremental.pdf", "RED", "modified_after_signing")

# forged signature: rogue CA issues "PATH-01" with the right EKU; signed with pyHanko directly
sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-keyout", "rogue.key",
   "-subj", "/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)/CN=Rehearsal Root", "-days", "5", "-out", "rogue-root.pem",
   "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
sh("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-keyout", "rp.key",
   "-subj", f"{S}/OU=Pathology/CN=PATH-01", "-out", "rp.csr")
open("rp.ext", "w").write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation\nextendedKeyUsage=1.3.6.1.5.5.7.3.36\n")
sh("openssl", "x509", "-req", "-in", "rp.csr", "-CA", "rogue-root.pem", "-CAkey", "rogue.key", "-days", "5", "-extfile", "rp.ext", "-out", "rp.pem")


def raw_sign(keyf, certf, chain, src, dst, ts=True):
    sh("python3", "-c", f"""
from pyhanko.sign import signers, fields, timestamps
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
s = signers.SimpleSigner.load('{keyf}', '{certf}', ca_chain_files={chain!r})
m = signers.PdfSignatureMetadata(field_name='Sig', subfilter=fields.SigSeedSubFilter.PADES)
t = timestamps.HTTPTimeStamper('http://127.0.0.1:8318/') if {ts} else None
signers.PdfSigner(m, signer=s, timestamper=t).sign_pdf(IncrementalPdfFileWriter(open('{src}','rb')), output=open('{dst}','wb'))
""")


raw_sign("rp.key", "rp.pem", ["rogue-root.pem"], f"{REP}/unsigned/R-0009.pdf", "forged-rogue.pdf")
expect("TC-13d forged: rogue CA certificate claiming CN=PATH-01", "forged-rogue.pdf", "RED", "untrusted_signer")
expect("TC-13e unsigned report (a scanned-signature style PDF)", f"{REP}/unsigned/R-0009.pdf", "RED", "unsigned")

raw_sign("BR-01.key", "BR-01.pem", ["iss.pem"], f"{REP}/unsigned/R-0009.pdf", "wrong-type.pdf")
res = check("wrong-type.pdf")
ok(res.get("verdict") == "RED" and res.get("reason") in ("wrong_certificate_type", "untrusted_signer", "signature_invalid"),
   f"PDF-R07 signed with a lab BRANCH (TLS client) certificate: {res.get('verdict')} / {res.get('reason')}")

raw_sign(f"{SIGN}/PATH-01/key.pem", f"{SIGN}/PATH-01/cert.pem", ["iss.pem"], f"{REP}/unsigned/R-0009.pdf", "no-ts.pdf", ts=False)
expect("PDF-R08 genuine lab signature WITHOUT a timestamp", "no-ts.pdf", "AMBER", "no_trusted_timestamp")

# ---------------------------------------------------------------- revocation (TC-14) and D-25
time.sleep(2)
now = dt.datetime.now(dt.timezone.utc)
write_crls(revoked=[(ld("PATH-02.pem"), ReasonFlags.key_compromise, now), (ld("PATH-03.pem"), ReasonFlags.affiliation_changed, now)])
expect("TC-14a R-0002 signed by PATH-02, then PATH-02 revoked keyCompromise", f"{REP}/signed/R-0002.pdf", "RED", "signer_key_compromised")
expect("TC-14b R-0003 signed by PATH-03 BEFORE PATH-03 was revoked (affiliationChanged): stays valid (D-25)",
       f"{REP}/signed/R-0003.pdf", "GREEN", "ok", extra=lambda r: "signed before" in r.get("signer_note", ""))
expect("TC-14c control: R-0001 (PATH-01, not revoked)", f"{REP}/signed/R-0001.pdf", "GREEN", "ok")
sh("report-sign", "make-report", "--id", "R-0004", "--patient", "SYN-000002", "--pathologist", "PATH-02", env=env)
r = sh("report-sign", "sign", "--signer", "PATH-02", "--report", "R-0004", env=env, check=False)
ok(r.returncode != 0 and "REVOKED" in r.stderr and not os.path.exists(f"{REP}/signed/R-0004.pdf"),
   f"PDF-R09 signing refused with a revoked certificate: {r.stderr.strip()}")
# signed AFTER a non-compromise revocation -> RED (backdating not possible: the TSA time is used)
raw_sign(f"{SIGN}/PATH-03/key.pem", f"{SIGN}/PATH-03/cert.pem", ["iss.pem"], f"{REP}/unsigned/R-0004.pdf", "after-revocation.pdf")
expect("PDF-R10 PATH-03 signs AFTER its revocation (tool bypassed): TSA time is after revocation",
       "after-revocation.pdf", "RED", "signer_revoked_before_signing")
# Phase 7, D-27: a pathologist certificate ON HOLD (one approver, reversible) -> AMBER "temporarily on hold"
write_crls(revoked=[(ld("PATH-01.pem"), ReasonFlags.certificate_hold, dt.datetime.now(dt.timezone.utc))])
expect("PDF-R15 PATH-01 certificate ON HOLD (Phase 7, D-27): R-0001", f"{REP}/signed/R-0001.pdf", "AMBER", "signer_on_hold")

# ---------------------------------------------------------------- status unknown (TC-21 PDF part) and pinning
write_crls(issuing_valid=dt.timedelta(seconds=2))
time.sleep(3)
expect("TC-21-pdf issuing CRL past nextUpdate: genuine R-0001", f"{REP}/signed/R-0001.pdf", "AMBER", "crl_stale")
r = sh("report-sign", "sign", "--signer", "PATH-01", "--report", "R-0009", env=env, check=False)
ok(r.returncode != 0 and "stale" in r.stderr, "PDF-R11 signing refused while the CRL is stale (fail closed)")
write_crls()
expect("PDF-R12 wrong pinned root fingerprint on the verifier", f"{REP}/signed/R-0001.pdf", "AMBER", "pki_unavailable",
       env_=dict(venv, LAB_ROOT_SHA256="00" * 32))
open("junk.pdf", "wb").write(b"%PDF-1.7\nthis is not really a pdf\n")
res = check("junk.pdf")
ok(res.get("verdict") == "RED" and res.get("reason") in ("unreadable", "unsigned"),
   f"PDF-R13 damaged / fake PDF: {res.get('verdict')} / {res.get('reason')}")

log = open(f"{SIGN}/log/sign-events.jsonl").read().splitlines()
ok(any('"event": "signed"' in l for l in log) and any('"sign_refused"' in l for l in log) and "PRIVATE KEY" not in "".join(log),
   f"PDF-R14 signing events logged as JSON ({len(log)} lines), no key material in the log")
tsa.terminate()
print(f"\nSUMMARY  pass={PASS}  fail={FAIL}")
sys.exit(1 if FAIL else 0)
