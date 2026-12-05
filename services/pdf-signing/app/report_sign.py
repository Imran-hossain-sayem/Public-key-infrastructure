#!/usr/bin/env python3
"""report-sign: per-pathologist PAdES signing of SYNTHETIC lab reports (Phase 6, R8).

Decisions: D-07 one certificate per pathologist; D-22 lab TSA timestamp; D-23 encrypted PEM key,
password typed by the pathologist at every signing (that typing IS the approval).

Commands (run with `docker compose run --rm pdf-signer report-sign <command>`):
  make-report  --id R-0001 --patient SYN-000001 --pathologist PATH-01 [--hb 13.5]
               synthetic report -> /reports/unsigned/<id>.pdf (no real patient data, ever)
  keygen       PATH-01     PATHOLOGIST, interactive: OpenSSL generates an AES-256 encrypted P-256 key and
                           asks for the signing password; then a CSR (asks once more). Never prints the key.
  install-cert PATH-01     reads an issued certificate (PEM) on stdin; checks chain to the pinned lab root,
                           EKU documentSigning, CN, and that it matches the CSR made by keygen
  sign         --signer PATH-01 --report R-0001
               PATHOLOGIST, interactive: asks for the signing password (3 attempts), refuses if the
               signer's certificate is revoked/expired or the CRL is stale, then signs PAdES with a visible
               stamp, an RFC 3161 timestamp from the lab TSA and the CRLs embedded (long-term validation)
               -> /reports/signed/<id>.pdf
  status       list pathologists, certificate serials and expiry
Nothing here prints, copies or logs a private key or password.
"""
import argparse
import datetime as dt
import getpass
import hashlib
import json
import os
import re
import subprocess
import sys
import warnings

# pyHanko imports cryptography's DSA module, which prints a deprecation warning; DSA is never used here.
warnings.filterwarnings("ignore", message="DSA is deprecated")

KEYS = os.environ.get("SIGNING_DIR", "/signing")
REPORTS = os.environ.get("REPORTS_DIR", "/reports")
PUB = os.environ.get("PKI_PUBLIC_DIR", "/srv/pki-public")
TSA_URL = os.environ.get("TSA_URL", "http://tsa:8318/")
ROOT_FP = os.environ.get("LAB_ROOT_SHA256", "").replace(":", "").upper()
# Rehearsal only (tests/pdf/test-pdf-rehearsal.sh, throwaway keys in a --network none container): allows an
# UNENCRYPTED key and skips the password prompt. Never set in docker-compose.yml.
REHEARSAL = os.environ.get("REPORT_SIGN_REHEARSAL") == "1"
DOC_SIGNING_EKU = "1.3.6.1.5.5.7.3.36"   # id-kp-documentSigning, RFC 9336
PATH_RE = re.compile(r"^PATH-[0-9]{2}$")
ID_RE = re.compile(r"^R-[0-9]{4}$")
SYN_RE = re.compile(r"^SYN-[0-9]{6}$")


def die(msg: str, code: int = 1):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(code)


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def log(event: str, **fields) -> None:
    os.makedirs(f"{KEYS}/log", exist_ok=True)
    with open(f"{KEYS}/log/sign-events.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"), "event": event, **fields}) + "\n")


# ---------------------------------------------------------------- public PKI material
def load_pki():
    """Pinned lab root, issuing CA and both CRLs (public). Refuses if the root is not the ceremony root."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    root = x509.load_pem_x509_certificate(open(f"{PUB}/certs/root-ca.pem", "rb").read())
    fp = root.fingerprint(hashes.SHA256()).hex().upper()
    if not ROOT_FP or fp != ROOT_FP:
        die("the published root CA does not match the pinned ceremony fingerprint (LAB_ROOT_SHA256). Not trusting it.")
    issuing = x509.load_pem_x509_certificate(open(f"{PUB}/certs/issuing-ca.pem", "rb").read())
    crls = {}
    for name, issuer in (("root-ca", root), ("issuing-ca", issuing)):
        crl = x509.load_pem_x509_crl(open(f"{PUB}/crl/{name}.crl.pem", "rb").read())
        if not crl.is_signature_valid(issuer.public_key()):
            die(f"{name} CRL signature does not verify.")
        crls[name] = crl
    return root, issuing, crls


def signer_dir(pid: str) -> str:
    if not PATH_RE.match(pid):
        die("pathologist id must look like PATH-01")
    return f"{KEYS}/{pid}"


def pubkey_sha256(obj) -> str:
    from cryptography.hazmat.primitives import serialization
    der = obj.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


# ---------------------------------------------------------------- make-report
def cmd_make_report(a):
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    if not ID_RE.match(a.id) or not SYN_RE.match(a.patient) or not PATH_RE.match(a.pathologist):
        die("use --id R-0001 --patient SYN-000001 --pathologist PATH-01 (synthetic identifiers only)")
    os.makedirs(f"{REPORTS}/unsigned", exist_ok=True)
    out = f"{REPORTS}/unsigned/{a.id}.pdf"
    # pageCompression=0 keeps the text readable in the file, so the tamper test (TC-13) can edit a value
    c = canvas.Canvas(out, pagesize=A4, pageCompression=0, invariant=1)
    c.setTitle(f"Dhrubotara synthetic report {a.id}")
    y = 800
    for size, text in ((15, "Dhrubotara Diagnostics Ltd (Lab)"), (9, "FICTIONAL ORGANIZATION - SYNTHETIC TEST REPORT - NOT A REAL PATIENT"),
                       (11, ""), (11, f"Report ID: {a.id}"), (11, f"Patient reference: {a.patient}"),
                       (11, f"Collected: {a.collected}"), (11, ""), (12, "Complete Blood Count (CBC)"),
                       (11, f"Haemoglobin: {a.hb} g/dL      (reference 12.0 - 16.0)"),
                       (11, "WBC count: 7.2 x10^9/L      (reference 4.0 - 11.0)"),
                       (11, "Platelets: 250 x10^9/L      (reference 150 - 400)"), (11, ""),
                       (11, f"Approved by pathologist: {a.pathologist}"),
                       (9, "This report is valid only with the pathologist's digital signature."),
                       (9, "Check it at https://doctor.dhrubotara.test/verify")):
        c.setFont("Helvetica-Bold" if size >= 12 else "Helvetica", size)
        c.drawString(60, y, text)
        y -= size + 9
    c.showPage()
    c.save()
    print(f"synthetic report written: {out}  sha256={hashlib.sha256(open(out, 'rb').read()).hexdigest()}")


# ---------------------------------------------------------------- keygen
def cmd_keygen(a):
    d = signer_dir(a.pathologist)
    if not sys.stdin.isatty():
        die("keygen asks for the signing password, so it must run in an interactive terminal (no -T).")
    if os.path.exists(f"{d}/key.pem"):
        die(f"{a.pathologist} already has a key. A new key needs a new keygen after revocation (rekey is manual).")
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.umask(0o077)
    print(f"Creating the signing key for {a.pathologist}. OpenSSL will ask for the SIGNING PASSWORD twice.")
    print("Choose it yourself; at least 12 characters. It is never shown and never stored.")
    if subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                       "-pkeyopt", "ec_param_enc:named_curve", "-aes-256-cbc", "-out", f"{d}/key.pem"]).returncode:
        if os.path.exists(f"{d}/key.pem"):
            os.remove(f"{d}/key.pem")
        die("key generation failed (passwords did not match?); nothing kept. Run keygen again.")
    os.chmod(f"{d}/key.pem", 0o600)
    print("Now the certificate request: enter the same SIGNING PASSWORD once more.")
    for _ in range(3):
        if subprocess.run(["openssl", "req", "-new", "-key", f"{d}/key.pem", "-subj", f"/CN={a.pathologist}",
                           "-out", f"{d}/request.csr"]).returncode == 0:
            break
        print("That did not work (usually a mistyped password). Try again.")
    else:
        die("could not create the CSR. The key is kept; rerun is not possible with keygen, ask for help.")
    os.chmod(f"{d}/request.csr", 0o644)
    from cryptography import x509
    csr = x509.load_pem_x509_csr(open(f"{d}/request.csr", "rb").read())
    log("keygen", pathologist=a.pathologist, csr_pubkey_sha256=pubkey_sha256(csr))
    print(f"Done. Key (encrypted, 0600) and CSR created for {a.pathologist}.")
    print(f"CSR public-key SHA-256: {pubkey_sha256(csr)}")


# ---------------------------------------------------------------- install-cert
def cmd_install_cert(a):
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    d = signer_dir(a.pathologist)
    root, issuing, _ = load_pki()
    pem = sys.stdin.buffer.read()
    cert = x509.load_pem_x509_certificate(pem)
    csr = x509.load_pem_x509_csr(open(f"{d}/request.csr", "rb").read())
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    ou = [v.value for v in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)]
    eku = [o.dotted_string for o in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value]
    try:
        cert.verify_directly_issued_by(issuing)
        issuing.verify_directly_issued_by(root)
    except Exception as e:  # noqa: BLE001
        die(f"certificate does not chain to Issuing CA 1 and the pinned root: {e}")
    if cn != a.pathologist or ou != ["Pathology"]:
        die(f"certificate subject CN={cn} OU={ou}, expected CN={a.pathologist} OU=Pathology")
    if eku != [DOC_SIGNING_EKU]:
        die(f"certificate EKU {eku} is not exactly id-kp-documentSigning")
    if pubkey_sha256(cert) != pubkey_sha256(csr):
        die("certificate public key does not match this pathologist's CSR (wrong certificate)")
    with open(f"{d}/cert.pem", "wb") as f:
        f.write(pem)
    os.chmod(f"{d}/cert.pem", 0o644)
    serial = format(cert.serial_number, "X")
    log("install_cert", pathologist=a.pathologist, serial=serial)
    print(f"    chain + EKU documentSigning + CN + key match: OK")
    print(f"    {a.pathologist} serial={serial} notAfter={cert.not_valid_after_utc:%Y-%m-%d %H:%M}Z")


# ---------------------------------------------------------------- sign
def cmd_sign(a):
    from cryptography import x509
    from asn1crypto import x509 as ax509, crl as acrl
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import signers, fields, timestamps
    from pyhanko.stamp import TextStampStyle
    from pyhanko_certvalidator import ValidationContext

    d = signer_dir(a.signer)
    if not ID_RE.match(a.report):
        die("report id must look like R-0001")
    src, dst = f"{REPORTS}/unsigned/{a.report}.pdf", f"{REPORTS}/signed/{a.report}.pdf"
    if not os.path.isfile(src):
        die(f"{src} not found (make-report first)")
    if os.path.exists(dst):
        die(f"{dst} already exists; a signed report is never overwritten")
    root, issuing, crls = load_pki()
    cert = x509.load_pem_x509_certificate(open(f"{d}/cert.pem", "rb").read())
    now = utcnow()
    # fail closed: no signing with an expired or revoked certificate, or on a stale CRL
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        die(f"{a.signer}'s certificate is not valid now (expired or not yet valid).")
    for name, crl in crls.items():
        if crl.next_update_utc is None or crl.next_update_utc <= now:
            die(f"the {name} CRL is stale (nextUpdate passed); re-sign the CRL first. Not signing.")
    if crls["issuing-ca"].get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
        log("sign_refused", pathologist=a.signer, report=a.report, reason="certificate revoked")
        die(f"{a.signer}'s certificate is REVOKED. Not signing.")

    encrypted = open(f"{d}/key.pem", "rb").readline().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY")
    if not encrypted and not REHEARSAL:
        die("the signing key is not encrypted; refusing to use it (D-23).")
    signer = None
    for attempt in range(3):
        pw = None
        if encrypted:
            if not sys.stdin.isatty():
                die("sign asks for the signing password, so it must run in an interactive terminal (no -T).")
            pw = getpass.getpass(f"Signing password for {a.signer}: ").encode()
        signer = signers.SimpleSigner.load(f"{d}/key.pem", f"{d}/cert.pem",
                                           ca_chain_files=[f"{PUB}/certs/issuing-ca.pem"], key_passphrase=pw)
        pw = None
        if signer is not None:
            break
        print(f"Wrong password (attempt {attempt + 1} of 3).")
    if signer is None:
        log("sign_refused", pathologist=a.signer, report=a.report, reason="3 wrong passwords")
        die("3 wrong passwords. Nothing was signed.")

    vc = ValidationContext(
        trust_roots=[ax509.Certificate.load(root.public_bytes(_der()))],
        other_certs=[ax509.Certificate.load(issuing.public_bytes(_der()))],
        crls=[acrl.CertificateList.load(c.public_bytes(_der())) for c in crls.values()],
        allow_fetching=False, revocation_mode="hard-fail")
    meta = signers.PdfSignatureMetadata(
        field_name="PathologistApproval", md_algorithm="sha256",
        reason=f"Result approved by pathologist {a.signer}", location="Dhrubotara Diagnostics Ltd (Lab), Dhaka",
        subfilter=fields.SigSeedSubFilter.PADES, embed_validation_info=True, validation_context=vc)
    stamp = TextStampStyle(border_width=1, stamp_text=(
        f"Digitally signed by pathologist {a.signer}\nTime (lab TSA): %(ts)s\n"
        "Check this report: https://doctor.dhrubotara.test/verify"),
        timestamp_format="%Y-%m-%d %H:%M UTC")
    pdf_signer = signers.PdfSigner(
        meta, signer=signer, timestamper=timestamps.HTTPTimeStamper(TSA_URL), stamp_style=stamp,
        new_field_spec=fields.SigFieldSpec("PathologistApproval", on_page=0, box=(300, 60, 555, 120)))
    os.makedirs(f"{REPORTS}/signed", exist_ok=True)
    tmp = dst + ".tmp"
    with open(src, "rb") as inf, open(tmp, "wb") as outf:
        pdf_signer.sign_pdf(IncrementalPdfFileWriter(inf), output=outf)
    os.chmod(tmp, 0o644)
    os.replace(tmp, dst)
    digest = hashlib.sha256(open(dst, "rb").read()).hexdigest()
    serial = format(cert.serial_number, "X")
    log("signed", pathologist=a.signer, report=a.report, cert_serial=serial, pdf_sha256=digest)
    print(f"Signed {a.report} as {a.signer} (certificate {serial}) -> {dst}\nsha256={digest}")


def _der():
    from cryptography.hazmat.primitives import serialization
    return serialization.Encoding.DER


# ---------------------------------------------------------------- status
def cmd_status(_a):
    from cryptography import x509
    for pid in sorted(p for p in os.listdir(KEYS) if PATH_RE.match(p)) if os.path.isdir(KEYS) else []:
        c = f"{KEYS}/{pid}/cert.pem"
        if os.path.isfile(c):
            cert = x509.load_pem_x509_certificate(open(c, "rb").read())
            print(f"{pid}  serial={format(cert.serial_number, 'X')}  notAfter={cert.not_valid_after_utc:%Y-%m-%d}")
        else:
            print(f"{pid}  key {'present' if os.path.exists(f'{KEYS}/{pid}/key.pem') else 'missing'}, no certificate yet")


def main():
    p = argparse.ArgumentParser(prog="report-sign", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make-report")
    m.add_argument("--id", required=True); m.add_argument("--patient", required=True)
    m.add_argument("--pathologist", required=True); m.add_argument("--hb", default="13.5")
    m.add_argument("--collected", default="2026-12-05")
    k = sub.add_parser("keygen"); k.add_argument("pathologist")
    i = sub.add_parser("install-cert"); i.add_argument("pathologist")
    s = sub.add_parser("sign"); s.add_argument("--signer", required=True); s.add_argument("--report", required=True)
    sub.add_parser("status")
    a = p.parse_args()
    {"make-report": cmd_make_report, "keygen": cmd_keygen, "install-cert": cmd_install_cert,
     "sign": cmd_sign, "status": cmd_status}[a.cmd](a)


if __name__ == "__main__":
    main()
