"""Report verification for doctors (Phase 6, R8). Used by the portal's /verify page.

Verdicts (written for a non-technical reader, see docs/doctor-verification-guide.md):
  GREEN  genuine: signed by a Dhrubotara pathologist, not changed since, signer in good standing
  RED    do not trust: changed after signing, not signed, not from Dhrubotara, or signer's key compromised
  AMBER  status unknown: the lab's revocation list is out of date or a check could not be completed;
         call the lab. Never a silent pass (D-05).

Checks, in order:
  1. exactly one pathologist signature; pyHanko: cryptographic integrity, signature validity, chain to the
     PINNED lab root (LAB_ROOT_SHA256 from the ceremony record), whole document covered (later revisions may
     only add validation data)
  2. signer certificate: OU=Pathology, CN=PATH-nn, EKU exactly id-kp-documentSigning (RFC 9336)
  3. RFC 3161 timestamp from a lab TSA (EKU timeStamping) that is intact and trusted (D-22)
  4. revocation, from the lab's CRLs (published copies, signature-checked, must be fresh):
       issuing CA on the root CRL                         -> RED
       signer revoked, reason keyCompromise / unspecified -> RED (every report, D-25)
       signer revoked for another reason (left, replaced) -> GREEN if the trusted timestamp is BEFORE the
                                                            revocation time, else RED (D-25)
       TSA certificate revoked                            -> the same rule
       a CRL past nextUpdate or unreadable                -> AMBER
"""
from __future__ import annotations

import hashlib
import io
import os
from datetime import datetime, timezone
import warnings

warnings.filterwarnings("ignore", message="DSA is deprecated")   # pyHanko import side effect; DSA unused

PUB = os.environ.get("PKI_PUBLIC_DIR", "/srv/pki-public")
DOC_SIGNING_EKU = "1.3.6.1.5.5.7.3.36"
TIME_STAMPING_EKU = "1.3.6.1.5.5.7.3.8"
MAX_PDF = 5 * 1024 * 1024
COMPROMISE_REASONS = {"key_compromise", "ca_compromise", "unspecified", "aa_compromise"}


def _root_fp() -> str:
    return os.environ.get("LAB_ROOT_SHA256", "").replace(":", "").upper()


def _result(verdict: str, headline: str, advice: str, **details) -> dict:
    return {"verdict": verdict, "headline": headline, "advice": advice, **details}


RED_ADVICE = "Do not rely on this report. Ask the patient for the original, or call the lab to confirm the result."
AMBER_ADVICE = "The lab could not confirm this report right now. Call the lab before relying on it."
GREEN_ADVICE = "You can rely on this report. The values are exactly as the pathologist approved them."


def _load_pki():
    """Pinned root, issuing CA, CRLs. Returns (root, issuing, crls) or raises ValueError(reason)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    root = x509.load_pem_x509_certificate(open(f"{PUB}/certs/root-ca.pem", "rb").read())
    if not _root_fp() or root.fingerprint(hashes.SHA256()).hex().upper() != _root_fp():
        raise ValueError("the lab root certificate on this server does not match the pinned ceremony fingerprint")
    issuing = x509.load_pem_x509_certificate(open(f"{PUB}/certs/issuing-ca.pem", "rb").read())
    issuing.verify_directly_issued_by(root)
    crls = {}
    for name, issuer in (("root-ca", root), ("issuing-ca", issuing)):
        crl = x509.load_pem_x509_crl(open(f"{PUB}/crl/{name}.crl.pem", "rb").read())
        if not crl.is_signature_valid(issuer.public_key()):
            raise ValueError(f"the {name} revocation list has a bad signature")
        crls[name] = crl
    return root, issuing, crls


def _to_crypto(asn1_cert):
    from cryptography import x509
    return x509.load_der_x509_certificate(asn1_cert.dump())


def _eku(cert) -> list[str]:
    from cryptography import x509
    try:
        return [o.dotted_string for o in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value]
    except x509.ExtensionNotFound:
        return []


def _revocation(crl, cert):
    """(revoked: bool, when: datetime|None, reason: str|None)"""
    from cryptography import x509
    r = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
    if r is None:
        return False, None, None
    try:
        reason = r.extensions.get_extension_for_class(x509.CRLReason).value.reason.name
    except x509.ExtensionNotFound:
        reason = "unspecified"
    return True, r.revocation_date_utc, reason


def check(data: bytes) -> dict:
    from asn1crypto import x509 as ax509
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext

    base = {"pdf_sha256": hashlib.sha256(data).hexdigest(), "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if not data.startswith(b"%PDF"):
        return _result("RED", "This is not a PDF report.", RED_ADVICE, reason="not_pdf", **base)
    if len(data) > MAX_PDF:
        return _result("RED", "File too large for a lab report.", RED_ADVICE, reason="too_large", **base)

    try:
        root, issuing, crls = _load_pki()
    except Exception as e:  # noqa: BLE001
        return _result("AMBER", "The checking service could not load the lab's certificates.", AMBER_ADVICE,
                       reason="pki_unavailable", error=str(e)[:200], **base)

    try:
        reader = PdfFileReader(io.BytesIO(data), strict=False)
        sigs = list(reader.embedded_regular_signatures)
    except Exception as e:  # noqa: BLE001
        return _result("RED", "The file is damaged or is not a valid PDF.", RED_ADVICE, reason="unreadable", error=str(e)[:200], **base)
    if not sigs:
        return _result("RED", "This report has NO digital signature. It is not a genuine signed Health & Hope report.",
                       RED_ADVICE, reason="unsigned", **base)
    if len(sigs) > 1:
        return _result("RED", "This report has more than one signature, which genuine Health & Hope reports never have.",
                       RED_ADVICE, reason="multiple_signatures", **base)

    vc = ValidationContext(trust_roots=[ax509.Certificate.load(root.public_bytes(_der()))],
                           other_certs=[ax509.Certificate.load(issuing.public_bytes(_der()))],
                           allow_fetching=False, revocation_mode="soft-fail")   # revocation: step 4, our own CRLs
    try:
        st = validate_pdf_signature(sigs[0], signer_validation_context=vc, ts_validation_context=vc)
    except Exception as e:  # noqa: BLE001
        return _result("RED", "The signature could not be checked; the file may have been altered.", RED_ADVICE,
                       reason="validation_error", error=str(e)[:200], **base)

    coverage = getattr(st.coverage, "name", str(st.coverage))
    modlevel = getattr(st.modification_level, "name", str(st.modification_level))
    base.update(coverage=coverage, modification_level=modlevel)

    # ---- 1. integrity, validity, trust, coverage -------------------------------
    if not st.intact:
        return _result("RED", "This report was CHANGED after the pathologist signed it.", RED_ADVICE,
                       reason="content_changed", **base)
    if not st.valid:
        return _result("RED", "The signature on this report is invalid.", RED_ADVICE, reason="signature_invalid", **base)
    allowed_later = coverage == "ENTIRE_FILE" or (coverage == "ENTIRE_REVISION" and modlevel in ("NONE", "LTA_UPDATES"))
    if not allowed_later or st.docmdp_ok is False:
        return _result("RED", "This report was CHANGED after the pathologist signed it (edits were added afterwards).",
                       RED_ADVICE, reason="modified_after_signing", **base)
    signer = _to_crypto(st.signing_cert)
    cn = (signer.subject.get_attributes_for_oid(NameOID.COMMON_NAME) or [None])[0]
    cn = cn.value if cn else ""
    ou = [v.value for v in signer.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)]
    base.update(signer=cn, signer_serial=format(signer.serial_number, "X"))
    if not st.trusted:
        return _result("RED", f"This report was NOT signed by Health & Hope (the signature says \"{cn}\" but it does not come from the lab).",
                       RED_ADVICE, reason="untrusted_signer", **base)

    # ---- 2. signer certificate type ---------------------------------------------
    if ou != ["Pathology"] or not cn.startswith("PATH-") or _eku(signer) != [DOC_SIGNING_EKU]:
        return _result("RED", "This report was signed with a lab certificate that is not a pathologist's signing certificate.",
                       RED_ADVICE, reason="wrong_certificate_type", **base)

    # ---- 3. trusted timestamp ---------------------------------------------------
    ts = st.timestamp_validity
    if ts is None or not (ts.intact and ts.valid and ts.trusted):
        return _result("AMBER", "The time of signing could not be confirmed.", AMBER_ADVICE, reason="no_trusted_timestamp", **base)
    tsa = _to_crypto(ts.signing_cert)
    if TIME_STAMPING_EKU not in _eku(tsa):
        return _result("AMBER", "The time of signing could not be confirmed.", AMBER_ADVICE, reason="timestamp_not_from_tsa", **base)
    signed_at = ts.timestamp
    base.update(signed_at=signed_at.strftime("%Y-%m-%d %H:%M UTC"),
                tsa=(tsa.subject.get_attributes_for_oid(NameOID.COMMON_NAME) or [None])[0].value)

    # ---- 4. revocation ----------------------------------------------------------
    now = datetime.now(timezone.utc)
    stale = [n for n, c in crls.items() if c.next_update_utc is None or c.next_update_utc <= now]
    if stale:
        return _result("AMBER", "Status unknown: the lab's list of withdrawn signatures is out of date.", AMBER_ADVICE,
                       reason="crl_stale", stale_crls=stale, **base)
    if _revocation(crls["root-ca"], issuing)[0]:
        return _result("RED", "The lab's signing authority has been withdrawn. Do not rely on this report.", RED_ADVICE,
                       reason="issuing_ca_revoked", **base)
    for who, cert in (("signer", signer), ("tsa", tsa)):
        revoked, when, reason = _revocation(crls["issuing-ca"], cert)
        if not revoked:
            continue
        base.update({f"{who}_revoked_at": when.strftime("%Y-%m-%d %H:%M UTC"), f"{who}_revocation_reason": reason})
        if reason == "certificate_hold":   # Phase 7, D-27: suspended while the lab checks; may be released
            return _result("AMBER", f"The certificate of {cn if who == 'signer' else 'the lab time service'} is temporarily ON HOLD "
                                    f"(since {when:%Y-%m-%d %H:%M} UTC) while the lab checks a report.", AMBER_ADVICE,
                           reason=f"{who}_on_hold", **base)
        if reason in COMPROMISE_REASONS:
            return _result("RED", f"The signing key of {cn if who == 'signer' else 'the lab time service'} was reported COMPROMISED on "
                                  f"{when:%Y-%m-%d}. Reports with this signature cannot be trusted.", RED_ADVICE,
                           reason=f"{who}_key_compromised", **base)
        if signed_at >= when:
            return _result("RED", f"This report was signed after {cn if who == 'signer' else 'the time service'}'s certificate was withdrawn.",
                           RED_ADVICE, reason=f"{who}_revoked_before_signing", **base)
        base[f"{who}_note"] = (f"Certificate later withdrawn on {when:%Y-%m-%d} ({reason.replace('_', ' ')}); "
                               "this report was signed before that and stays valid.")

    return _result("GREEN", f"Genuine report. Signed by Health & Hope pathologist {cn} on {base['signed_at']} and not changed since.",
                   GREEN_ADVICE, reason="ok", **base)


def _der():
    from cryptography.hazmat.primitives import serialization
    return serialization.Encoding.DER


if __name__ == "__main__":      # CLI for tests: python -m app.reportcheck file.pdf
    import json
    import sys
    print(json.dumps(check(open(sys.argv[1], "rb").read()), indent=1))
