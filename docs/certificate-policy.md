# Certificate policy: Dhrubotara Diagnostics Lab PKI

> R4 deliverable (course limit: 3 pages). Version 0.1, Phase 2 draft, 2026-12-04. **Lab only:** the names, the CA and every
> certificate are fictional and valid only inside the isolated Docker lab under `.test`.
> Structure loosely follows the RFC 3647 outline. Clause-by-clause mapping is left to the standards gap analysis (R10).

## 1. Purpose and scope
This policy governs the two-tier PKI that protects (a) the patient and doctor portals (TLS), (b) branch uploads (mutual TLS),
and (c) signed PDF reports. It applies to every certificate issued by **Dhrubotara Lab Issuing CA 1** under
**Dhrubotara Lab Root CA R1**. Certificates outside these three uses are not issued.

## 2. Hierarchy and why

| CA | Location | Key | Validity | Signs |
|---|---|---|---|---|
| Root CA R1 | `root-ca` container, **no network interface**, never started by `compose up`; runs only during a ceremony | ECDSA P-384, AES-256-encrypted PKCS#8, passphrase typed by a student | 5 years | Issuing-CA certificate and root CRL only |
| Issuing CA 1 | `issuing-ca` container on the head-office network only; no listening service | ECDSA P-384, AES-256-encrypted, separate passphrase | 2 years | Leaf certificates and the issuing CRL |

- **Offline root:** a compromise of the online CA can be repaired by revoking it and signing a new one, without replacing the
  trust anchor on every client.
- **`pathlen:0`:** the issuing CA cannot create another CA. Tested in PRF-11.
- **Name constraints (critical):** the issuing CA is limited to `dhrubotara.test` names. Even if the issuance controls were bypassed,
  a certificate for a real domain would fail validation. Tested in PRF-10.
- **ECDSA (D-03):** P-384 for CAs and P-256 for leaves give strength comparable to RSA-3072 and above, with small, fast handshakes.

## 3. Certificate profiles
Each profile has **exactly one** extended key usage, is `CA:FALSE`, and carries the CRL and CA-certificate URLs.
A certificate from one profile is rejected for any other purpose (PRF-06 to PRF-08; real tests TC-04 and TC-16).

| Profile | Subject | Key usage / EKU | SAN | Max validity |
|---|---|---|---|---|
| `server` | `OU=Head Office Services, CN=<host>.dhrubotara.test` | digitalSignature / serverAuth | DNS names from the allow-list; CN must be one of them | 90 days |
| `branch-client` | `OU=Branch Upload Devices, CN=BR-nn[-Dnn]` | digitalSignature / clientAuth | none | 180 days |
| `doc-signing` | `OU=Pathology, CN=PATH-nn` (one per pathologist, D-07) | digitalSignature, nonRepudiation / id-kp-documentSigning (RFC 9336) | none | 365 days |
| `tsa` | `OU=Head Office Services, CN=TSA-nn` (lab TSA, D-22) | digitalSignature, nonRepudiation / timeStamping (critical, RFC 3161) | none | 365 days |

All subjects begin `C=BD, O=Dhrubotara Diagnostics Ltd (Lab)`. Leaf keys must be ECDSA P-256 or P-384.

## 4. Issuance rules (`issue-cert.sh` → `policy-check.sh`)
1. The requester generates the key **on the device that will use it**. Only the CSR reaches the CA, so the private key never moves.
2. The CSR signature must verify (proves possession of the key; a tampered request is refused, PCK-10).
3. Key algorithm and curve must comply (RSA and P-521 refused, PCK-08 and PCK-09).
4. Subject and extensions are set by the CA. **Nothing is copied from the CSR** (`copy_extensions = none`, `-subj`), so a request
   cannot add `CA:TRUE`, extra SANs or EKUs (PRF-09).
5. Server names must appear in `pki/profiles/allowed-server-names.txt` (PCK-02, PCK-03). `wrong.dhrubotara.test` is deliberately absent.
6. Validity must not exceed the profile maximum (PCK-11) or the issuing CA's own remaining lifetime.
7. The operator must enter the issuing passphrase and confirm the signing twice.
8. **Reserved test identities `BR-90`..`BR-99`** (D-17) exist only for negative tests. Only for them, `--test-expired` issues a
   certificate that is already expired (valid from 2 days ago to 1 day ago). The script refuses this option for any other name
   (REH-09d), and logs it (`test_expired=yes`). They are never installed on a real branch device.
9. **Two signed approvals (Phase 7, R13, D-09, D-26):** every issuance needs an approval request (`request-approval.sh`) signed
   by two different registered approvers (IT-OFFICER-1, IT-OFFICER-2, LAB-MANAGER), never by the requester. The profile, names,
   days and exact CSR come from the signed request. Missing, forged, reused, expired or self-approvals, a changed CSR or an
   altered approver registry mean refusal **before** the passphrase prompt, plus a SECURITY ALERT. Revocation needs two approvals;
   a reversible **hold** needs one (D-27). There is no operation that exports a private key. Runbook: [approvals.md](approvals.md).

Every issuance **and every refusal** is appended to the CA event log (`/ca/issuing/log/ca-events.jsonl`), with time, operator,
profile, subject, serial and fingerprint, and never any key material.

## 5. CA key ceremonies and roles
- Root and issuing-CA keys are generated **only** in a witnessed ceremony ([runbook](ceremonies/ca-key-ceremony.md)), recorded on
  the [ceremony record](ceremonies/ceremony-record-template.md) with public fingerprints, operator and witness.
- Public material crosses between the root and the issuing CA only through the `ca-transfer` volume, which acts as removable media.
  Each side checks the other's fingerprint against the written record before trusting it.
- Roles: **CA operator** (runs CA scripts), **witness / second approver**, **requester** (service owner or branch manager).
  The requester never approves their own request; approvers are registered in a list signed by the issuing CA (D-28).

## 6. Revocation and status (R7)
- **CRL** published at `http://ca.dhrubotara.test/crl/issuing-ca.crl` (DER) with PEM copies. Signed data, so plain HTTP is
  conventional (RFC 5280 §4.2.1.13). The root CRL is at `/crl/root-ca.crl`.
- The issuing CRL's `nextUpdate` is **48 hours**. It is re-signed after every revocation and at least every 48 hours (D-14).
  The root CRL is valid 180 days and is re-signed at a root ceremony (D-13).
- Reasons for revocation: key compromise, device lost or retired, affiliation changed, superseded, or cessation of operation.
  Target: revoked status enforced by the upload endpoint **within 60 seconds** of the CRL being published (D-19; measured in TC-11).
- Revocation is done with `revoke-cert.sh` (student, ISSUING passphrase), which also signs and publishes the new CRL.
  A revoked device is **re-keyed**: a new key on the device (`request-client-cert.sh --rekey`), never the old one.
- Expiry warnings: `check-expiry.sh` runs every hour in the issuing-CA container: leaf certificates 30 days ahead,
  CA certificates 180 days, issuing CRL 12 hours, root CRL 30 days ([renewal-and-revocation.md](renewal-and-revocation.md)).
- **Failure behavior (D-05):** uploads **fail closed** when the CRL is stale. PDF verification reports "status unknown", never a silent pass.

## 7. Key protection summary
CA keys are encrypted at rest and readable only by their container's root user (file `0400`, directory `0700`), in a Docker volume
that no other service mounts (TC-23). Service and branch keys are unencrypted so that services restart unattended, protected by
`0600` permissions in their own volume (D-08 trade-off). Details and the full lifecycle are in [key-management.md](key-management.md).

## 8. Known limitations (lab)
- Software keys, not an HSM or token (extension X2 not selected). Root "offline" means *no network interface and not running*,
  not an air-gapped machine.
- Dual approval (Phase 7) is enforced by the CA scripts. Someone with administrator rights on the Docker host could still change
  those scripts; preventing that needs an HSM and a separate registration authority (residual risk, see threat-model.md).
- OCSP (X6, D-35): delegated responder certificate OCSP-xx (EKU OCSPSigning, id-pkix-ocsp-nocheck, 90 days, two-person approval like any other certificate); answers valid 4 h; the server certificate's status is stapled by nginx. The certificate profiles carry no OCSP URL in AIA, so a browser that gets no staple does not check by itself.
