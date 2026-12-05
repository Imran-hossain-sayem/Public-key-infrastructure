# Signed PDF reports: operator runbook (R8, Phase 6)

Decisions: D-07 one certificate per pathologist · D-22 lab TSA · D-23 encrypted PEM key, password typed at each
signing · D-24 doctors check at a verify page · D-25 revoked-signer rule depends on the reason.
Doctors use [doctor-verification-guide.md](doctor-verification-guide.md).

> **From Phase 7 (R13):** every issue, revoke, hold and release needs an approved request first. The `issue-cert.sh` /
> `revoke-cert.sh` commands in this document now take only `--approval REQ-...`; see [approvals.md](approvals.md).

## Components

| Part | Where | What it holds |
|---|---|---|
| `pdf-signer` (tool, profile `signing`, never running on its own) | ho-net | `report-sign`; volume `pdf-signing-keys` (encrypted PATH-nn keys, 0600) and `reports` |
| `tsa` (RFC 3161 server, port 8318) | ho-net only | volume `tsa-state`: TSA service key (0600, unencrypted: answers unattended), certificate TSA-01 |
| `portal-app` | ho-net, through nginx | `/reports/R-nnnn.pdf` downloads, `/verify` page; reads CRLs and CA certificates read-only; root pinned by fingerprint |

What a signed report contains: a PAdES signature (pyHanko 0.38) with a visible stamp, an RFC 3161 timestamp from
TSA-01, and the CA certificates + CRLs valid at signing time (long-term validation data).

## Who runs what

Commands marked **(student)** need a password and are typed by a student in **PowerShell** in the project folder.
**ISSUING** = the Issuing CA 1 passphrase. **SIGNING** = the pathologist's own password, chosen at `keygen`
(≥ 12 characters; each pathologist has their own, and nobody else needs to know it). Everything else runs in Git Bash.

### One-time setup

1. `bash scripts/pki/request-tsa-cert.sh` *(done 2026-12-05)*
2. (student, ISSUING) `docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --profile tsa --csr /ca/issuing/requests/TSA-01.csr.pem --cn TSA-01`
3. `bash scripts/pki/deploy-tsa-cert.sh`
4. For each of PATH-01, PATH-02, PATH-03:
   - (student, choose a SIGNING password) `docker compose run --rm pdf-signer report-sign keygen PATH-01`
   - `bash scripts/pki/request-signing-cert.sh PATH-01` (check that the SHA-256 matches what keygen printed)
   - (student, ISSUING) `docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --profile doc-signing --csr /ca/issuing/requests/PATH-01.csr.pem --cn PATH-01`
   - `bash scripts/pki/deploy-signing-cert.sh PATH-01`

### Signing a report (the pathologist's approval)

(student, SIGNING) `docker compose run --rm pdf-signer report-sign sign --signer PATH-01 --report R-0001`

The tool refuses to sign if the pathologist's certificate is revoked or expired, if a CRL is stale, or after 3 wrong
passwords. A signed report is never overwritten.

### Phase 6 tests, in order

1. Sign R-0001 as PATH-01, R-0002 as PATH-02, R-0003 as PATH-03 (three SIGNING passwords).
2. `bash tests/pdf/test-pdf.sh before`
3. (student, ISSUING ×2 each) `docker compose exec issuing-ca bash /pki/scripts/revoke-cert.sh --cn PATH-02 --reason keyCompromise`
   and `... --cn PATH-03 --reason affiliationChanged`
4. `bash tests/pdf/test-pdf.sh revoked`
5. (student, ISSUING) `docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh --test-valid-minutes 3`; after 3 minutes
   `bash tests/pdf/test-pdf.sh stale`; then (student, ISSUING) `docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh`
   (uploads stop for those minutes too, D-21)

## The Eid dilemma (course scenario: key compromise on the eve of Eid) and D-25

If a pathologist's key may have been copied, revoke it with `keyCompromise` at once. From that moment **every**
report with that signature shows RED, including older ones, because a thief could have signed at any time and a
timestamp cannot prove who held the key. Genuine reports by that pathologist must then be re-signed by another
pathologist after re-checking. When a pathologist simply leaves or is replaced (`affiliationChanged`,
`superseded`), reports timestamped before the revocation stay GREEN, so routine staff changes cause no alarm.
Whether doctors and employers are told to re-check recent reports is a team decision for the report.

## Limits (lab)
- Keys are software files, not tokens or HSMs (extension X2 not selected).
- The verify page uses the lab's current CRLs; there is no OCSP (extension X6).
- PAdES level B-LT (no archive timestamp, B-LTA): reports must be re-timestamped before the TSA certificate
  expires to stay checkable for many years. Not needed within the lab's time frame.
