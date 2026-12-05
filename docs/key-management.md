# Key management (R9): draft

> Phase 2 draft, 2026-12-04. Rows marked *planned* describe keys that will exist only after the phase named.
> Rule for everyone, including AI tools: **no private key, passphrase or PKCS#12 file is ever committed, pasted, screenshotted or
> shown to an AI tool** (course spec §14). Enforced by `.gitignore` and checked by TC-20 (`scripts/secret-scan.sh`).

## 1. Key inventory

| Key | Algorithm | Generated where / by whom | Stored | Protection at rest | Used by | Lifetime (cert) | Rotation | Status |
|---|---|---|---|---|---|---|---|---|
| Root CA R1 | ECDSA P-384 | `root-ca` container (no network), by a student in a witnessed ceremony | volume `root-ca-state` only | AES-256 PKCS#8, root passphrase (student-held); `0400` | `root-ca` only, during ceremonies | 5 y | New root R2 ≥ 1 y before expiry; cross-distribution of new anchor | Phase 2: scripts ready, ceremony pending |
| Issuing CA 1 | ECDSA P-384 | `issuing-ca` container, by a student | volume `issuing-ca-state` only | AES-256 PKCS#8, separate passphrase; `0400` | `issuing-ca` | 2 y | New issuing CA ≥ 90 d before expiry (overlap allowed: `unique_subject = no`) | Phase 2: scripts ready, ceremony pending |
| nginx TLS server | ECDSA P-256 | inside the `nginx` container (key never leaves) | volume `nginx-tls` | `0600`, unencrypted (unattended restart, D-08) | nginx | 90 d | Renew at ≤ 30 d left (expiry warnings, R7) | *planned, Phase 3* |
| Branch device BR-01 / BR-02 | ECDSA P-256 | inside each branch container | volume `branch-0n-state` | `0600`, unencrypted | upload client | 180 d | Renew at ≤ 30 d left; revoke on loss | *planned, Phase 4* |
| Pathologist PATH-nn | ECDSA P-256 | `pdf-signing-keys` volume, mounted only by the `pdf-signer` tool (D-07) | AES-256 encrypted PKCS#8 PEM, 0600 (D-23) | signing password, typed by the pathologist at every signing | pdf-signer | 1 y | Annual; revoke on compromise (Eid dilemma, D-25) | Phase 6 |
| Lab TSA TSA-01 | ECDSA P-256 | `tsa-state` volume, mounted only by `tsa` | unencrypted, 0600 (service key, answers unattended; D-08 trade-off) | none | tsa | 1 y | Annual; revoke on compromise | Phase 6 |
| Approver keys IT-OFFICER-1, IT-OFFICER-2, LAB-MANAGER (dual approval, D-26) | Ed25519, AES-256 encrypted PKCS#8, the approver's own password | each approver, in their own container (`approver-it1/it2/mgr`, no network) | `approver-it1-key` / `-it2-key` / `-mgr-key` (0600), each mounted only in that container | encrypted file + approver password; public key in the registry signed by the issuing CA (D-28) | `register-approver.sh --remove`; then the key volume is cleared | n/a (no expiry; removed on role change) | On role change or suspected compromise | Phase 7 |
| Rogue / test CA | ECDSA P-256 | `tester` container | volume `tester-state` | none needed (deliberately untrusted) | negative tests | short | Per test | *planned, Phase 3–4* |
| Throwaway rehearsal keys | ECDSA | disposable container on tmpfs (TC-26, TC-27) | **never persisted** | n/a: destroyed when the container exits | tests only | n/a | Each run | Phase 2: in use |

## 2. Lifecycle controls

| Stage | Control |
|---|---|
| Generation | On the device that uses the key. CA keys only in a witnessed ceremony. OpenSSL's CSPRNG. Curves fixed by policy (D-03) |
| Distribution | **Private keys never move.** Only CSRs and certificates cross containers. The root trust anchor is verified against the written fingerprint (`install-trust-anchor.sh`) |
| Storage | Docker named volumes on the Linux filesystem (not the Windows project folder). Each key's volume is mounted only by its owner service (TC-23 checks the root) |
| Use | CA keys need the passphrase **at every use**, typed by a person. No script stores, accepts or echoes it |
| Backup | Lab decision pending (**team**): a volume backup is itself a key copy and must be protected like the key. Recommended: no backup for the lab, documented |
| Rotation / renewal | See the lifetime column. `check-expiry.sh` warns ahead of time (hourly, in the issuing-CA container). Renewal = **re-key**: a new key on the device (`request-client-cert.sh --rekey`), the old key moved unread to `retired/` and deleted at end-of-semester destruction ([renewal-and-revocation.md](renewal-and-revocation.md)) |
| Compromise | Revoke the certificate and publish the CRL immediately (`revoke-cert.sh`), reissue with a **new** key, notify affected parties, and log the event. Root compromise means replacing the trust anchor everywhere |
| Destruction | End of semester, **only on explicit team instruction** (course spec): delete CA volumes, remove the lab root from every container, and state it in the report |

## 3. Compromise playbook: revoke, reissue, notify (per key type)

First step for every key: **contain within minutes** with a hold if the key is a leaf (one approver, D-27), and
start an incident record (time, who reported, what is known). Evidence is kept, not cleaned up
(`legal-analysis-research.md` §2).

| Key | Revoke | Reissue | Notify | Test |
|---|---|---|---|---|
| Root CA R1 (A-01) | Cannot be revoked by anyone above it: **remove the root from every trust store** (lab containers, guide) and stop all issuance | New root ceremony, new issuing CA, re-issue **every** certificate, new pinned fingerprint (`LAB_ROOT_SHA256`) | All staff, doctors, employers (verify page shows the new root); data-protection authority if personal data is at risk | TC-23, TC-25 |
| Issuing CA 1 (A-02, A-03) | Root ceremony revokes the issuing-CA certificate (root CRL) | New issuing CA from the root; re-issue all leaves; old leaves stop at once (chain broken) | As for the root, plus each certificate holder | TC-27, TC-25 |
| Web server key (A-04) | `request-approval.sh revoke --cn <server> --reason keyCompromise`, two approvers, `revoke-cert.sh` | New key inside nginx, new certificate (`request-server-cert.sh`) | IT officers; patients only if interception is suspected | TC-11, TC-20 |
| Branch device key (A-05) | Hold at once (one approver); then revoke `keyCompromise` (two) | Re-key on the device (`request-client-cert.sh --rekey`), new certificate; old key moved unread to `retired/` | Branch manager; check uploads received since the suspected time | TC-11, TC-15b, B-17 |
| Pathologist key (A-06) | Hold at once; revoke `keyCompromise` when misuse cannot be ruled out (ethics decision §6) | New encrypted key and certificate; genuine recent reports re-signed by an on-duty pathologist | **Targeted notice** to doctors and employers who received that pathologist's reports in the exposure window (template below) | TC-14, PDF-R15 |
| TSA key (A-07) | Revoke `keyCompromise` | New TSA key and certificate (`request-tsa-cert.sh`) | Reports timestamped after the suspected time are re-timestamped | TC-13 |
| Approver key (A-08) | `register-approver.sh --remove <ROLE>` (ISSUING passphrase); any open approvals by that key stop counting | Holder makes a new key (`keygen`) and is re-registered | Other approvers (CA NOTICE) | APR-11, TC-15 |
| CA passphrase (A-03) | Treat as a key compromise of that CA if the key file may also be exposed; otherwise change the passphrase in a ceremony | Re-encrypt the key with a new passphrase (ceremony) | Ceremony record | TC-27 |

**Notification template (doctors and employers, pathologist key):**
"Dhrubotara Diagnostics: please re-check reports signed by Dr <name> between <date> and <date>. Upload the PDF at
`https://doctor.dhrubotara.test/verify`. If it does not show GREEN, ask us for a freshly signed copy. We have no
reason to think your report was changed; this is a precaution." No patient names or results go in the notice.

**Backups (proposed in Phase 8, team to confirm):** no backup of **leaf** keys (server, branch, pathologist, TSA, approver): losing one
means a new key and certificate, never restoring the old key; backups on removable media are forbidden
(ethics decision §8). Backup of the **CA keys** remains a team decision (open item below).

## 4. Open items
- Team: choose passphrase custody (who holds which passphrase and the backup method), then record it in the ceremony record.
- Phase 5 (built): CRL `nextUpdate` monitoring, so that a forgotten re-sign is warned about 12 h ahead (D-14).
- Retired device keys (`<device>/retired/`) are kept unread until the end-of-semester destruction step.
