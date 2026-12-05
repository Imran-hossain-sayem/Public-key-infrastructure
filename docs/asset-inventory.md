# Asset inventory (R1, Template A1)

Keys, certificates and revocation data count as assets (course spec R1). **Location** gives the real deployment first,
then the lab copy in *italics*. Sensitivity is Confidentiality / Integrity / Availability (H = high, M = medium, L = low).
Owners are **roles**, not people; the team fills in who holds each role (see `docs/approvals.md`).
Diagrams: [scenario-architecture.md](architecture/scenario-architecture.md) (real system, TB-1…TB-6),
[lab-architecture.md](architecture/lab-architecture.md) and [data-flow.md](architecture/data-flow.md) (lab, TB-L1…TB-L5).

## Keys and secrets

| ID | Asset | Type | Location (real · *lab*) | Owner | C / I / A | Protection |
|---|---|---|---|---|---|---|
| A-01 | Root CA private key (R1, ECDSA P-384) | Key | Air-gapped PC, normally off · *volume `root-ca-state`, container `root-ca` with no network, not running* | LAB-MANAGER (ceremony) | H / H / L | AES-256 encrypted, root passphrase typed only in a witnessed ceremony; never on a network (TC-23) |
| A-02 | Issuing CA 1 private key (ECDSA P-384) | Key | CA server in the CA zone · *volume `issuing-ca-state`, container `issuing-ca` with no listening port* | IT-OFFICER-1 (operator) | H / H / M | AES-256 encrypted, ISSUING passphrase at every use; two signed approvals before any issue or revoke (D-09, D-26); name constraints `dhrubotara.test`, `pathlen:0` (D-15) |
| A-03 | CA passphrases (root, issuing) | Secret | Memorised / sealed envelope (team decision) · *students only; never in a file, chat or AI tool* | Key holders | H / H / M | Typed interactively; scripts never store or echo them (CLAUDE.md, TC-20) |
| A-04 | Web server TLS private key (ECDSA P-256) | Key | Reverse proxy · *volume `nginx-tls`, mounted only in `nginx`* | IT-OFFICER-2 | H / H / H | Generated inside nginx, never moves; `0600`; 90-day certificate (D-04); replaces the key on the shared drive |
| A-05 | Branch device private keys BR-01..BR-03 | Key | Each branch upload PC · *volumes `branch-01-state`, `branch-02-state`* | Branch manager + IT | M / H / H | Generated on the device, never copied; revoked or held on loss (TC-11, TC-15b) |
| A-06 | Pathologist signing keys PATH-01..PATH-12 | Key | Signing workstation / token · *volume `pdf-signing-keys`, used only by `pdf-signer`* | Each pathologist | H / H / M | AES-256 encrypted, password typed by the pathologist at every signing (D-23); one key per pathologist (D-07) |
| A-07 | Timestamp authority key TSA-01 | Key | TSA server · *volume `tsa-state`, mounted only in `tsa`* | IT-OFFICER-2 | H / H / M | Unattended service key, `0600`, ho-net only; certificate limited to `timeStamping` (D-22) |
| A-08 | Approver keys IT-OFFICER-1, IT-OFFICER-2, LAB-MANAGER (Ed25519) | Key | Each approver's own device · *volumes `approver-*-key`, containers with no network* | Each approver | H / H / M | Encrypted with the approver's own password; one key per volume; registered in the signed registry (D-28) |

## Certificates, trust data and revocation data

| ID | Asset | Type | Location (real · *lab*) | Owner | C / I / A | Protection |
|---|---|---|---|---|---|---|
| A-09 | Root CA certificate (trust anchor) and its SHA-256 fingerprint | Certificate | Lab PCs' trust stores, doctors' guide · *`/ca/public`, pinned as `LAB_ROOT_SHA256` in compose* | LAB-MANAGER | L / H / H | Installed only after the fingerprint matches the ceremony record (`install-trust-anchor.sh`, TC-25); public |
| A-10 | Issuing CA certificate and chain | Certificate | CA web page · *`http://ca.dhrubotara.test/certs/`* | IT-OFFICER-1 | L / H / H | Signed by the root; `pathlen:0`, name constraints |
| A-11 | Leaf certificates: server (3 names), branch BR-xx, PATH-xx, TSA-01 | Certificate | Where each key is · *issued/ in the CA volume; deployed next to each key* | Operator | L / H / H | Profile limits key usage and EKU (TC-04, TC-16, TC-26); 90 d / 180 d / 1 y validity |
| A-12 | CRLs (issuing CA 48 h, root 180 d) | Revocation data | CA web page and every relying service · *`/ca/public/crl/`; nginx `ssl_crl`; verify page* | Operator | L / H / **H** | Signed; nginx refuses uploads on a stale CRL (fail-closed, D-05, TC-21); re-signed at least every 48 h (D-14) |
| A-13 | CA database (`index.txt`, serial, issuance and alert logs) | Record | CA server · *`issuing-ca-state`* | Operator | M / H / M | Only the CA container writes it; every operation logged with its approval id (TC-05) |
| A-14 | Approver registry and approval records | Record | CA server · *`/ca/issuing/approvers` (signed), volume `approvals`* | LAB-MANAGER | L / H / M | Registry signed with the issuing-CA key; approvals signed, one-time, 24 h expiry (TC-05, TC-15) |

## Data and services

| ID | Asset | Type | Location (real · *lab*) | Owner | C / I / A | Protection |
|---|---|---|---|---|---|---|
| A-15 | Patient test results (health data) | Data | Laboratory system · *synthetic records only* | Lab manager (data controller role) | **H / H / H** | Only reachable on the internal network (TB-4 / ho-net); never in the lab with real data |
| A-16 | Signed PDF reports | Data | Patient and doctor portals, forwarded by e-mail or messaging apps · *volume `reports`* | Pathologist who signed | H / H / H | PAdES signature + RFC 3161 timestamp; verify page GREEN / RED / AMBER (TC-13, TC-14) |
| A-17 | Branch uploads (sample registrations, scanned forms) | Data | Branch PCs → upload service · *volume of `upload-app`* | Branch manager | H / H / H | mTLS per device, stored only after a valid certificate (TC-06..08, TC-11, TC-16, TC-19) |
| A-18 | Patient identifiers: phone numbers, NID numbers of corporate clients | Data | Patient portal database · *not present in the lab* | Data controller | H / H / M | Not used by the PKI; logs keep certificate identities, not patient identifiers (DF-12) |
| A-19 | Security logs (nginx access/error, CRL reloads, CA events, `alerts.jsonl`) | Record | Log server · *container logs and CA volume* | IT officers | M / H / M | Append-only files, no keys or passphrases (TC-20); kept as evidence (course spec §6) |
| A-20 | Patient portal, doctor portal and verify page (service availability) | Service | Reverse proxy + apps · *`portal/doctor/upload.dhrubotara.test` behind nginx* | IT-OFFICER-2 | L / H / **H** | TLS 1.3 / 1.2-strong, HSTS (TC-01..03, TC-09, TC-10, TC-17, TC-18); expiry warnings prevent a repeat of the 2025 outage (TC-12) |
| A-21 | Certificate policy, profiles and CA scripts | Configuration | Version control · *Git repo (`pki/`, `docs/`)* | LAB-MANAGER | L / H / M | Reviewed changes only; `policy-check.sh` enforces names and profiles before signing (TC-26) |
| A-22 | Portal accounts (patients and staff: names, e-mail, phone, password hashes, sessions, report access) and the portal security audit log (Phase 9a) | Data | Portal database · *volume `portal-data`, mounted only in `portal-app`; `/var/log/dhrubotara/portal-audit.jsonl`* | IT-OFFICER-2 | H / H / M | scrypt password hashes, session tokens stored only as hashes, file mode 0600, no national ID collected; hash-chained audit log (TC-28) |

**Count:** 21 assets (course minimum 15), including 8 keys and secrets, 6 certificate / trust / revocation assets.

## Real system vs lab copy

The lab copy keeps every key and certificate role of the real design but uses `.test` names, synthetic data and Docker
containers instead of PCs. Differences to state in the report: the root sits in a container with no network instead
of an air-gapped PC; pathologist and approver keys are in volumes instead of personal tokens or smart cards (a
hardware token is extension X2, not selected); one host runs everything, so a host administrator could reach every
volume (residual risk R-15 in the risk register).
