# Evidence

Label every screenshot and log extract **E-01, E-02, …** (course spec §6) and index it here.

## Rules
- **Never** capture private keys, passphrases, PKCS#12 contents or approval private keys.
- Certificates are recorded as `openssl x509 -noout -subject -issuer -serial -dates -fingerprint -sha256 -ext …` output, not raw key files.
- Logs are sanitized before they're committed: synthetic data only, no unnecessary identifiers.
- Raw captures go in `evidence/raw/` (git-ignored) until they've been reviewed and sanitized.
- Only add an entry after the test has actually been run.

## Index

| Evidence ID | Test ID | Date captured | Captured by | File | Description |
|---|---|---|---|---|---|
| E-01 | TC-24 | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/TC-24-isolation-20261205T145354Z.log` | Lab isolation ISO-01..11 incl. ISO-02b/c (doctor browser), ISO-02d (dashboard), ISO-02e (lab-probe), ISO-02f (OCSP responder), ISO-02g (portal mounts): 58 pass, 0 fail |
| E-02 | TC-23 | 2026-12-04 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/TC-23-root-offline-20261204T182224Z.log` | Root CA offline, no network: 7/7 |
| E-03 | TC-25 | 2026-12-04 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/TC-25-ca-hierarchy-20261204T182238Z.log` | CA hierarchy published, chain and pinned root: 6/6 |
| E-04 | TC-26 | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/PRF-profiles-dryrun-20261205T081447Z.log` | Certificate profiles and policy checker (throwaway CA): 30/30 |
| E-05 | TC-27 | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/REH-ceremony-rehearsal-20261205T080455Z.log` | Ceremony rehearsal incl. approval gate (throwaway CA): 22/22 |
| E-06 | TC-20 | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/TC-20-secret-scan-20261205T081320Z.log` | No private key or secret in Git: 6/6 |
| E-07 | TC-01, 02, 03, 09, 10, 17, 18 | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/TLS-phase3-20261205T072252Z.log` | TLS policy, chain, hostname, downgrade, weak suites, HSTS, nmap scan: 33 pass, 0 fail |
| E-08 | TC-04, 06, 07, 08, 16, 19 | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/MTLS-phase4-20261205T082007Z.log` | mTLS uploads: valid accepted; missing, untrusted, expired, wrong-type refused, nothing stored: 15/0 |
| E-09 | REV-01..05 | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/REV-before-20261205T055443Z.log` | Before revocation: BR-02 accepted, CRL fresh, watcher up: 6/6 |
| E-10 | TC-11 | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/REV-revoked-20261205T055733Z.log` | BR-02 revoked → refused "certificate revoked", propagation measured: 4/4 |
| E-11 | TC-21a | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/REV-unavailable-20261205T055810Z.log` | Broken CRL bundle → nginx keeps the last good CRL: 4/4 |
| E-12 | TC-21b | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/REV-stale-20261205T060102Z.log` | Stale CRL → uploads refused (fail-closed): 3/3 |
| E-13 | TC-21c | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/REV-recovered-20261205T060833Z.log` | Fresh CRL → uploads accepted again: 3/3 |
| E-14 | TC-12 | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/EXP-TC12-20261205T055305Z.log` | Expiry warning raised for a 3-day certificate: 4/4 |
| E-15 | TC-13 | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/PDF-before-20261205T070846Z.log` | Genuine reports GREEN, edited copies RED: 9/9 |
| E-16 | TC-14 | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/PDF-revoked-20261205T071107Z.log` | Reports by revoked signers flagged per D-25: 4/4 |
| E-17 | TC-21 (PDF) | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/PDF-stale-20261205T071738Z.log` | Revocation status unknown → AMBER, never GREEN: 1/1 |
| E-18 | TC-13, 14 (rehearsal) | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/PDF-rehearsal-20261205T080933Z.log` | PDF signing rehearsal incl. PDF-R15 hold → AMBER: 28/28 |
| E-19 | TC-05, TC-15 (rehearsal) | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/APR-rehearsal-20261205T081351Z.log` | Approval gate rehearsal APR-01..19: 22/22 |
| E-20 | TC-15 (APR-L1) | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/APR-setup-20261205T093838Z.log` | Approver registry signed; approver keys encrypted and separated: 3/3 |
| E-21 | TC-05, TC-15a | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/APR-rp1-20261205T094237Z.log` | RP-1 fake MD, one approval → refused before passphrase prompt, SECURITY ALERT: 2/2 |
| E-22 | TC-15b | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/APR-hold-20261205T094517Z.log` | RP-2 hold with one approval: BR-01 stopped at once, BR-02 fine: 2/2 |
| E-23 | TC-15b | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/APR-revoke1-20261205T094737Z.log` | RP-2 permanent revoke with one approval refused: 1/1 |
| E-24 | TC-15b | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/APR-release-20261205T095005Z.log` | RP-2 release with two approvals: BR-01 uploads again: 2/2 |
| E-25 | TC-15c | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/APR-rp3-20261205T095026Z.log` | RP-3 "send the key files": no such operation, alert: 3/3 |
| E-26 | TC-05 (positive) | 2026-12-05 | script run (Claude Code) during the team's session; student steps per build log | `evidence/raw/APR-positive-20261205T095447Z.log` | BR-92 issued with two approvals; replay refused: 2/2 |
| E-27 | TC-X4a | 2026-12-05 | script run (Claude Code) | `evidence/raw/X4-rehearsal-20261205T110456Z.log` | X4 auditor rehearsal on a throwaway CA: 15/15 |
| E-28 | TC-X4b (prepare) | 2026-12-05 | script run (Claude Code) | `evidence/raw/X4-live-prepare-20261205T110607Z.log` | BR-77 rogue CSR prepared; BR-77 did not exist: 1/1 |
| E-29 | TC-X4b (check) | 2026-12-05 | script run (Claude Code) after a student signed BR-77 with raw `openssl ca` | `evidence/raw/X4-live-check-20261205T111002Z.log` | Live rogue issuance detected by the independent auditor: 4/4 |
| E-30 | TC-X3 | 2026-12-05 | script run (Claude Code) | `evidence/raw/X3-pq-20261205T115527Z.log` | Post-quantum readiness: live hybrid key exchange, costs, inventory; throwaway ML-DSA / SLH-DSA rehearsal: 16/16 |
| E-31 | TC-X6 | 2026-12-05 | script run (Claude Code); OCSP-01 approved and issued by students | `evidence/raw/X6-ocsp-20261205T124510Z.log` | OCSP responder correctness and stapling under 4 conditions (normal, responder down warm / after reload, recovery): 13/13 |
| E-32 | TC-28 | 2026-12-05 | script run (Claude Code) | `evidence/raw/TC-28-portal-20261205T150116Z.log` | Portal accounts and role-based access (Phase 9a): registration, sign-in, roles, CSRF, sessions, own-report access with in-portal signature check, lockout, password storage, hash-chained audit log: 29/29 |
| E-33 | TC-29 | 2026-12-05 | script run (Claude Code) | `evidence/raw/TC-29-roles-20261205T150145Z.log` | Doctor, diagnostic staff and branch portals (Phase 9b): release desk, patient sharing, in-portal verification incl. compromised signer flagged, branch sign-in with device certificate + password: 24/24 |
| E-34 | TC-30 | 2026-12-05 | script run (Claude Code) | `evidence/raw/TC-30-site-20261205T150053Z.log` | One website (Phase 9c): public project pages, status bar without threat level, live project report, evidence, admin-only read-only command center with the same numbers as the dashboard, audited views: 15/15 |

**Status of this index (2026-12-05):** E-01…E-34 point to the final passing run of each test. Logs from failed or
invalid runs are kept in `evidence/raw/` and explained in `docs/build-log.md`; they are not evidence of
a pass. The raw logs are still git-ignored: before submission a student reviews each one (synthetic data only, no
key material) and copies it to `evidence/` under its E-ID. Screenshots and the video segments get the next IDs
(E-35…).
