# Requirements traceability matrix

> **Status key:** `PLANNED` = not started · `IN PROGRESS` · `BUILT` = implemented, **not yet tested** ·
> `VERIFIED` = implemented **and** a linked test was run by the team with recorded evidence.
> A requirement is never marked `VERIFIED` without an evidence ID (E-xx). Observed results live in `test-plan.md` (A7).
>
> Last updated: 2026-12-05 (Phase 8 drafts written).
>
> **Phase 1 (isolated lab):** `docker-compose.yml`, the images, `nginx/`, `scripts/lab-up.sh`, `scripts/lab-down.sh` and `tests/network/test-isolation.sh` (TC-24) are BUILT.
> TC-24 ran on 2026-12-04 and passed: 43 pass, 0 fail, 0 warn. Phase 1 gate **passed**.
>
> **Phase 2 (PKI):** profiles, ceremony scripts, issuance policy checker, certificate policy and key-management draft are BUILT.
> Pre-ceremony tests passed: TC-26 (30/30), TC-27 (13/13), TC-20 (6/6). Key ceremony run by a student (solo) on 2026-12-05;
> TC-23 (7/7) and TC-25 (6/6) passed. **Phase 2 gate passed**.
>
> **Phase 3 (TLS):** server certificate issued by a student (ISSUING passphrase) on 2026-12-05; HTTPS live on portal, doctor, upload.
> `tests/tls/test-tls.sh` 33 pass, 0 fail (TC-01, 02, 03, 09, 10, 17, 18); TC-24 43/0/0 and TC-20 6/6 rerun. **Phase 3 gate passed**.
>
> **Phase 4 (mTLS uploads):** BR-01, BR-02 and test identity BR-90 issued by a student (ISSUING passphrase) on 2026-12-05.
> `tests/mtls/test-mtls.sh` 15 pass, 0 fail (TC-19, TC-06, TC-07, TC-08, TC-16, TC-04, MT-01..04); TLS 33/0, TC-24 43/0/0, TC-20 6/6, TC-27 15/15 rerun.
> **Phase 4 gate passed**, pending team approval to start Phase 5. Revoked (TC-11) is Phase 5 (CRL checking, D-05 fail-closed).
>
> **Phase 5 (revocation and expiry):** BUILT 2026-12-05: `revoke-cert.sh`, `gen-crl.sh --test-valid-minutes`, `check-expiry.sh` + hourly monitor,
> nginx `ssl_crl` + CRL watcher (D-19), no session resumption (D-20), device re-key. TC-27 22/22; REV-01..05 6/6; regressions pass.
> Student steps done 2026-12-05: TC-12 PASS (4/4), TC-11 PASS (4/4, propagation 8 s), TC-21 PASS (a 4/4, b 3/3, c 3/3);
> BR-02 re-keyed (new serial 64BD8661…8C7E) and uploading again; mTLS regression 15/0. **Phase 5 gate passed**, Phase 6 approved by the team.
>
> **Phase 6 (signed reports):** BUILT 2026-12-05: lab TSA, `report-sign`, `/verify` page, `tsa` profile, D-22–D-25 (team choices).
> Live tests 2026-12-05: TC-13 9/9, TC-14 4/4, TC-21 PDF part 1/1 (B-19). D-11 (b) built for TC-22 (B-20).
> **Phase 6 approved by the team 2026-12-05**, with TC-22 (non-technical tester) still PENDING; it stays open until a tester session is run.
>
> **Phase 7 (AI-driven threat):** BUILT 2026-12-05: two-person approval gate, approver tool and signed registry, hold/release,
> alerts, role-plays, threat-model §AI, D-26–D-28 (team choices). Rehearsal 22/22; live 2026-12-05: setup 3/3, TC-05 / TC-15a 2/2, TC-15b 5/5, TC-15c 3/3, positive + replay 2/2. **Phase 7 approved by the team 2026-12-05.**
> PDF rehearsal 27/27; regressions pass (TC-26 30/30, TC-27 22/22, TLS 33/0, mTLS 15/0, TC-24 43/0/0, TC-20 6/6).
> TC-13, TC-14, TC-21 (PDF part) pass (Phase 6); TC-22 **PENDING** (non-technical tester).
>
> **Phase 8 (analysis and communication):** DRAFTED 2026-12-05: assets, stakeholders, STRIDE + attack trees + risk register,
> standards gaps, A4 trade-offs, legal research draft (to verify), testing authorisation, ethics (Eid), adaptation plan,
> interaction matrix, resources register, report and presentation outlines, demo script, evidence index E-01…E-26.
> Team decisions D-29, D-30; extensions X4, X3, X6 confirmed (D-10), to be built after Phase 8. Awaiting team review.

## 1. Core requirements R1–R18

| ID | Requirement (course spec §4.1) | Done when (course spec) | Artifacts (planned) | Tests | Phase | Status |
|---|---|---|---|---|---|---|
| R1 | System description, architecture and data-flow diagrams (real and lab), asset list | Every trust boundary, key and cert shown; ≥15 assets (A1) | `docs/architecture/*.md`, `docs/asset-inventory.md` | — (documentation) | 0, 8 | DRAFTED 2026-12-05: diagrams + `asset-inventory.md` (21 assets); team to export diagrams for the report |
| R2 | Stakeholders, needs, conflicts | ≥8 groups, ≥3 conflicts with handling (A2) | `docs/stakeholder-register.md` | — | 8 | DRAFTED 2026-12-05: `stakeholder-register.md`, 10 groups, 5 conflicts |
| R3 | Threat model: STRIDE, 2 attack trees, mandatory threats a/b/c plus one more | Each threat has L, I, risk, control (A3) | `docs/threat-model.md` | Every threat links to ≥1 TC | 8 (draft earlier) | DRAFTED 2026-12-05: STRIDE per boundary, 2 attack trees, risk register T-01…T-23, every threat linked to a run test |
| R4 | Offline root + online issuing CA; certificate policy ≤3 pages | Chain validates; branch cert rejected as server cert; choices explained | `pki/profiles/*.cnf`, `pki/scripts/*`, `docs/certificate-policy.md`, `docker-compose.yml` (root-ca, issuing-ca) | TC-01, TC-02, TC-04, TC-05, TC-23, TC-25, TC-26, TC-27 | 2 | BUILT, CA live: TC-23/25/26/27 pass. VERIFIED needs TC-01/02/04 (Phases 3–4) and evidence IDs |
| R5 | TLS: prefer 1.3, 1.2 strong only, no ≤1.1, full chain, HSTS, HTTP→HTTPS, old-PC decision | TLS scan shows nothing below policy; old version and weak suite refused | `nginx/nginx.conf`, `nginx/conf.d/*`, `docs/tls-policy.md` | TC-01, TC-03, TC-09, TC-10, TC-17, TC-18 | 3 | TESTED (all pass 2026-12-05) |
| R6 | Client cert from each branch device for uploads | Missing, untrusted, expired, revoked and wrong-type refused, logged, nothing stored | `nginx/conf.d/20-https.conf`, `services/upload-api/`, `branch-client/`, `scripts/pki/*-client-*.sh` | TC-06, TC-07, TC-08, TC-11, TC-16, TC-19 | 4 | TESTED: TC-06, 07, 08, 11, 16, 19 pass |
| R7 | CRL and/or OCSP; renewal and revocation procedures; expiry warnings; fail-open vs fail-closed decision | Revoked cert rejected within stated time; expiry warning appears; choice justified | `pki/scripts/revoke-cert.sh`, `gen-crl.sh`, `check-expiry.sh`, `monitor.sh`, `nginx/bin/crl-watch.sh`, `docs/renewal-and-revocation.md` | TC-08, TC-11, TC-12, TC-21 | 5 | TESTED 2026-12-05: TC-08, TC-11, TC-12, TC-21 (upload part and PDF "status unknown" part) pass |
| R8 | PDF report signing; doctor verification steps; timestamping considered; per-pathologist vs org cert justified | Genuine verifies; edited fails; revoked signer flagged; non-technical tester can follow steps | `services/pdf-signing/`, `services/tsa/`, `services/portal/app/reportcheck.py`, `docs/doctor-verification-guide.md`, `docs/report-signing.md` | TC-13, TC-14, TC-22 | 6 | TESTED 2026-12-05: TC-13, TC-14 pass on the live lab; TC-22 PENDING |
| R9 | Key lifecycle for every key type | Key table complete; compromise covers revoke, reissue, notify; no private key in repo, chat or AI tool | `docs/key-management.md`, `.gitignore`, `scripts/secret-scan.sh` | TC-20, TC-23, TC-27 | 2, 8 | DRAFTED: key table + compromise playbook (revoke, reissue, notify per key, `key-management.md` §3); TC-20 pass; CA-key backup decision open (team) |
| R10 | Compare with ≥5 standards or guides | ≥3 gaps or conflicts resolved (A5) | `docs/standards-gap-analysis.md` | — | 8 | DRAFTED 2026-12-05: `standards-gap-analysis.md`, 9 standards, 7 gaps (G-1…G-7); clause checklist for students |
| R11 | ≥3 trade-offs | Each has options, choice, reason, remaining risk, linked test (A4) | `docs/design-decisions.md` | Linked per decision (e.g. TC-09, TC-11, TC-21) | 0 (proposals), 8 | DRAFTED 2026-12-05: A4 records D-04, D-05, D-06, D-14 (+ D-16…D-28) with linked passed tests |
| R12 | Tests and 5–8 min recorded demo | ≥13 tests across all categories, with results and evidence (A7) | `docs/test-plan.md`, `tests/**`, `scripts/run-tests.sh`, `docs/demo-script.md`, `evidence/` | All TC | 3–7 | TESTS RUN: all TC pass except TC-22 (PENDING tester); evidence index E-01…E-34; `docs/demo-script.md` written; video not recorded |
| R13 | AI-driven threat: analyze, mitigate, test, look ahead | Attack tree, mitigation, ≥1 test | `docs/threat-model.md` §AI, `docs/approvals.md`, `pki/scripts/request-approval.sh`, `approvals-lib.sh`, `register-approver.sh`, `pki/approver/approver.sh`, `tests/ai-social-engineering/` | TC-05, TC-15 | 7 | TESTED 2026-12-05: live TC-05 and TC-15 (RP-1..3) PASS (E-19…E-26); threat model §5 written |
| R14 | Legal analysis plus testing authorization | All questions answered with named laws and duties; testing authorization included | `docs/legal-analysis-research.md`, `docs/testing-authorization.md` | — | 8 (students verify sources) | RESEARCH DRAFT 2026-12-05 (D-30): `legal-analysis-research.md` with sources, `testing-authorization.md`; **students must verify every law and sign the authorisation** |
| R15 | Ethical analysis | One dilemma, code clauses, named framework, decision | `docs/ethical-analysis.md` | — | 8 | DRAFTED 2026-12-05 (D-29): Eid key compromise, ACM clauses, Markkula six lenses, decision + design changes; team to agree |
| R16 | Report in the 16-section structure | All 16 sections present | `docs/report-outline.md` | — | 8 | OUTLINE 2026-12-05: `report-outline.md` maps all 16 sections to sources; report text to be written by the team |
| R17 | Presentation; every member presents | Non-technical listener understands | `docs/presentation-outline.md` | — | 8 | OUTLINE 2026-12-05: `presentation-outline.md`, 5 parts, viva question map |
| R18 | Adaptation plan plus learning log | ≥3 trigger→change pairs; A9 complete | `docs/adaptation-plan.md`, `docs/learning-log.md` | — | 8 (log: ongoing) | DRAFTED: `adaptation-plan.md` AP-1…AP-10 (all 4 required areas); learning log to be filled by members |

## 2. Extensions X1–X6 (group of 5 → three required for Excellent; D-10)

| ID | Extension | Done when | Proposed approach | Linked to | Status |
|---|---|---|---|---|---|
| X1 | ACME (RFC 8555), short-lived certs | Renews automatically without service interruption | `step-ca` ACME provisioner as an *intermediate under the lab root*, plus an ACME client in the nginx container | R7, D-04 | NOT SELECTED |
| X2 | Issuing-CA key in TPM, smart card or token (software token stand-in allowed) | Key can't be exported; issuance works through the token | SoftHSM2 + OpenSSL PKCS#11 provider; key generated non-extractable | R9 | NOT SELECTED |
| X3 | Post-quantum readiness | Crypto inventory complete; negotiated group shown or limitation explained; FIPS 204/205 plan | OpenSSL 3.5 supports the hybrid group `X25519MLKEM768`; show it in `s_client` if the nginx image's OpenSSL supports it | R18 | **BUILT 2026-12-05 (D-34).** `docs/crypto-inventory.md` (inventory C-01..C-14, migration plan P-1..P-8); hybrid X25519MLKEM768 negotiated live; TC-X3 PASS 16/16 (E-30) |
| X4 | Append-only issuance log + out-of-policy alert | Out-of-policy cert triggers an alert in the demo | Hash-chained JSONL log; policy checker run after every issuance | R13 (shares the approval workflow) | **BUILT 2026-12-05 (D-32).** `issuance-auditor` container, `pki/auditor/auditor.sh`; TC-X4a PASS 15/15, TC-X4b live rogue insider PASS 4/4 (E-27..E-29) |
| X5 | Short-lived SSH certificates for admins | Certificate login works; expired cert rejected | `ssh-keygen -s` user CA; sshd container with `TrustedUserCAKeys` | R9 | NOT SELECTED |
| X6 | OCSP stapling + measurements under link loss | Results for ≥2 network conditions linked to the R7 decision | `openssl ocsp` responder; nginx `ssl_stapling`; `tc netem` or network disconnect | R7, D-05 | **BUILT 2026-12-05 (D-35).** `docs/ocsp-stapling.md`; delegated responder OCSP-01, nginx stapling; 4 conditions measured (normal, responder down with/without cache, recovery); TC-X6 PASS 13/13 (E-31); ISO-02f |

## 2b. Phase 9: one application with accounts and role-based portals (team request 2026-12-05; D-36)

| Part | Scope | Linked | Status |
|---|---|---|---|
| 9a | Accounts (patients self-register; staff by admin CLI), sign-in, sessions, CSRF, lockout, role checks; patient dashboard with own signed reports and in-portal signature/revocation check; hash-chained portal audit log | R8, R12, T-24…T-27 | **BUILT 2026-12-05.** `docs/portal-accounts.md`; TC-28 PASS 29/29 (E-32) |
| 9b | Doctor portal, diagnostic staff portal (release reports; signing stays with the pathologist), branch sign-in on top of mTLS | R6, R8, T-28 | **BUILT 2026-12-05 (D-37).** TC-29 PASS 24/24 (E-33) |
| 9c | One website with everything inside: public About / Branches / Project report (live from docs/) / Evidence, status bar, role consoles, read-only security command center for the security admin (same module as the dashboard), accounts & audit view; full regression | R3, R12, T-29 | **BUILT 2026-12-05 (D-38).** TC-30 PASS 15/15 (E-34); regression TC-24 58/0, TC-28 29/29, TC-29 24/24, TLS 33/0, mTLS 15/0 |

## 3. Planned test set (A7 detail lives in `test-plan.md`; this table is the index)

Course minimum per category (course spec §7) → planned coverage:

| Category (min) | Planned tests |
|---|---|
| Chain and trust (3) | TC-01 valid chain accepted · TC-02 untrusted-CA server cert rejected · TC-03 hostname mismatch rejected |
| Wrong issuance (2) | TC-04 branch cert used as server cert rejected · TC-05 issuance without approval refused or alerted · TC-16 wrong-type cert used for upload rejected |
| Expiry and revocation (3) | TC-08 expired client cert rejected · TC-11 revoked client cert rejected (propagation time measured) · TC-12 expiry warning raised · TC-14 revoked signer flagged · TC-21 revocation-unavailable behavior |
| Downgrade (2) | TC-09 TLS 1.0/1.1 refused · TC-10 weak cipher refused · TC-18 TLS scan shows nothing below policy |
| Report signing (2) | TC-13 genuine verifies / edited fails · TC-22 non-technical verification walk-through |
| AI-driven threat (1) | TC-15 urgent unapproved role-play request blocked and alerted |
| Legitimate use and other | TC-06 missing client cert rejected · TC-07 untrusted client cert rejected · TC-17 HSTS + HTTP→HTTPS · TC-19 valid branch upload accepted and stored · TC-20 no private key or secret in Git · TC-23 root CA has no network and is not running |

**R6 "five tests" mapping:** missing → TC-06, untrusted → TC-07, expired → TC-08, revoked → TC-11, wrong-type → TC-16.

| Lab isolation (gate, not a course category) | TC-24 isolation checks ISO-01 to ISO-11 (Phase 1) |

**Total planned: 24** (course minimum 13). Every test's *Observed* and *Evidence* fields stay **PENDING** until run.

## 4. Requirement → test coverage check

| Must have a test (course spec §7) | Covered by |
|---|---|
| R4 | TC-01, TC-02, TC-04, TC-05, TC-23, TC-25, TC-26, TC-27 |
| R5 | TC-03, TC-09, TC-10, TC-17, TC-18 |
| R6 | TC-06, TC-07, TC-08, TC-11, TC-16, TC-19 |
| R7 | TC-11, TC-12, TC-21 |
| R8 | TC-13, TC-14, TC-22 |
| R9 | TC-20, TC-23 |
| R13 | TC-05, TC-15 |
| Every threat in A3 | Done: T-01…T-23 each link to ≥ 1 run test (`threat-model.md` §4); T-22 only to APR-L1 (insider collusion has no full lab test) |
