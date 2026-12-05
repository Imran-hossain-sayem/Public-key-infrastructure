# Adaptation plan (R18)

Each row: a **trigger** that the team (or Dhrubotara's IT officers) can observe, and the **concrete design change** it
sets off. The four areas required by the course (post-quantum migration, shorter certificate lifetimes, AI
impersonation, legal change) each have at least one row; 10 rows in total (course minimum 3).

| # | Area | Trigger (what we watch) | Concrete change | Where in the design | First step today |
|---|---|---|---|---|---|
| AP-1 | Post-quantum: key exchange | Browsers and OpenSSL ship hybrid ML-KEM by default (already true for OpenSSL 3.5) | Keep `X25519MLKEM768` first in `ssl_ecdh_curve`; measure that patients' phones negotiate it | `nginx/conf.d/00-tls-policy.conf` (already lists it) | Extension X3: show the negotiated group in `openssl s_client` |
| AP-2 | Post-quantum: signatures | NIST FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) supported by OpenSSL **and** by PDF readers and browsers, or a regulator / the CCA sets a migration date | New root and issuing CA with ML-DSA (or a hybrid chain) issued in parallel; re-issue leaves; approvals move from Ed25519 to ML-DSA | `pki/profiles/*.cnf`, ceremony runbook, `approvals-lib.sh` | X3: crypto inventory (every algorithm, key and where it is used) |
| AP-3 | Post-quantum: long-lived signatures | Reports must stay verifiable for many years (visa and job records) while "harvest now, forge later" becomes credible | Re-timestamp archived reports with a stronger algorithm before the old one weakens (archive timestamps) | `report-sign`, TSA | Record report retention period (legal analysis §3) |
| AP-4 | Shorter lifetimes | CA/Browser Forum maximum validity reaches 100 days (planned 2027) and 47 days (2029) for the public portal certificate | Automate renewal with ACME (extension X1) for public server certificates; keep two-person approval for **new** names only | `issue-cert.sh` gate, `docs/approvals.md` | Expiry warnings already at 30 days (TC-12) |
| AP-5 | Shorter lifetimes (internal) | Renewal workload exceeds ~1 hour a week, or a certificate expires despite warnings | Shorten branch certificates to 30–90 days with automatic re-key on the device; CRL becomes less important | `request-client-cert.sh --rekey` | Count renewals per month in the CA log |
| AP-6 | AI impersonation | Real-time voice / video deepfakes reported in Bangladesh, or a second "MD" call | Voice or video is never accepted as identity; approvals only by signature with a personal hardware key (X2); a code word per approver for urgent calls | `docs/approvals.md`, approver keys | Call-back rule and two approvals (TC-05, TC-15) |
| AP-7 | AI agents request certificates | An AI agent or automation tool (e.g. ACME client) asks for certificates | Agent gets its own narrow identity (fixed names, one profile, daily limit), short-lived certificates, anomaly alerts; new names still need two humans; an agent's approval counts as at most one | `request-approval.sh`, X4 issuance log | X4: append-only issuance log with out-of-policy alert |
| AP-8 | Legal change | The Personal Data Protection Act 2026 regulations set a breach-notification deadline or log-retention period | Add the deadline to the compromise playbook; set log rotation to the legal period | `key-management.md` §3, log configuration | Legal checklist (`legal-analysis-research.md` §9) |
| AP-9 | Legal change (signatures) | Employers, embassies or courts ask for signatures with legal effect, or the CCA changes rules for private CAs | Pathologist certificates from a CCA-licensed CA; keep the private CA for TLS and mTLS | `certificate-policy.md`, D-07 | Gap G-5 recorded |
| AP-10 | Threat change: revocation | The 48 h CRL proves too slow, or OCSP stapling becomes required by clients | Add OCSP with stapling and shorter CRLs; measure under link loss | extension X6, D-05 | X6 planned |

## Review rhythm

The LAB-MANAGER role reviews this table every six months (same rhythm as the root CRL ceremony, D-13) and after any
incident. A row moves to "done" only when the change is built and a test shows it (`test-plan.md`).
