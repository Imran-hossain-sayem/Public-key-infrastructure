# Dhrubotara Diagnostics: PKI and Secure Communication — project overview

*CSE487 Mini Project, Track 2 (PKI and Secure Communication). Dhrubotara Diagnostics Ltd. is a fictional company,
every report and patient is synthetic, and everything runs in an isolated Docker lab that uses `.test` names only.*

This document summarises **what we built, why, and how**, as a starting point for the project report. Each section
names the repository documents that hold the full detail. Status words follow the traceability matrix: **TESTED**
means a test was run and its evidence recorded; **PENDING** means it was not run yet.

---

## 1. The problem

Dhrubotara Diagnostics has a head office in Dhaka and three sample-collection branches. It needs to:

- run a **patient and doctor portal** over the Internet that cannot be impersonated or intercepted;
- accept **uploads from branch PCs** only from the lab's own devices, never from a stolen password or a rogue machine;
- issue **medical reports** that a doctor or employer can check are genuine and unchanged, even when the report is
  forwarded by e-mail or WhatsApp;
- **withdraw trust quickly** when a device is stolen or a pathologist's key is compromised;
- resist **AI-driven social engineering**, such as a cloned voice of the managing director urgently demanding a
  certificate or a revocation.

Our answer is a private **public-key infrastructure (PKI)** and the services built on it.

## 2. What we built

| Part | What it does | Main documents |
|---|---|---|
| Two-tier CA | Offline root CA and online issuing CA with a written certificate policy | `certificate-policy.md`, `key-management.md` |
| HTTPS portals | TLS 1.3 (1.2 strong only), HSTS, HTTP→HTTPS redirect | `tls-policy.md` |
| Branch uploads with mTLS | Each branch PC proves itself with its own device certificate | `architecture/data-flow.md` |
| Revocation and expiry | CRL, revocation scripts, expiry warnings, fail-closed on a stale CRL | `renewal-and-revocation.md` |
| Signed reports | Per-pathologist PDF signatures, trusted timestamps, a verify page for non-experts | `report-signing.md`, `doctor-verification-guide.md` |
| AI-threat controls | Two-person approval of every CA operation, emergency hold, alerts | `approvals.md`, `threat-model.md` §5 |
| Extensions X3, X4, X6 | Post-quantum readiness, append-only issuance log, OCSP stapling | `crypto-inventory.md`, `ocsp-stapling.md` |
| One website (Phase 9) | Public site, accounts and role-based portals, read-only security console | `portal-accounts.md` |

## 3. Lab architecture

Everything runs on one Windows PC in **Docker Desktop**, in separate containers on separate internal networks
(details: `architecture/lab-architecture.md`).

```
                 ┌──────────── offline (no network interface) ────────────┐
                 │ root-ca   runs only during a key ceremony, then stops  │
                 └──────────────┬─────────────────────────────────────────┘
                                │ "removable media" volume: public CSR / certificate only
  ho-net (head office, internal)│
  ┌─────────────────────────────▼───────────────────────────────────────────────┐
  │ issuing-ca · portal-app · upload-app · pdf-signer · tsa · ocsp-responder     │
  │ issuance-auditor                                                            │
  └──────────────────────────────┬──────────────────────────────────────────────┘
                                 │
                          nginx reverse proxy (TLS, mTLS, CRL, OCSP stapling)
                                 │
  wan-net (simulated branch WAN) │
  ┌──────────────────────────────▼──────────────────────────────────────────────┐
  │ branch-01 · branch-02 (device certificates) · tester (attacker / test box)  │
  └─────────────────────────────────────────────────────────────────────────────┘
```

- **The root CA is truly offline.** Its container has no network interface. It is started only for a ceremony,
  and public material moves through a dedicated volume that plays the role of a USB stick.
- **Networks are internal.** The lab cannot reach the Internet, and the Internet cannot reach the lab.
  TC-24 checks this (58 checks pass).
- **Viewing the website.** A doctor's browser runs inside the lab and is viewed through a loopback-only relay
  (127.0.0.1:6080). Optionally (D-39), a TCP pass-through on 127.0.0.1:443/80 lets a team member's own Chrome open
  `https://portal.dhrubotara.test`. TLS still runs end to end to nginx; the student installs only the **public** root
  certificate (`host-browser.md`).

## 4. How the PKI works

### 4.1 CA hierarchy (`certificate-policy.md`)

| CA | Key | Validity | Where it lives |
|---|---|---|---|
| Dhrubotara Lab Root CA R1 | ECDSA P-384, AES-256 encrypted, passphrase typed by a student | 5 years | Offline container, used only in ceremonies |
| Dhrubotara Lab Issuing CA 1 | ECDSA P-384, AES-256 encrypted, separate passphrase | 2 years | Head-office network, no listening service |

The issuing CA is **name-constrained** to `dhrubotara.test`, so it cannot issue a valid certificate for any other
domain. **Key ceremonies** (root and issuing CA) were run by a student in their own terminal. Passphrases were never
typed into an AI tool or stored in the repository (TC-20 secret scan, TC-23, TC-27).

### 4.2 Certificate profiles

| Profile | Used for | Purpose (EKU) | Max validity |
|---|---|---|---|
| `server` | portal, doctor, upload sites | serverAuth | 90 days |
| `branch-client` | branch PCs BR-01, BR-02 | clientAuth | 180 days |
| `doc-signing` | one per pathologist (PATH-01…) | documentSigning (RFC 9336) | 365 days |
| `tsa` | lab timestamp authority TSA-01 | timeStamping (RFC 3161) | 365 days |

Each certificate can do only its own job. A branch certificate used as a server certificate is refused (TC-04), and
a server or signing certificate used for an upload is refused (TC-16).

### 4.3 Secure web traffic (TLS, `tls-policy.md`)

- **Protocols:** TLS 1.3 preferred; TLS 1.2 only with forward-secret AEAD suites; TLS 1.0/1.1 and weak ciphers
  refused (TC-09, TC-10, TC-18).
- **Certificate checks:** the full chain is sent, a wrong hostname is refused, and an untrusted CA is refused
  (TC-01…TC-03).
- **No downgrade to HTTP:** HSTS for one year and HTTP→HTTPS redirects (TC-17).
- **Security headers:** `nosniff`, `X-Frame-Options: DENY`, a strict Content-Security-Policy and
  `Referrer-Policy: same-origin`.

### 4.4 Branch uploads with mutual TLS

A branch PC connects to `upload.dhrubotara.test` and must present its **device certificate**. nginx refuses a missing,
untrusted, expired, revoked or wrong-type certificate **before any data is read** (TC-06, 07, 08, 11, 16). The
upload service also checks that the data belongs to the branch named in the certificate. A valid upload is stored
once and logged with the branch identity (TC-19). If the link is down, the branch keeps the upload in a local queue.

### 4.5 Revocation and expiry (`renewal-and-revocation.md`, D-05)

- **Revocation:** a certificate can be revoked with a reason (keyCompromise, affiliationChanged, certificateHold, …),
  and a new CRL is published. nginx picks up the new CRL automatically; measured propagation was **8 seconds**
  (TC-11, BR-02 revoked and then re-keyed).
- **Expiry warnings:** an hourly checker warns before any certificate expires (TC-12).
- **Fail-closed, but only when it matters:** uploads stop when the CRL is **stale** (past its next-update time), but
  not when the branch link fails (TC-21).
- **OCSP stapling (extension X6):** a delegated OCSP responder; nginx staples fresh status. Measured under four
  conditions: normal, responder down with cache, responder down without cache, and recovery (TC-X6 13/13).

### 4.6 Signed medical reports (`report-signing.md`, D-22…D-25)

1. Each **pathologist has their own signing key and certificate** (PATH-01, PATH-02, …). The key is AES-256 encrypted,
   and the pathologist types its password at every signing: typing it *is* the approval.
2. The signer (pyHanko) adds a **PAdES signature** and an **RFC 3161 trusted timestamp** from the lab TSA, which proves
   *when* the report was signed.
3. Any **signed-in** user (patient, doctor, staff) can check a report at **`/verify`** (D-40): upload the PDF and get a
   plain-language answer:
   - 🟢 **GENUINE**: signed by a Dhrubotara pathologist and not changed since;
   - 🔴 **DO NOT TRUST**: changed after signing, not signed by the lab, or the signer's key was compromised;
   - 🟠 **CANNOT CONFIRM NOW**: revocation status is not available, so call the lab.
4. **The revocation reason decides (D-25).** If the signer's key was compromised, *every* report signed with it turns
   RED. If the pathologist simply left (affiliationChanged), reports with a trusted timestamp *before* the
   revocation stay GREEN.

| Report | Signer | Signer's status | Result |
|---|---|---|---|
| R-0001 | PATH-01 | valid | GENUINE |
| R-0002 | PATH-02 | revoked, **keyCompromise** (TC-14) | DO NOT TRUST |
| R-0003 | PATH-03 | revoked later, affiliationChanged | GENUINE, with a note |

**Tamper demo:** changing **one byte** of R-0003 (the header `%PDF-1.3` → `%PDF-1.2`) makes it DO NOT TRUST. The file
still looks identical on screen. Renaming files has no effect, because only the signed bytes are checked (TC-13).

### 4.7 The AI-driven threat (`approvals.md`, D-26…D-28)

Threat: a deepfake voice or message from "the MD" urgently demands a new certificate, a revocation or key files.

- **Two-person rule:** every issuance and permanent revocation needs Ed25519 signatures from **two of three**
  registered approvers (IT-OFFICER-1, IT-OFFICER-2, LAB-MANAGER), never the requester. The signatures are over
  the **exact request bytes**, and they are checked **before** the CA passphrase is even requested.
- **Emergency hold:** one approver can put a certificate **on hold**, which is reversible. Making it permanent needs
  two approvers, so speed in an emergency does not open a hole.
- **Tests:** a single-approval issuance is refused and alerted (TC-05). Three role-plays of urgent AI-style requests
  were all blocked (TC-15). A replayed approval is refused.
- **Extension X4:** a hash-chained, append-only issuance log plus an auditor. A rogue insider who signs a certificate
  directly with `openssl ca` triggers an alert (TC-X4a 15/15, TC-X4b 4/4).

### 4.8 Post-quantum readiness (extension X3, `crypto-inventory.md`)

- **Crypto inventory:** every algorithm and key in the system, C-01…C-15.
- **Live hybrid key exchange:** the hybrid group **X25519MLKEM768** (classical + ML-KEM) was negotiated live on our
  TLS sites.
- **Signatures:** ML-DSA and SLH-DSA (FIPS 204/205) were rehearsed, with a step-by-step migration plan.

## 5. The website (Phase 9: one application, `portal-accounts.md`)

One web application holds the public site and every role's portal.

| Role | How the account is made | What they can do |
|---|---|---|
| Patient | self-registration | see **only their own** reports; download; Verify; share with a doctor |
| Doctor | created by the administrator | see only reports shared with them; Verify |
| Diagnostic staff | created by the administrator | release desk: release signed reports, remove access |
| Branch staff | created by the administrator, tied to a branch | sign in **only on that branch's PC**: device certificate (mTLS) + password |
| Security administrator | created by the administrator | read-only security console: PKI, TLS/mTLS, signatures, monitoring, accounts and audit log |

**Account security:**
- **Passwords:** stored as scrypt hashes, with a check that rejects common and e-mail-based passwords.
- **Sessions:** server-side, in `__Host-` cookies (Secure, HttpOnly, SameSite=Strict); 30-minute idle and 8-hour
  absolute timeouts.
- **Forged requests:** blocked by a CSRF token plus an Origin check. Refusals are logged with their reason.
- **Lockout:** after 5 failures for 15 minutes, plus a per-IP throttle.
- **Errors:** the same generic error whether the account exists or not.
- **Not yours = not found:** someone else's report gives the same "not found" as a missing one.
- **Audit log:** a hash-chained log of every security event.

The public pages are Home, About (diagrams), Branches, Certificates and Evidence; Verify needs a sign-in (D-40),
and the project report itself stays in `docs/` (D-42). Evidence lists every test with its raw log. A security status bar on every page shows root CA offline,
issuing CA, TLS and mTLS state, but not the threat level.

Two real-browser problems were found and fixed: `Referrer-Policy: no-referrer` made browsers send `Origin: null`, and
Chrome used the trailing-dot form `portal.dhrubotara.test.`. The fixes did not weaken the CSRF check (B-33, B-35).

## 6. Testing (`test-plan.md`, `evidence/README.md`)

Tests are run in the lab, mostly from the `tester` container acting as attacker or relying party. A test is
marked PASS **only after it was run**, and its log is kept as evidence (E-01…E-34).

| Area | Tests | Result |
|---|---|---|
| Chain and trust | TC-01, TC-02, TC-03 | PASS |
| Wrong issuance | TC-04, TC-05, TC-16, TC-26 (profiles 30/30) | PASS |
| Expiry and revocation | TC-08, TC-11, TC-12, TC-14, TC-21 | PASS |
| Downgrade | TC-09, TC-10, TC-18 (TLS suite 33/0) | PASS |
| Branch mTLS | TC-06, TC-07, TC-19 (mTLS suite 15/0) | PASS |
| Report signing | TC-13 (9/9), TC-14 (4/4) | PASS |
| Non-technical verification | TC-22 | **PENDING** (needs a tester session) |
| AI-driven threat | TC-05, TC-15 | PASS |
| Keys and CA | TC-20, TC-23, TC-25, TC-27 | PASS |
| Lab isolation | TC-24 (58 checks) | PASS |
| Extensions | TC-X3 (16/16), TC-X4a (15/15), TC-X4b (4/4), TC-X6 (13/13) | PASS |
| Website | TC-28 (29/29), TC-29 (24/24), TC-30 (15/15) | PASS |

## 7. Analysis documents (drafts for the team)

| Topic | Document | State |
|---|---|---|
| Assets (21) and stakeholders (10 groups, 5 conflicts) | `asset-inventory.md`, `stakeholder-register.md` | drafted |
| Threat model: STRIDE, two attack trees, risk register T-01…T-29 | `threat-model.md` | drafted; every threat linked to a run test |
| Standards comparison (9 standards, 7 gaps) | `standards-gap-analysis.md` | drafted |
| Design decisions and trade-offs (D-01…D-39) | `design-decisions.md` | recorded |
| Legal analysis and testing authorisation | `legal-analysis-research.md`, `testing-authorization.md` | **research draft: every law must be verified by the team; authorisation to be signed** |
| Ethics (Eid key-compromise dilemma) | `ethical-analysis.md` | drafted; the team agrees the decision |
| Adaptation plan and learning log | `adaptation-plan.md`, `learning-log.md` | plan drafted; **each member writes their own log** |

## 8. Main design decisions (examples for the report)

| Decision | Choice | Why |
|---|---|---|
| D-05 Revocation failure behaviour | Uploads fail-closed on a stale CRL; link loss queues | Security where it matters without stopping 24/7 sample collection |
| D-07 / D-23 Signing keys | One key per pathologist, password at every signing | Accountability: a report names a person, and a leaked key affects only one signer |
| D-24 Verifying reports | Web verify page with three plain answers | Doctors do not need certificate software |
| D-25 Later revocation | Result depends on the reason and the trusted timestamp | Old genuine reports survive a resignation; a stolen key kills all its reports |
| D-26 / D-27 Approvals | Two of three approvers; one-person reversible hold | Defeats a single cloned voice, still fast in an emergency |
| D-36…D-38 Website | One application, least privilege, read-only admin console | Real-world experience without widening what the WAN-facing app can touch |

## 9. Remaining risks and limits (`threat-model.md` §4, `lab-architecture.md` §5)

- **Lab, not production:**
  - one PC instead of real sites;
  - software keys instead of hardware tokens (X2 not built);
  - a private CA, which public browsers do not trust. For the public portal and report signing we recommend publicly
    trusted certificates (gap G-5).
- **Insider collusion:** two approvers acting together can still issue. The X4 log makes this visible after the
  fact, but cannot stop it.
- **TC-22 is still PENDING:** it needs a session with a non-technical tester.
- **The CRL has a short life:** it must be re-signed before it expires (next update 2026-12-07 11:13 UTC), or checks
  show CANNOT CONFIRM NOW and uploads stop, by design.

## 10. Where things are

| What | Where |
|---|---|
| Containers and networks | `docker-compose.yml` |
| CA profiles and scripts | `pki/profiles/`, `pki/scripts/` |
| Web front end (TLS, mTLS, OCSP) | `nginx/` |
| Website | `services/portal/app/` |
| Tests | `tests/` (one script per area), raw logs in `evidence/raw/` |
| Change history | `docs/build-log.md` (B-01…B-35) |
| Report structure (16 sections) | `docs/report-outline.md` |
| Demo plan | `docs/demo-script.md`; proof script for faculty: `scripts/demo/show-report-proof.sh` |

*This overview was drafted with AI assistance (Claude Code) from the repository's own documents. The team must
review it, rewrite it in its own words for the report, and declare the AI use on Form B.*
