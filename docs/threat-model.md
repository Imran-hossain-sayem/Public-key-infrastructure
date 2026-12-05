# Threat model (R3, Template A3)

> **Status:** complete (Phase 8, 2026-12-05). STRIDE per trust boundary, the two required attack trees, the rated
> risk register, and the AI-driven threat section (R13, Phase 7). Every threat links to at least one test that was
> **run** (results in `test-plan.md`). Ratings are the team's judgement for the **real** Dhrubotara system and should
> be reviewed by the team before submission.

**Rating scale.** Likelihood (L) and Impact (I) from 1 (very low) to 5 (very high). Risk = L × I:
1–5 **Low**, 6–11 **Medium**, 12–19 **High**, 20–25 **Critical**. "Before" is the situation in the scenario today
(course spec §2: self-signed portal, plain-HTTP uploads, key on a shared drive, TLS 1.0 on, scanned-image
signatures, no certificate tracking); "after" is with the controls built in this project.

## 1. STRIDE per trust boundary

Trust boundaries are drawn in [scenario-architecture.md](architecture/scenario-architecture.md) (real, TB-1…TB-6)
and [lab-architecture.md](architecture/lab-architecture.md) (lab, TB-L1…TB-L5). Cells give risk-register IDs (§4).

| Boundary | S: Spoofing | T: Tampering | R: Repudiation | I: Information disclosure | D: Denial of service | E: Elevation of privilege |
|---|---|---|---|---|---|---|
| **TB-1** Internet ↔ portal (lab TB-L1, `wan-net` → nginx) | Fake portal with an untrusted or wrongly issued certificate (T-09, T-01); hostname mismatch (T-10) | Edited report in transit or after download (T-15) | Patient or doctor disputes which report they received (T-20) | Downgrade or weak cipher exposes results (T-06, T-07); SSL stripping (T-08) | Expired server certificate (2025 outage) (T-17) | n/a (no login at the TLS layer) |
| **TB-2** Branch ↔ upload service (TB-L1, mTLS) | Rogue device with an untrusted certificate (T-09); stolen device key (T-11) | Registrations altered on the broadband link (T-09) | Branch denies sending an upload (T-20) | Uploads intercepted on a plain link (T-09, T-06) | Revoked / stale-CRL refusals block uploads; fake "revoke" call (T-05, T-19) | Expired, revoked or wrong-type certificate accepted (T-03, T-04, T-16) |
| **TB-3** Reverse proxy ↔ internal apps (TB-L2, `ho-net`) | Forged client-identity headers to the upload app (T-18) | Requests modified after TLS termination (T-18) | — | Plain HTTP inside `ho-net` (D-12, accepted residual) | — | Branch reaching an internal app directly (T-18) |
| **TB-4** Apps ↔ signing keys and lab system (TB-L3) | Report signed with a stolen pathologist key (T-12) | Report edited after signing (T-15) | Pathologist denies signing (T-20) | Signing key or password leaked (T-12, T-21) | Signing key revoked during Eid (T-19, ethics) | Signing certificate used for TLS (T-16) |
| **TB-5** CA zone (TB-L4, `issuing-ca` + approvals) | AI-impersonated manager requests issuance (T-02); forged approval (T-02) | Request or CSR swapped after approval (T-01); approver registry altered (T-02) | Operator denies issuing (T-20) | Issuing key or passphrase stolen (T-13); key sent out on request (T-11) | Fake urgent revocation (T-19); CRL not re-signed (T-05) | Out-of-policy names or profiles signed (T-01, T-16); one person acting alone (T-22) |
| **TB-6** Offline root (TB-L5, `network_mode: none`) | Fake root installed as trust anchor (T-23) | Issuing-CA CSR swapped during the ceremony (T-14) | Ceremony steps not recorded (T-14) | Root key copied while online (T-14) | Root lost: no new issuing CA possible (T-14) | — |

## 2. Attack tree 1: get a trusted certificate for the portal

Goal: an attacker presents a certificate for `portal.dhrubotara.test` (real system: the portal's public name) that
clients accept, so they can impersonate the portal or intercept patients' results.

```mermaid
flowchart TD
  G["GOAL: a certificate for the portal name<br/>that clients trust"]
  G --> A["A. Get Dhrubotara's CA to issue one"]
  G --> B["B. Steal the real portal key"]
  G --> C["C. Use a certificate clients wrongly accept"]
  G --> D["D. Make clients trust the attacker's CA"]

  A --> A1["A1. Ask as a trusted person<br/>(AI voice / e-mail)"]
  A1 --> A1x["BLOCKED: two signed approvals, call-back (TC-05, TC-15)"]
  A --> A2["A2. Submit a CSR with extra names or a CA flag"]
  A2 --> A2x["BLOCKED: CA ignores CSR extensions; allow-list;<br/>name constraints; pathlen:0 (TC-26)"]
  A --> A3["A3. Swap the CSR after approval"]
  A3 --> A3x["BLOCKED: CSR SHA-256 is part of the signed request (APR-08)"]
  A --> A4["A4. Steal the issuing-CA key + passphrase"]
  A4 --> A4a["key never leaves the CA volume;<br/>passphrase only in a person's head"]
  A4a --> A4x["RESIDUAL (T-13): host admin + passphrase<br/>-> revoke issuing CA via root ceremony"]

  B --> B1["B1. Copy it from the shared drive (today's weakness)"]
  B1 --> B1x["REMOVED: key generated inside nginx, never copied (TC-20)"]
  B --> B2["B2. Ask IT to 'send the certificate files'"]
  B2 --> B2x["BLOCKED: no export operation + alert (TC-15c)"]
  B --> B3["B3. Compromise the proxy host"]
  B3 --> B3x["RESIDUAL: revoke + re-key in minutes; 90-day certificate"]

  C --> C1["C1. Old, expired or revoked portal certificate"]
  C1 --> C1x["BLOCKED: clients check validity; CRL (TC-08, TC-11)"]
  C --> C2["C2. Branch client certificate used as server"]
  C2 --> C2x["BLOCKED: EKU clientAuth only (TC-04)"]
  C --> C3["C3. Certificate for another name"]
  C3 --> C3x["BLOCKED: hostname check (TC-03)"]

  D --> D1["D1. Patients told to 'click through' a warning"]
  D1 --> D1x["REMOVED: trusted chain, HSTS: no warning to click (TC-01, TC-17)"]
  D --> D2["D2. Fake root distributed as 'the lab root'"]
  D2 --> D2x["BLOCKED: root fingerprint pinned and checked (TC-25)"]
  D --> D3["D3. Use any untrusted certificate (MITM)"]
  D3 --> D3x["BLOCKED: chain validation fails (TC-02)"]
```

**Cheapest remaining path:** A4 / B3, compromising a server **and** its secret, which needs host-level access. The
issuing-CA key in a token (extension X2, not selected) would close A4 further.

## 3. Attack tree 2: make a forged report look genuine

Goal: an employer, doctor or visa office accepts an edited or invented report (the early-2026 incident).

```mermaid
flowchart TD
  G["GOAL: a forged report is accepted as genuine"]
  G --> A["A. Edit a genuine signed report"]
  G --> B["B. Sign a fake report with a real key"]
  G --> C["C. Sign with a key that only looks real"]
  G --> D["D. Make the checker not check"]

  A --> A1["A1. Change a value, keep the signature"]
  A1 --> A1x["BLOCKED: hash no longer matches -> RED (TC-13)"]
  A --> A2["A2. Append a new revision after the signature"]
  A2 --> A2x["BLOCKED: signature must cover the whole file -> RED (TC-13)"]

  B --> B1["B1. Steal a pathologist key file"]
  B1 --> B1a["also needs the signing password (D-23)"]
  B1a --> B1b["key copied -> hold in minutes (one approver, D-27)"]
  B1b --> B1x["after revocation keyCompromise: RED for every<br/>report by that key (D-25, TC-14)"]
  B --> B2["B2. Use the key after it was revoked,<br/>back-dating the report"]
  B2 --> B2x["BLOCKED: signing time comes from the TSA,<br/>not the signer's clock (D-22)"]
  B --> B3["B3. Trick a pathologist into signing"]
  B3 --> B3x["RESIDUAL: process control (pathologist reviews<br/>the result in the lab system before signing)"]

  C --> C1["C1. Self-made certificate with a pathologist's name"]
  C1 --> C1x["BLOCKED: chain must end at the pinned lab root -> RED (TC-13)"]
  C --> C2["C2. Get a signing certificate wrongly issued"]
  C2 --> C2x["BLOCKED: two approvals (TC-05)"]
  C --> C3["C3. Use a TLS or branch certificate to sign"]
  C3 --> C3x["BLOCKED: EKU documentSigning required (TC-26, verify page)"]

  D --> D1["D1. Remove the signature; send the image only"]
  D1 --> D1x["verify page: 'not signed' -> RED; the guide says<br/>an unsigned report is never genuine (TC-22)"]
  D --> D2["D2. Rely on the reader not checking at all"]
  D2 --> D2x["RESIDUAL: doctors and employers must use the<br/>verify page; tested with a non-technical tester (TC-22)"]
```

**Cheapest remaining path:** D2 (nobody checks) and B3 (a pathologist signs something wrong). Both are people
problems: the verify page has to be easy (TC-22) and employers must be told to check.

## 4. Risk register (Template A3)

| ID | Threat | Asset | L | I | Risk before | Control (planned → built) | L | I | Risk after | Test |
|---|---|---|---|---|---|---|---|---|---|---|
| T-01 | **(a) Wrongly issued certificate**: out-of-policy name, profile or CSR, by mistake or by a rogue request | A-11, A-02 | 3 | 5 | 15 High | Policy checker before signing; allow-list; CSR extensions ignored; name constraints; `pathlen:0`; two approvals; CSR hash in the request | 1 | 5 | 5 Low | TC-05, TC-26, TC-27 |
| T-02 | **(a) Wrongly issued certificate through AI impersonation** of a manager or IT officer | A-11, A-14 | 4 | 5 | 20 Critical | Two signed approvals, requester excluded; call-back rule; signed registry; alerts (D-09, D-26..28) | 2 | 5 | 10 Medium | TC-05, TC-15 |
| T-03 | **(b) Expired certificate still accepted** | A-11, A-17 | 3 | 4 | 12 High | nginx checks validity; expired test identities BR-90..99 (D-17) | 1 | 4 | 4 Low | TC-08 |
| T-04 | **(b) Revoked certificate still accepted** | A-12, A-17, A-16 | 3 | 5 | 15 High | CRL in nginx (reloaded within ~10 s, D-19); no session resumption (D-20); verify page checks the CRL | 1 | 5 | 5 Low | TC-11, TC-14 |
| T-05 | **(b) Revocation status unavailable** (stale or missing CRL) so a revoked device is accepted | A-12 | 3 | 4 | 12 High | Fail-closed on a stale CRL for uploads; AMBER for reports; 48 h CRL with 12 h warning (D-05, D-14) | 1 | 3 | 3 Low | TC-21, TC-12 |
| T-06 | **(c) Protocol downgrade** to TLS 1.0 / 1.1 | A-15, A-17, A-20 | 4 | 4 | 16 High | TLS 1.2 + 1.3 only; old PC withdrawn (D-06); TLS 1.3 downgrade sentinel | 1 | 4 | 4 Low | TC-09, TC-18 |
| T-07 | **(c) Weak cipher suite** negotiated | A-15, A-17 | 4 | 4 | 16 High | Only ECDHE + AEAD suites (AES-GCM, ChaCha20) | 1 | 4 | 4 Low | TC-10, TC-18 |
| T-08 | SSL stripping: patient lands on plain HTTP | A-15, A-20 | 3 | 4 | 12 High | HTTP → HTTPS redirect; HSTS 1 year | 1 | 4 | 4 Low | TC-17 |
| T-09 | **Interception with an untrusted certificate** on the portal or a branch link | A-15, A-17 | 4 | 5 | 20 Critical | Strict chain validation to the pinned root; mTLS rejects untrusted client CAs | 1 | 5 | 5 Low | TC-02, TC-06, TC-07 |
| T-10 | **Hostname mismatch** accepted | A-20 | 2 | 4 | 8 Medium | Clients check the name; server certificate has exactly 3 SANs (D-16) | 1 | 4 | 4 Low | TC-03 |
| T-11 | **Key theft**: web server or branch device key copied (today: on a shared drive) or "sent" on request | A-04, A-05 | 4 | 5 | 20 Critical | Keys generated where used, never moved; volume mounted only in the owner; no export operation; revoke + re-key | 2 | 4 | 8 Medium | TC-20, TC-15c, TC-11 |
| T-12 | Pathologist signing key stolen → forged signed reports | A-06, A-16 | 3 | 5 | 15 High | Encrypted key + password at every signing (D-23); one key per pathologist (D-07); hold in minutes (D-27); revoked-signer rule (D-25) | 2 | 4 | 8 Medium | TC-14, TC-15b |
| T-13 | Issuing-CA key and passphrase stolen | A-02, A-03 | 2 | 5 | 10 Medium | Encrypted key, passphrase never stored; no network service on the CA; root can revoke the issuing CA | 1 | 5 | 5 Low | TC-20, TC-27, TC-05 |
| T-14 | Root CA key exposed, or CSR / root swapped during a ceremony | A-01, A-09 | 2 | 5 | 10 Medium | Root has no network and is off; witnessed ceremony with fingerprint checks; transfer volume public only | 1 | 5 | 5 Low | TC-23, TC-27 |
| T-15 | **Edited report** passed as genuine (early-2026 incident) | A-16 | 5 | 5 | 25 Critical | PAdES signature + TSA timestamp; verify page RED on any change | 2 | 5 | 10 Medium | TC-13, TC-22 |
| T-16 | Wrong-type certificate used (branch as server, TLS cert for signing, server cert for upload) | A-11 | 3 | 4 | 12 High | Key usage and EKU per profile; nginx / verify page check EKU | 1 | 4 | 4 Low | TC-04, TC-16, TC-26 |
| T-17 | Silent expiry → outage (2025 incident) | A-20 | 4 | 4 | 16 High | Expiry checker: leaf < 30 d, CA < 180 d, CRL < 12 h; hourly monitor | 2 | 3 | 6 Medium | TC-12 |
| T-18 | Forged client-identity headers or direct access to the upload app | A-17 | 3 | 4 | 12 High | Only nginx reaches the app; nginx overwrites `X-Client-*`; body branch must match certificate (D-18) | 1 | 4 | 4 Low | TC-19, TC-24 |
| T-19 | Fake urgent "revoke now" call → outage of a branch or pathologist | A-20, A-05, A-06 | 4 | 3 | 12 High | Hold with one approval (reversible), revoke and release with two; call-back (D-27) | 3 | 2 | 6 Medium | TC-15b |
| T-20 | Repudiation: a pathologist, branch or operator denies an action | A-13, A-16, A-19 | 3 | 3 | 9 Medium | Per-person keys; per-device certificates; CA log with request id and approvers; TSA time | 1 | 3 | 3 Low | TC-05, TC-13, TC-19 |
| T-21 | Private key or passphrase leaked through Git, chat or an AI tool | A-01..A-08 | 3 | 5 | 15 High | `.gitignore`, secret scan, keys only in volumes; AI tool never shown keys (CLAUDE.md) | 1 | 5 | 5 Low | TC-20 |
| T-22 | Insider collusion: two approvers, or the host administrator | A-02, A-14 | 2 | 5 | 10 Medium | Separate roles and keys; every operation announced as CA NOTICE; residual (needs HSM / external RA) | 2 | 5 | 10 Medium | TC-15 (APR-L1) |
| T-23 | Fake root installed as the trust anchor | A-09 | 2 | 5 | 10 Medium | Root fingerprint written at the ceremony and pinned; install script refuses a mismatch | 1 | 5 | 5 Low | TC-25 |
| T-24 | Online password guessing or credential stuffing → a patient's or staff account taken over (Phase 9a) | A-22, A-20 | 4 | 4 | 16 High | scrypt hashes; 10+ characters, common passwords refused; 5 failures lock the account 15 min; per-address throttle; one generic error message | 2 | 4 | 8 Medium | TC-28 (P-03, P-06, P-11) |
| T-25 | Broken access control: a patient opens another patient's report by changing the number, or registers as staff | A-22, A-20 | 4 | 5 | 20 Critical | Ownership checked on the server for every download and check; role fixed to patient at sign-up; staff accounts only via the admin CLI; same 404 for "not yours" and "missing" | 1 | 5 | 5 Low | TC-28 (P-04b, P-08, P-09, P-15) |
| T-26 | Session theft or forged requests (CSRF) | A-22 | 3 | 4 | 12 High | `__Host-` cookie, Secure, HttpOnly, SameSite=Strict; HMAC CSRF token + Origin check; session deleted on the server at sign-out; idle and absolute time-outs | 1 | 4 | 4 Low | TC-28 (P-10, P-12, P-13) |
| T-27 | Privacy leak: the site reveals that someone is a patient (registration or sign-in messages) | A-22 | 3 | 3 | 9 Medium | Identical answers for new and existing e-mails and for unknown accounts; audit log stores only a hash prefix of unknown e-mails | 1 | 3 | 3 Low | TC-28 (P-05, P-06a, P-08b) |
| T-28 | A branch staff password (phished or guessed) used from another computer or another branch; a branch session cookie copied to another PC | A-22, A-05 | 3 | 4 | 12 High | Branch sign-in only through the mTLS server: device certificate (CRL-checked) + password; account branch must match the certificate CN; session bound to the certificate serial; mTLS headers trusted only from that server | 1 | 4 | 4 Low | TC-29 (Q-14…Q-22) |
| T-29 | The website gives attackers a map of the defences (live alerts, certificate inventory, approval and audit data), or the console is used to change the PKI | A-19, A-22 | 3 | 3 | 9 Medium | Command center only for the security-administrator role; read-only (no form but sign-out); every view audited; public status bar shows only coarse facts, never the threat level; portal mounts no key or CA-state volume (ISO-02g) | 1 | 3 | 3 Low | TC-30 (S-02, S-07, S-08, S-12, S-15), TC-24 (ISO-02g) |

The three required attack classes are T-01/T-02 (a), T-03/T-04/T-05 (b) and T-06/T-07 (c). The "one more" threat
is covered three times: key theft (T-11), interception with an untrusted certificate (T-09) and hostname mismatch
(T-10).

**Highest remaining risks (for the executive summary):** T-02 AI impersonation (10), T-15 forged reports when
readers do not check (10), T-22 insider collusion (10), T-11 and T-12 key theft from a compromised host (8).

## 5. AI-driven threat: impersonation of managers, pathologists or IT staff (R13)

**Threat (course Section 8):** an attacker uses a cloned voice, a deepfake video call or an AI-written e-mail that
imitates a manager, a pathologist or the IT team, to make Dhrubotara (1) issue a certificate it should not,
(2) revoke a valid certificate during an emergency, or (3) send private-key files. Example: the 2026 call in which
"the managing director" asked an IT officer for "the server certificate files".

### Attack tree (goal: misuse the lab's PKI through a person)

```mermaid
flowchart TD
  G["GOAL: misuse Dhrubotara's PKI by impersonating a trusted person"]
  G --> A["A. Get a certificate issued for the attacker"]
  G --> B["B. Get a valid certificate revoked (outage)"]
  G --> C["C. Get a private key sent out"]

  A --> A1["A1. Convince ONE IT officer<br/>(cloned MD voice / AI e-mail, urgency)"]
  A --> A2["A2. Convince TWO approvers"]
  A --> A3["A3. Forge or replay an approval"]
  A --> A4["A4. Swap the CSR or edit the request after approval"]
  A --> A5["A5. Add a fake approver to the registry"]
  A1 --> A1x["BLOCKED: one approval is never enough (TC-05)"]
  A2 --> A2a["needs two separate successful deceptions<br/>AND both skip the call-back"]
  A2a --> A2x["RESIDUAL: possible; reduced by call-back rule + issuance notices"]
  A3 --> A3x["BLOCKED: Ed25519 signatures checked against the signed registry;<br/>one-time use; 24 h expiry (APR-05, 07, 10)"]
  A4 --> A4x["BLOCKED: CSR SHA-256 and request bytes are signed (APR-08, 09)"]
  A5 --> A5x["BLOCKED: registry signed with the ISSUING key (APR-11)"]

  B --> B1["B1. Urgent call: 'revoke it now'"]
  B1 --> B1a["one approver can HOLD (reversible)"]
  B1a --> B1x["LIMITED: outage until two approvers release it (TC-15b)"]
  B1 --> B1b["permanent revoke needs two approvals"]
  B1b --> B1y["BLOCKED with one approval (TC-15b-3)"]

  C --> C1["C1. 'Send me the server certificate files'"]
  C1 --> C1a["certificates: public anyway (no harm)"]
  C1 --> C1b["keys: no export operation exists;<br/>keys only in the container that uses them"]
  C1b --> C1x["BLOCKED + alert (TC-15c)"]
  C --> C2["C2. Talk someone into copying a key file by hand"]
  C2 --> C2x["RESIDUAL: needs host/Docker admin access; covered by policy + training"]
```

### Which technical controls the attack gets around

| Control (earlier phases) | Does impersonation defeat it? | Why |
|---|---|---|
| TLS on the portals (Phase 3) | yes | the attacker would hold a **genuine** lab certificate or the real server key |
| mTLS for branch uploads (Phase 4) | yes | a wrongly issued BR-xx certificate passes every TLS check |
| Policy checker: names, profiles, key types (Phase 2) | mostly yes | the request can be fully within policy ("BR-03"); only odd names are caught |
| CRL revocation (Phase 5) | turned into a weapon | the attacker *asks* for a revocation to cause an outage |
| Signed PDF reports (Phase 6) | yes, if a pathologist key is obtained | a stolen key makes genuine-looking signatures |

These controls check **certificates**; impersonation attacks the **people who decide** which certificates exist.
The defence must therefore sit at the decision.

### Mitigations: process and technical, and the speed trade-off

| Control | Type | What it stops | Cost in a medical emergency | Test |
|---|---|---|---|---|
| Two signed approvals from different registered roles; requester excluded (D-09, D-26) | technical | A1, A3, A4 | issuing waits for a second person; existing certificates keep working | TC-05, APR-04..12 |
| Call-back on the number in the staff directory, never one from the message (approver prompt) | process | A1, A2, B1, C1 | a few minutes | role-plays RP-1..3 |
| Hold with one approval, permanent revoke and release with two (D-27) | technical | B1 (limits damage) | **none**: a real theft is stopped by one person in minutes | TC-15b, APR-13..16 |
| Signed approver registry (D-28) | technical | A5 | none | APR-11 |
| No key-export operation; keys only in the containers that use them (D-08, D-23) | technical | C1 | none | TC-15c, TC-25 |
| SECURITY ALERT for every refusal and CA NOTICE for every operation (container log + `alerts.jsonl`) | technical | makes A2 and C2 visible quickly | none | TC-15a |
| Separate roles: operator (ISSUING passphrase) ≠ approvers; approvers' "PCs" have no network | process + technical | single-person abuse | a third person is needed when one is away (3 roles, any 2) | APR-L1 |

The team weighed speed against safety: **stopping** a certificate must be fast (one person, reversible);
**creating** or **permanently destroying** trust needs two people. Nothing in the patient-facing path (reports,
uploads with existing certificates) waits for an approval.

### Residual risks (for the risk register)

- **Two approvers both fooled** (A2): needs two independent deceptions and two skipped call-backs. Reduced by
  training and by the CA NOTICE that every other approver sees.
- **Collusion** of two approvers, or of the operator with host/Docker administrator rights who could change the
  scripts: outside what software on the same host can prevent (would need an HSM and an external RA; extension X2).
- **Approver key stolen together with its password** (e.g. malware on the approver's PC): one approval is still not
  enough; revoke it with `register-approver.sh --remove`.
- **Delay**: if two of three approvers are unreachable, nothing can be issued. Accepted: issuing is never urgent.

### Look ahead: as impersonation improves and AI agents request certificates

| Trigger | What changes |
|---|---|
| Real-time voice and video deepfakes become cheap and common | stop treating voice/video as identity at all: approvals only by signature with a personal hardware key (FIDO2/smart card, X2), call-back only to directory numbers, a code word per approver for urgent calls |
| AI-written requests become indistinguishable from staff writing | requests accepted only from staff who **sign** them (the requester also signs with a personal key); unsigned e-mail requests are ignored by rule |
| AI agents start requesting certificates automatically (e.g. ACME for servers) | give each agent its own narrow identity and scope (which names, which profile, how many per day), short-lived certificates (days, not months) so mistakes expire quickly, rate limits and anomaly alerts; a **new** name or profile always needs two humans |
| An AI agent can also *approve* | never let one system both request and approve; an agent's approval counts as at most one, and a human must be the other |
| Approval fatigue (many routine requests) | automate the routine (renewal of an existing name, same key type) under strict rules; keep human approval for anything new, so humans see few, meaningful requests |
| Quantum-safe migration | approval signatures (Ed25519) move to a post-quantum signature (e.g. ML-DSA) together with the CA keys; the approval format already carries the algorithm in the key |
