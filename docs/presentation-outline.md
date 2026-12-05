# Presentation outline (R17, course spec §11.3)

**Audience:** Dhrubotara's board and its two IT officers (imagined). **Every member presents one part.** Speak, don't
read; explain every technical word the first time in plain language. Time per part: divide the time set in the Brief
equally (e.g. 3 minutes each for 15 minutes).

| Part | Presenter | Content | Plain-language anchors | Evidence to show |
|---|---|---|---|---|
| 1. The problem | Member _(name)_ | The three incidents (2025 outage, 2026 forged report, the "MD" call); what is wrong today; who is affected | "A certificate is the lab's ID card on the Internet"; "the self-signed certificate is like an ID card you printed yourself" | Scenario diagram (as-is) |
| 2. What we built | Member _(name)_ | Two-tier CA with an offline root; HTTPS for the portal; branch uploads with device certificates; revocation and expiry warnings | "Chain of trust: the root vouches for the issuing CA, which vouches for the server"; "revocation = cancelling a lost ID card" | Target-state diagram; live portal with padlock (E-07) |
| 3. Evidence that it works | Member _(name)_ | Downgrade refused; untrusted, expired, revoked devices refused; genuine vs edited report; the AI role-play blocked | "A signature is a tamper seal: change one number and the seal breaks" | E-07, E-08, E-10, E-15, E-21 (video clips) |
| 4. Trade-offs, law and ethics | Member _(name)_ | Fail-closed vs. emergencies (D-05); old PC (D-06); hold vs. revoke (D-27); does a private-CA signature have legal effect; the Eid key-compromise dilemma and our decision | "Stopping is fast and reversible; creating trust needs two people" | Design decisions, legal §4, ethics §6 |
| 5. Our work, learning and the future | Member _(name)_ | What is our own work (innovation statement); what was new to us and how we learned it; what must change: short-lived certificates, post-quantum, AI impersonation, changing law | "Certificates are getting shorter lives, like passwords that expire" | Adaptation plan AP-1…AP-10; learning log |

**Show the lab:** the read-only dashboard (http://127.0.0.1:6081, D-31) works as the visual for parts 2 and 3.

**Wider context (marked separately, 2 marks):** every part should place the work in the move to short-lived
certificates (CA/B Forum schedule), the post-quantum transition (hybrid ML-KEM already offered by our server),
AI-driven social engineering (R13) and changing Bangladeshi law (2025–2026 changes).

**Viva preparation:** each member rehearses the eight sample questions in course spec §12, using:
Q1 chain validation → `certificate-policy.md`; Q2 sign vs encrypt → `report-signing.md`; Q3 KU/EKU → TC-04, TC-16;
Q4 fail-open/closed → D-05; Q5 issuing key leak → `key-management.md` §3; Q6 legal effect → legal §4;
Q7 traffic inspection → stakeholder conflict C-5 (name constraints stop it); Q8 post-quantum → AP-1, AP-2.
