# Legal analysis: research draft (R14, course spec §9)

> **Status: research draft, NOT verified.** Written 2026-12-05 by Claude Code from public web sources and the course
> lectures LW1–LW3 (decision D-30). Bangladeshi law changed several times in 2025–2026, and secondary sources
> disagree on some points. **Before submission a student must open every law on the Laws of Bangladesh portal
> (http://bdlaws.minlaw.gov.bd) or the CCA website (https://cca.gov.bd), confirm the current title, number and the
> section that creates each duty, and tick the checklist in §9.** Section numbers below appear only where a named
> source states them; they are marked *(reported)*. This is a student analysis, not legal advice.

## 1. Which laws apply (as found, to be verified)

| Area | Law found (current title as reported) | Status found | Source |
|---|---|---|---|
| Cyber offences | **Cyber Security Ordinance 2025** (promulgated 21 May 2025, repealed the Cyber Security Act 2023), reported as re-enacted by Parliament as the **Cyber Security Act 2026 (Act No. 81 of 2026)**, deemed in force from 21 May 2025; a further amendment in June 2026 is reported | Ordinance confirmed by several sources and LW1; the 2026 Act and its amendment are **reported by secondary sources only** | [1], [2], [3], LW1 |
| Data protection | **Personal Data Protection Ordinance 2025** (Ordinance No. 61 of 2025), reported as replaced by the **Personal Data Protection Act 2026 (Act No. 63 of 2026)**, April 2026 | Ordinance text available; Act **reported** | [4], [5], [6], LW2 |
| National ID data | **National Identity Registration Act 2023** (NID database, Election Commission) | From LW2 | LW2 |
| Digital signatures | **Information and Communication Technology Act 2006 (as amended)**; **Information Technology (Certifying Authority) Rules 2010**; CCA guidelines; Bangladesh Root CA CPS | Long-standing; check amendments | [7], [8], [9], [10], LW3 |
| Telecoms and interception | **Bangladesh Telecommunication Act 2001 (as amended)**; **Telecommunication (Amendment) Ordinance 2025** approved by the Advisory Council in late 2025 | Amendment **reported**; final text not checked | [11], [12], [13], LW3 |
| Software licences | **Copyright Act 2023** (Act No. XXXIV of 2023, in force 18 Sep 2023); MIT, Apache 2.0, GPL, MPL, BSD licences of our tools | Act confirmed by WIPO Lex | [14], [15], LW3 |
| Other country | EU **GDPR** (Regulation (EU) 2016/679); US **HIPAA Security Rule** (45 CFR Part 164, Subpart C) and Breach Notification Rule | Stable | LW2 |

## 2. Cyber offences

**Which attacker actions in our threat model are offences?** LW1 lists the offences kept by the 2025 Ordinance:
unauthorised access to a computer, device, system or network; access to or damage of designated critical
information infrastructure (s.17 *(reported, LW1)*); stealing, altering or destroying data; cyber terrorism; and
AI-generated content for blackmail or fraud. Mapped to our risk register (`threat-model.md` §4):

| Attacker action (threat) | Likely offence category | Note |
|---|---|---|
| Stealing a server, device, pathologist or CA key (T-11, T-12, T-13) | Unauthorised access + data theft | The key file is data on a computer system |
| Interception with a fake certificate (T-09) | Unauthorised access; unauthorised interception (telecom law, §5) | |
| Editing a signed report and passing it on (T-15) | Data alteration; forgery and cheating under general criminal law | The 2026 employer incident; LW1 notes old crimes done online are "cyber-enabled" |
| AI-cloned voice of the MD to obtain certificates or keys (T-02, T-19) | Fraud / impersonation; AI-related provisions of the Ordinance | LW1 scenario 3: liability does not change because AI was used |
| Getting a wrongly issued certificate (T-01, T-02) | Fraud; unauthorised access if systems were entered | |

**What makes our own testing lawful?** Authorisation is the whole question (LW1: "If you have no permission,
entering a system is a crime, even with good intentions"). Our testing is lawful because: (1) we test only systems
we built and own, in an isolated Docker lab with no route to the Internet (TC-24); (2) all names are `.test` and all
data is synthetic; (3) the scope and the people are written in the **testing authorisation** signed by the team and
the course instructor (`docs/testing-authorization.md`); (4) the AI role-plays use no voice or video of any real
person (course spec §14).

**What must Dhrubotara keep and report after a key compromise?**
- **Keep evidence:** the CA log (`ca-events.jsonl`, `alerts.jsonl`), nginx and verify-page logs, the revoked
  certificate and the CRL that revoked it, with SHA-256 hashes and a chain-of-custody record (LW1 slide on digital
  evidence). Do not "clean up" the affected system before it is imaged.
- **Revoke and tell the CA's users:** revoke at once (hold in minutes, D-27), publish the CRL, re-issue with a new key,
  and tell relying parties (doctors, employers who received recent reports). If the certificate came from a
  **licensed** CA, the subscriber must ask that CA to revoke it (ICT Act subscriber duties: **verify the section**).
- **Report:** to the data-protection authority if personal data may be affected (§3); to the police / cyber unit if
  a crime is suspected; to the National Cyber Security Agency only if Dhrubotara were designated critical
  information infrastructure (**check the current CII list**; a private diagnostic lab is probably not on it).

## 3. Data protection

| Question | Answer found (to verify) | How our design meets it | Still open |
|---|---|---|---|
| Are lab results sensitive personal data? | **Yes.** The Ordinance's definitions list health-related data and records of past, present or future health status as sensitive personal data [4], [5] | Results never leave the internal network unencrypted; only synthetic data in the lab | Confirm the definition section in the 2026 Act |
| What security duties apply? | A controller must protect personal data with appropriate security; stronger protection for sensitive data; transfer of sensitive data abroad needs the Authority's permission [5] | TLS 1.3 / strong 1.2 (TC-09, TC-10), mTLS for uploads (TC-06..08), signatures against tampering (TC-13), keys protected (TC-20) | Cloud hosting abroad would need permission: keep servers in Bangladesh |
| What does a breach require? | Ordinance text found: if a breach is **likely to cause significant damage** to the data subject, the controller notifies the Authority in the form and time set by regulations [6]. One commentary says the final law has **no** mandatory notification [16]. **Sources conflict: check the Act** | Alerts and logs make a breach visible quickly (TC-15a); compromise playbook in `key-management.md` §3 | Deadline and form depend on regulations not yet found |
| How long may logs with patient identifiers be kept? | No fixed period found; purpose limitation and retention "no longer than needed" (LW2) | PKI and nginx logs record **certificate identities** (BR-01, PATH-01), not patient identifiers (DF-12); upload logs keep an upload id, not the patient | Team to set a retention period (proposal: security logs 1 year, evidence for incidents until the case closes) |
| NID numbers | Collected only for corporate clients; National Identity Registration Act 2023 governs the database (LW2) | Not stored or logged by any PKI component (asset A-18) | Real portal needs purpose limitation for NID |

## 4. Digital signatures

**Does a signature from Dhrubotara's private CA have legal effect?** The ICT Act 2006 gives digital signatures legal
recognition (s.7 *(reported)* [7], [9]). But several sources read the Act as recognising a digital signature only
when its certificate comes from a **certifying authority licensed by the CCA** (s.36 *(reported)* [8], [9]); our
lab root is not licensed and is not under the Bangladesh Root CA. **So a report signed under our private CA very
probably does not count as a "digital signature" under the ICT Act.** It is still strong **technical evidence**:
it proves the file has not changed since signing and which key signed it, and courts can admit electronic records
as evidence (Evidence (Amendment) Act 2022 *(reported)* [8]: verify).

**When would Dhrubotara need a licensed CA?**
- Reports used for **job and visa medical checks**, where an employer, embassy or court must rely on the signature
  without trusting Dhrubotara's own root: pathologist certificates from a licensed CA (gap G-5).
- The **public patient portal**: patients' phones trust public CAs, not our root, so the real portal needs a publicly
  trusted (or licensed-CA) server certificate (`scenario-architecture.md`).
- **Not** needed for branch mTLS, internal servers, approver keys and the CA's own operations: those are trust
  relationships inside one organisation.

## 5. Telecoms and lawful access

- **Limits on encryption:** none found that stop a private company encrypting its own traffic with TLS. Earlier drafts
  of the 2025 telecom amendment dealt with how **intercepted** data is encrypted and stored by authorities, not
  with banning encryption [11]. **Verify in the final ordinance.**
- **Lawful access:** under the 2025 amendment as reported, lawful interception needs the approval of a quasi-judicial
  council and is limited to purposes such as national security, law and order and investigations; unauthorised
  interception is punishable (reported: up to 5 years and/or Tk 1 crore) [12], [13]. The amendment also bans
  Internet shutdowns [12].
- **How Dhrubotara should answer a lawful request:** check the legal basis, the issuing authority and the scope
  (LW2 scenario 4: an informal e-mail is not enough); give only the data named; record the request and the answer;
  never hand over **private keys**: a request for a report can be met by providing the report itself. One named role
  (LAB-MANAGER) answers requests with legal advice.

## 6. Software licences and ownership

| Tool (used in the lab) | Licence (as published by the project) | What it requires of us |
|---|---|---|
| OpenSSL 3.5 | Apache 2.0 | Keep notices; patent grant; no obligation for our scripts |
| nginx | BSD 2-Clause | Keep the copyright notice |
| pyHanko, FastAPI | MIT | Keep the copyright notice |
| Python | PSF licence | Keep notices |
| Firefox ESR, noVNC | MPL 2.0 | Changes to their own files must stay MPL; we change none |
| x11vnc, socat, openbox | GPL v2 | If we **distribute** the images we must offer the source of these programs; we do not distribute images, only the Dockerfiles |
| websockify | LGPL v3 | Same as above for the library |
| Docker Desktop | Docker subscription terms | Free use is limited to personal, education and small businesses: **check the current terms** for a real company of 140 staff |
| Alpine Linux packages | Various (per package) | Recorded in the image; no change made |

**Licences: students verify each against the project's own LICENSE file.** **Who owns our scripts?** Under the
Copyright Act 2023 the author is the first owner, and work made by an employee in the course of employment
normally belongs to the employer [14], [15]. Our scripts were written by the student team with an AI assistant
(declared in Form B); for the course they belong to the team. In a real deployment Dhrubotara would need a written
assignment from a contractor. Whether AI-generated parts are protected at all is unclear in Bangladesh (LW3).

## 7. Another country: GDPR and HIPAA

| Question | GDPR | HIPAA Security Rule (US) | Our design |
|---|---|---|---|
| Is the data specially protected? | Health data is a special category (Art. 9) | Electronic protected health information (ePHI) | Treated as the most sensitive asset (A-15) |
| Security duty | Appropriate technical and organisational measures, incl. encryption (Art. 32); data protection by design (Art. 25) | Technical safeguards: access control, audit controls, integrity, transmission security (45 CFR 164.312) | TLS, mTLS, signatures, logs, two-person CA control |
| Breach | Notify the authority within 72 hours (Art. 33) and the people affected if high risk (Art. 34) | Notify individuals within 60 days; HHS; media if > 500 people (Breach Notification Rule) | Alerts make a breach visible in minutes; playbook in `key-management.md` |
| Verdict | Design broadly fits; gaps: a written retention period and a breach procedure with the 72 h clock | Broadly fits; gap: a formal risk analysis document (our risk register is a start) | |

## 8. What a failure would mean (report section 11, note N-7)

| If this fails | Patients | Employers and corporate clients | Dhrubotara |
|---|---|---|---|
| A forged report is accepted (T-15) | Wrong job or visa decision; a hidden illness | Hire or reject on false data; legal exposure | Fraud claims, loss of trust, regulator and police involvement |
| Results are intercepted (T-09) | Health data exposed: discrimination, embarrassment | Corporate client data exposed | Breach duties under the data-protection law; reputational damage |
| Reports are unavailable (expired certificate, stale CRL, T-17, T-05) | Emergency treatment delayed | Delayed hiring checks | Repeat of the 2025 outage; breach of the 1-hour emergency target |
| A key is stolen (T-11, T-12, T-13) | Forged reports in their name | Cannot trust any recent report | Mass re-issue, notification, possible liability |

## 9. Verification checklist (students)

| # | Item | Checked on (site) | Exact current title and number | Section(s) confirmed | By | Date |
|---|---|---|---|---|---|---|
| 1 | Cyber Security Ordinance 2025 / Act 2026 | bdlaws.minlaw.gov.bd | | offences used in §2 | | |
| 2 | Personal Data Protection Ordinance 2025 / Act 2026 | bdlaws.minlaw.gov.bd | | sensitive data, security, breach | | |
| 3 | National Identity Registration Act 2023 | bdlaws.minlaw.gov.bd | | | | |
| 4 | ICT Act 2006 (as amended) | bdlaws.minlaw.gov.bd | | recognition (s.7?), licensed CA (s.36?), subscriber duties | | |
| 5 | IT (Certifying Authority) Rules 2010 + CCA guidelines | cca.gov.bd | | | | |
| 6 | Telecommunication Act 2001 + 2025 amendment | bdlaws.minlaw.gov.bd | | interception, encryption | | |
| 7 | Copyright Act 2023 | bdlaws.minlaw.gov.bd | | first owner; employment | | |
| 8 | Evidence (Amendment) Act 2022 | bdlaws.minlaw.gov.bd | | electronic records | | |

## Sources (found 2026-12-05; secondary sources must be checked against the official text)

1. Legal 500, "Cyber Security Ordinance 2025: Implications for Businesses in Bangladesh": https://www.legal500.com/intelligence/bangladesh/technology/cyber-security-ordinance-2025-implications-for-businesses-in-bangladesh
2. P. C. Roy, "The Cyber Security Ordinance 2025: An Unofficial English Translation", SSRN: https://papers.ssrn.com/sol3/papers.cfm?abstract_id=5424414
3. Cybersecurity Database, "Bangladesh Cyber Security Act 2026 (Act No. 81 of 2026)": https://www.cybersecuritydatabase.org/en/documents/bd-cyber-security-act-2026/
4. The Daily Star, "Bangladesh's Personal Data Protection Ordinance 2025: key takeaways": https://www.thedailystar.net/tech-startup/news/bangladeshs-personal-data-protection-ordinance-2025-key-takeaways-4015401
5. Personal Data Protection Ordinance 2025 (Ordinance No. 61 of 2025), copy hosted by DPO India: https://www.dpo-india.com/Resources/Privacy_Regulations_in_Asia_Pacific_Countries/Bangladesh-Personal-Data-Protection-Ordinance,2025(Ordinance.No.61-2025).pdf
6. Securiti, "An Overview of Bangladesh's Personal Data Protection Act, 2026": https://securiti.ai/bangladesh-personal-data-protection-act-overview/
7. The Daily Star, "On the legal status of digital/electronic signatures in Bangladesh": https://www.thedailystar.net/law-our-rights/news/the-legal-status-digitalelectronic-signatures-bangladesh-3129246
8. LegalSeba, "Legal Standing of Digital Signature in Bangladesh": https://legalseba.com/bd-articles/legal-standing-of-digital-signature-in-bangladesh/
9. BCC-CA, "The Importance of Digital Signatures": https://www.bcc-ca.gov.bd/content/news/10084
10. CCA, Bangladesh Root CA Certificate Practice Statement: https://cca.gov.bd/sites/default/files/files/cca.portal.gov.bd/policies/95824971_6182_483a_b682_c607a4947c88/2020-05-08-13-02-5f81a074de400279b0e35478d7548311.pdf
11. Banglanews24, "BTRC drafts law to align lawful interception with international standards": https://www.banglanews24.com/english/technology/news/bd/183405.details
12. The Daily Observer, "Advisory council approves Telecommunications (Amendment) Ordinance 2025": https://www.observerbd.com/news/559506
13. The Daily Star, "2025 telecom reset: Policy rewritten, but fault lines remain": https://www.thedailystar.net/business/news/2025-telecom-reset-policy-rewritten-fault-lines-remain-4068906
14. WIPO Lex, Bangladesh Copyright Act 2023: https://www.wipo.int/wipolex/en/text/191444
15. Chambers, "Trade Marks and Copyright 2026: Bangladesh": https://gpg-pdf.chambers.com/Trade-Marks-and-Copyright-2026/37/
16. Asia News Network, "Why Bangladesh's new data protection law may fail to protect your data": https://asianews.network/why-bangladeshs-new-data-protection-law-may-fail-to-protect-your-data/
17. Course lectures LW1 (cybercrime and evidence), LW2 (privacy and data protection), LW3 (digital trust and IP), CSE487 Fall 2026.
