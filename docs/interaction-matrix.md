# Interaction matrix (Template A6)

Where two requirements pull against each other, and how the design settles it. Linked to the stakeholder
conflicts (`stakeholder-register.md` C-1…C-5) and decisions (`design-decisions.md`).

| # | Requirement A | Requirement B | Conflict | Resolution | Test |
|---|---|---|---|---|---|
| I-1 | Mutual TLS for branches (R6) | Easy uploads for front-desk staff | An expired or revoked certificate silently blocks uploads | Expiry warning to IT 30 days ahead; clear refusal reason in the log; re-key procedure in minutes | TC-12, TC-08, B-17 |
| I-2 | Fail-closed revocation (R7) | Emergency reports 24/7, branch links drop weekly | A stale CRL stops uploads | CRL checked at head office, valid 48 h; 12 h warning; reports AMBER not RED when status unknown (D-05, D-14) | TC-21 |
| I-3 | Strict TLS policy (R5) | The old branch PC (TLS 1.0 only) | Allowing it weakens every connection | PC withdrawn from uploads until replaced (D-06) | TC-09, TC-10 |
| I-4 | Two-person approval (R13) | Fast action in a medical emergency | A second approver may be unreachable at 2 a.m. | Hold with one approver; revoke / release / issue with two; three roles so any two suffice (D-26, D-27) | TC-15b |
| I-5 | Passphrase-protected CA key (R9) | Automatic hourly CRL (D-04) | Automation needs the key without a person | A person re-signs at least every 48 h (D-14) | TC-12 |
| I-6 | Signed reports (R8) | Doctors without PKI knowledge | Signature checking needs software and trust settings | Verify page with GREEN / RED / AMBER; no certificate needed (D-24) | TC-13, TC-22 |
| I-7 | Per-pathologist certificates (R8, D-07) | Low effort for pathologists | Password at every signing; 12 certificates to manage | Accountability and per-person revocation outweigh the effort; one password, no token | TC-14 |
| I-8 | Root CA offline (R4) | Quick issuance of new CAs and root CRLs | Every root operation needs a ceremony | Root CRL valid 180 days (D-13); issuing CA valid 2 years; ceremony runbook | TC-23, TC-25 |
| I-9 | Short certificate lifetimes (R7, R18) | Two IT officers with no PKI experience | More renewals by hand | 90 d server / 180 d branch with warnings now; ACME planned when lifetimes fall further (AP-4) | TC-12 |
| I-10 | Logging for evidence (R12, R14) | Data minimisation (data-protection law) | Logs could collect patient identifiers | Logs hold certificate identities and upload ids only, no patient data (DF-12) | TC-19 (log content) |
