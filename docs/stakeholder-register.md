# Stakeholder register (R2, Template A2)

The eight groups come from the scenario (course spec §2); two more are added because the PKI affects them directly.
"How the design handles it" names the decision (D-xx) or test (TC-xx) that does it.

## Stakeholders and needs

| # | Stakeholder | Needs | Conflicts with | How the design handles it |
|---|---|---|---|---|
| S-1 | Patients (~40,000) | Easy phone access; private results; genuine reports | Strict TLS breaks very old phones; extra checks slow access | TLS 1.3 with a strong TLS 1.2 fallback works on all current phones (D-06, TC-09/10); no warnings to click through (trusted chain, TC-01); the report carries its own proof, so the patient does nothing extra |
| S-2 | Referring doctors (~300) | Fast reports; a simple way to check a forwarded report | Extra verification steps; no certificate software | Verify page: upload the PDF, read GREEN / RED / AMBER in plain words (D-24); visible stamp in the PDF names the page; one-page guide (`doctor-verification-guide.md`); TC-22 |
| S-3 | Pathologists (12) | Quick signing; confidence that their signature cannot be misused | Password at every signing is slower; per-person keys mean per-person revocation | One key per pathologist so one compromise does not stop the others (D-07); password at every use (D-23); on suspicion a hold, not a revocation, keeps their earlier reports checkable (D-27, D-25) |
| S-4 | Branch and front-desk staff | Uploads that just work; clear error messages | mTLS and fail-closed CRL can block uploads | Certificate is on the device, staff do nothing; expiry warnings 30 days ahead (TC-12); clear refusal message; local queue when the link drops (real design) |
| S-5 | IT officers (2) | Something they can run, renew and fix at 2 a.m. | Two-person approval and passphrases add steps | One script per task with plain prompts (`issue-cert.sh --approval`, `revoke-cert.sh --approval`); hold needs only one approver (D-27); runbooks in `docs/` |
| S-6 | Management | Low cost, no outages, protected reputation | Wants speed and may push for shortcuts (e.g. the "MD" call); wants traffic inspection (ethics dilemma) | Open-source tools only, no HSM purchase; expiry monitoring prevents the 2025-type outage; no single person, including the MD, can order issuance or key export (TC-05, TC-15) |
| S-7 | Employers and corporate clients | A reliable way to verify reports; data security | Want to see more patient data than needed | Same verify page as doctors (no account needed); the report proves who signed and when, without sharing more data |
| S-8 | Regulators and law enforcement | Legal compliance; evidence that stands up | Lawful-access requests vs. patient privacy | Signed, timestamped reports and append-only CA logs are evidence (`legal-analysis-research.md`); requests answered only through the documented legal route |
| S-9 | Laboratory technicians (~70) | Fast sample registration; few interruptions | Security outages at branches stop their work | Hold instead of revoke for suspected device loss (D-27); re-key procedure keeps downtime to minutes (B-17) |
| S-10 | Certifying authority regulator (CCA) and licensed CAs | Signatures with legal effect come from licensed CAs | A private CA is cheaper but may lack legal standing | Private CA for internal TLS and mTLS; licensed-CA certificates for pathologists recommended where legal effect is needed (`standards-gap-analysis.md`, gap G-5) |

**Count:** 10 groups (course minimum 8).

## Main conflicts and how they are resolved

| # | Conflict | Between | Resolution in the design | Remaining tension |
|---|---|---|---|---|
| C-1 | **Speed vs. safety in an emergency**: a "revoke it now" call must be acted on fast, but a faked call must not cut off a branch or pathologist | IT officers, technicians, patients vs. management's need for control | One approver can **hold** (reversible) in minutes; permanent revoke and release need two (D-27). Tested live: TC-15b | A fake call still causes a short outage (minutes) |
| C-2 | **Strict TLS vs. the old branch PC** | Branch staff vs. patients' and lab's security | The old PC is withdrawn from upload duty until it is replaced; TLS 1.0 / weak ciphers are never re-enabled (D-06, TC-09, TC-10) | That branch uses another PC for uploads until next year |
| C-3 | **Fail-closed revocation vs. 24/7 emergency reports** | Lab and patients (fresh results) vs. security (no revoked device accepted) | Uploads fail closed only when the CRL is **stale**; the CRL is valid 48 h, so a link outage shorter than that changes nothing; reports already issued stay verifiable (AMBER "check with lab" rather than RED) (D-05, D-14, TC-21) | If nobody re-signs the CRL within 48 h, uploads stop: monitored with a 12 h warning |
| C-4 | **Doctors want zero effort vs. the need to verify forwarded reports** | Doctors vs. employers and patients harmed by forgeries | Verification needs no software and no certificate: upload to the verify page (D-24) | Doctors who never check are not protected; TC-22 tests whether a non-technical person can do it |
| C-5 | **Management wants to inspect staff traffic with the internal CA** | Management vs. staff privacy | Out of the PKI's scope; the certificate policy limits the CA to `dhrubotara.test` names (name constraints, D-15), so it **cannot** sign certificates for banking or messaging sites. Discussed as an ethics dilemma in the report | Needs a written policy decision by management |
