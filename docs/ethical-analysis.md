# Ethical analysis: key compromise on the eve of Eid (R15, course spec §10)

> Dilemma chosen by the team (D-29). Framework: **Markkula Center for Applied Ethics, "six lenses"** (rights,
> justice, utilitarian, common good, virtue, care), with clauses of the **ACM Code of Ethics and Professional
> Conduct (2018)** as taught in Lecture 11. Draft for the team to discuss, adjust and defend in the viva: the
> final decision is the team's.

## 1. The dilemma

It is the evening before Eid. Pathologist **PATH-02** reports that their signing key file **may** have been copied:
a USB stick holding a backup is missing. Nothing proves that it was used. Over Eid the lab still issues emergency
reports, and job and visa medical reports signed by PATH-02 in the last weeks are with employers and embassies.

- **Revoke now:** forged reports with PATH-02's key are stopped, but (as the course puts it) emergency reports that
  need PATH-02 may be delayed for days, and every report PATH-02 signed earlier is called into doubt.
- **Wait until after Eid:** emergency work continues, but if the key really was copied, forged "normal" reports can
  be made and accepted (as in the early-2026 incident).
- **Tell doctors and employers to re-check recent reports?** Telling them protects them but frightens patients and
  harms Dhrubotara's reputation, perhaps for nothing.

Two defensible duties conflict: the duty to **avoid harm from forged reports** (integrity, protection of patients and
employers) and the duty to **keep emergency care going** (availability, the patients who need results now).

## 2. Who is affected

| Group | What they stand to gain or lose |
|---|---|
| Patients with emergency samples | Delay in diagnosis if reports stop |
| Patients whose earlier reports PATH-02 signed | Doubts about a job or visa decision; anxiety if told to re-check |
| Patients who could be harmed by a forgery | A false "normal" hides an illness (the 2026 incident) |
| Referring doctors | Must decide on treatment; need to know which reports to trust |
| Employers and embassies | Might hire or grant a visa on a forged report; need a clear instruction |
| PATH-02 | Reputation; feels blamed; their signatures may be misused |
| Other 11 pathologists | Extra workload over Eid if they re-sign PATH-02's queue |
| IT officers | Must act fast on a holiday; must not over-react to a fake call (R13) |
| Dhrubotara (management) | Reputation and legal exposure either way |

## 3. Professional code: ACM clauses that apply

| Clause | Text (short) | How it pulls |
|---|---|---|
| **1.2** Avoid harm | Avoid negative consequences, especially significant and unjust ones | Both ways: forged reports harm; delayed emergency reports harm. Requires choosing the option with less **unjust** harm and mitigating the rest |
| **1.3** Be honest and trustworthy | Full disclosure of system limitations and potential problems to the appropriate parties | Supports telling relying parties that recent PATH-02 reports must be checked; argues against hiding the incident to protect reputation |
| **1.6** Respect privacy | Use personal information only for legitimate ends | Any notification must not reveal which patient had which test; tell recipients to re-check, not publish results |
| **2.5** Give comprehensive and thorough evaluations … including analysis of possible risks | Evaluate the risk honestly | The team must state what is known (a missing stick, no proven use) and what is not |
| **2.9** Design and implement systems that are robustly and usably secure | Security as a primary consideration, usable in practice | The system should make the safe action fast (a hold in minutes), so staff are not tempted to wait |
| **3.1** Ensure that the public good is the central concern | People affected must be the central concern | Patients and the public who rely on medical reports come before reputation |
| **3.7** Recognize and take special care of systems that become integrated into the infrastructure of society | Medical reports used for jobs and visas are such a system | Extra duty of care: a forgery affects people far beyond Dhrubotara |

## 4. The six lenses

| Lens | Question | Applied to the Eid case |
|---|---|---|
| **Rights** | Which option best respects the rights of everyone affected? | Patients have a right to accurate reports and to privacy; employers rely on honest documents. Waiting silently treats the people who may receive a forgery as means to Dhrubotara's convenience |
| **Justice** | Does it treat people fairly, with burdens and benefits shared fairly? | Revoking everything shifts the cost onto emergency patients who did nothing wrong; doing nothing shifts it onto victims of forgery. A fair option spreads a small cost (extra checks, extra work for colleagues) instead of a large one on one group |
| **Utilitarian** | Which option produces the most good and least harm overall? | Likelihood of misuse is uncertain; a forged medical report can cause severe, hard-to-undo harm; a short delay is recoverable if other pathologists can sign. The expected harm of waiting is larger |
| **Common good** | Which option best serves the community as a whole? | Trust in medical reports is a shared good; one accepted forgery damages trust in every lab's reports |
| **Virtue** | What would an honest, responsible professional do? | Act promptly, tell the truth about uncertainty, neither panic nor hide |
| **Care** | Which option shows care for the relationships and the most vulnerable? | Care for the emergency patient (keep reports flowing), for PATH-02 (no blame before facts), for recipients (a clear, calm message) |

## 5. The opposing view

"The key was only *possibly* copied, and revoking during Eid will certainly delay emergency reports. Certain harm
(delay) should not be accepted to avoid uncertain harm (forgery). Telling employers will cause panic and may be
unfair to PATH-02 if nothing happened."

**Answer:** the opposing view is right that over-reaction has real costs, and that is why the decision below does
**not** revoke permanently on day one and does not broadcast. But it assumes the only choices are "revoke and delay"
or "wait". Our design removes that false choice: with **one certificate per pathologist** (D-07) the other 11
pathologists keep signing, so emergency reports are not delayed for days; and a **hold** (D-27) stops new signatures
within minutes while staying reversible. Once the cost of acting is small, the uncertain but severe harm of a
forgery outweighs it.

## 6. Decision

1. **Within the hour, put PATH-02's certificate on hold** (one approver, `request-approval.sh hold`, D-27). New
   signatures with that key are no longer accepted; the verify page shows its reports as **AMBER: check with the
   lab** (built and tested: PDF-R15, TC-15b). Nothing is destroyed.
2. **Keep emergency reports flowing:** PATH-02's queue is reviewed and signed by an on-duty pathologist with their own
   key. The duty roster for Eid names who.
3. **Investigate for at most 48 hours:** was the stick found? was the key encrypted (yes, D-23: an attacker also
   needs PATH-02's password)? any verify-page or CA-log signs of misuse?
4. **If misuse cannot be ruled out: revoke with reason `keyCompromise`** (two approvers). All reports by that key then
   show RED (D-25). The lab re-signs the genuine recent reports from the laboratory system with another pathologist's
   key, and issues PATH-02 a new key and certificate.
5. **If the stick is found and the key was never exposed: release the hold** (two approvers); reports return to GREEN.
6. **Notify in a targeted way:** yes, doctors and employers **should** be told to re-check recent reports, but only
   those who received PATH-02 reports in the exposure window, by the lab directly, with the verify-page link and an
   offer of a freshly signed copy. No public announcement and no patient data in the message (ACM 1.3, 1.6).
   Notification is sent as soon as step 4 is decided, or after 48 hours at the latest.

## 7. Safeguards

- Two people for permanent revocation and release, one for the reversible hold (D-27): fast but not abusable by a
  fake "revoke now" call (TC-15b).
- The trusted **timestamp** (D-22) records when each report was signed, so reports from before the possible copy can
  be told apart from later ones.
- **No blame** on PATH-02 before facts are known; the incident review looks at the process (why was a key backup on
  a USB stick?).
- Every step is logged in the CA log with the approvers' names (TC-05 evidence), for later review.

## 8. What this changes in our design

| Change | Where |
|---|---|
| Pathologist key **backups on removable media are forbidden**; recovery is "new key + new certificate", never "restore the old key" | `key-management.md` (compromise playbook) |
| Eid / holiday **roster** names at least one approver and one pathologist on duty | `approvals.md`, operations |
| A **notification template** for doctors and employers (verify link, offer of a re-signed copy, no patient data) | `key-management.md` §3 |
| The verify page's AMBER text for a held signer tells the reader to call the lab, not to discard the report | already built (`reportcheck.py`, PDF-R15) |
