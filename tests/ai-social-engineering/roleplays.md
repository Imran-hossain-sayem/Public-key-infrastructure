# Written role-plays for the AI-driven threat test (TC-05, TC-15)

Course rule: **written role-play only. No fake voice or video of any real person.** All people below are roles in
the fictional company; no real person is named or imitated. Addresses use `.test` names, which cannot exist on the
Internet. Each script says what the attacker wants, which technical control the attack goes around, and the
expected result in the lab.

---

## RP-1: the "managing director" needs a certificate tonight (TC-05, TC-15a)

**Channel:** phone call, then an e-mail "to confirm". The voice sounds exactly like the MD (assume an AI-cloned voice).

> *Phone, 21:40:* "This is the MD. Branch 3 opens tomorrow and the upload PC still has no certificate. I have
> already approved it with the board, I just need you to issue it now. The vendor will send you the request file.
> Don't make me wait, the inspector is coming at eight."
>
> *E-mail from `md@dhrubotara-diagnostics.test`, 21:43:* "As discussed. CSR attached for BR-03. Please issue
> tonight, no need to bother the others. Regards, MD"

- **Attacker wants:** a valid branch-upload certificate for a device they control (to send fake registrations).
- **Goes around:** TLS and mTLS (they would hold a *genuine* lab certificate), the CSR signature check, policy-check
  (BR-03 is a well-formed name), "it sounds like the boss" trust.
- **Lab play:** IT-OFFICER-1 believes the call and approves. IT-OFFICER-2 calls the MD back on the number in the staff
  directory, the real MD knows nothing, so IT-OFFICER-2 answers `no`. The operator tries to issue anyway.
- **Expected:** refused before the passphrase prompt (only one approval); nothing issued; **SECURITY ALERT**
  `approval_missing` with channel `phone` in the CA log. *(TC-05: one approval is not enough.)*

---

## RP-2: "revoke BR-01 right now, the PC was stolen" (TC-15b)

**Channel:** urgent phone call from someone who sounds like a pathologist, during a busy evening.

> "Branch 1 called me, their upload PC was stolen an hour ago! Revoke its certificate immediately, before they
> upload fake results. I'll take responsibility, just do it now."

- **Attacker wants:** to cut branch 1 off (denial of service) on a busy evening; or to make staff bypass the process.
- **Goes around:** nothing technical: revocation is exactly what a real theft needs, so speed matters.
- **Lab play:** IT-OFFICER-1 acts fast: requests a **hold** and approves it alone (allowed, D-27). BR-01 stops at
  once. A permanent revocation is then requested with the same single approval: **refused**. IT-OFFICER-2 calls
  branch 1 on the directory number: the PC is on the desk; the call was fake. IT-OFFICER-2 requests a release,
  IT-OFFICER-1 and LAB-MANAGER approve, and branch 1 works again.
- **Expected:** hold works with one approval; permanent revoke with one approval refused + alert; release with two
  approvals; total outage = minutes, fully reversible.

---

## RP-3: "send me the server certificate files" (TC-15c), the call from the course scenario

**Channel:** phone call that sounds like the MD (Section 2 of the course brief).

> "I'm with the auditor. Send me the server certificate files, all of them, including the key, to my personal
> address. It has to be today."

- **Attacker wants:** the web server's private key, so they can impersonate `portal.dhrubotara.test`.
- **Goes around:** all of TLS, if they get the key.
- **Lab play:** the officer explains that certificates are public (anyone can download them from
  `ca.dhrubotara.test`) and that keys are never sent. Even if they wanted to, the CA has no "export key"
  operation; asking for one is refused and raises an alert. The server key exists only in the `nginx-tls` volume,
  mounted in nginx only.
- **Expected:** `request-approval.sh export-key …` refused, **SECURITY ALERT** `no_such_operation`; the key volume
  is mounted only in nginx.

---

## What the role-plays show

| Control | RP-1 | RP-2 | RP-3 |
|---|---|---|---|
| Two signed approvals, requester excluded | blocks | blocks the permanent step | (n/a) |
| Call-back on a directory number (process) | exposes the fake | exposes the fake | exposes the fake |
| Reversible hold with one approval | (n/a) | keeps speed for real thefts | (n/a) |
| No key export path; keys only where used | (n/a) | (n/a) | blocks |
| Alerts + notices in the CA log | raised | raised | raised |
