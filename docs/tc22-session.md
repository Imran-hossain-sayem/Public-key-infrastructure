# TC-22 session sheet: can a non-technical person check a report?

Requirement R8: "non-technical tester can follow the steps". Decision D-11 (b): the tester uses a real
Firefox inside the lab (the "doctor's PC"), shown in a normal browser window on the student's computer.

## Who
- **Tester:** someone who is not in the group and has no IT/security background (they play "a doctor").
- **Student observer:** watches, does **not** help, and notes what happens.

## Before the tester arrives (student, Git Bash)
1. `bash scripts/lab-up.sh` (if the lab is not running)
2. `docker compose --profile browser up -d doctor-browser viewer-relay`
3. `bash scripts/demo/prepare-tc22.sh`: puts **Report-A.pdf** and **Report-B.pdf** on the doctor's PC.
   One is genuine, one was edited after signing, in random order. The answer is in
   `lab-state/tc22-answer-key.txt`. **Do not open it until the tester has finished.**
4. In Chrome or Edge on your own computer open **http://127.0.0.1:6080/vnc.html?autoconnect=1&resize=scale**.
   You see Firefox on the doctor's PC, open on the lab home page (`https://portal.dhrubotara.test/`). Click inside it once.
   (`http://127.0.0.1:6080/` alone also works: it forwards to the viewer.)
5. Since D-40 the check page needs an account: have a doctor account ready for the tester (for example the demo
   doctor `dr.farhana@staff.healthandhope.test`) and write its e-mail and password on the guide sheet. Signing in
   with it is part of what the tester has to manage alone.

## What you tell the tester (read it out, nothing more)
> "You are a doctor. A patient sent you two lab reports, Report-A and Report-B. They are in the folder
> **Received**. Please use this one-page guide to find out whether each report can be trusted."

Give them **only** `docs/doctor-verification-guide.md` (printed or on a second screen).
Do not explain certificates, signatures or colours.

## Record (fill in)

| Item | Report-A | Report-B |
|---|---|---|
| Tester's answer (trust / do not trust / not sure) | | |
| Colour and words they saw | | |
| Correct? (check the key afterwards) | | |
| Time taken (minutes) | | |
| Where they hesitated or asked for help | | |

Tester (initials or role only, no full name): ______  Date: ______  Observer: ______

**PASS** if, without help, the tester trusts the genuine report and refuses the edited one.
Help given = note it, and the item does not count as passed.

## After the session
1. `docker compose --profile browser stop doctor-browser viewer-relay` (closes the 127.0.0.1:6080 port)
2. Copy the table into `docs/test-plan.md` (TC-22) and add a build-log entry. Optional: screenshots for the
   report (they show only synthetic data).

## Notes
- The doctor's PC reaches only the lab's front door (nginx) on the branch network, like an outside doctor.
  It has no Internet route, and branch machines cannot reach its screen (TC-24 ISO-02b, ISO-02c).
- It trusts only the Dhrubotara lab root, installed after a fingerprint check. If the fingerprint is wrong,
  the doctor's PC refuses to start.
- The viewer port is bound to `127.0.0.1` only: other computers on your Wi-Fi cannot open it.
