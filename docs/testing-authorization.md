# Testing authorisation statement (R14, course spec §9 and §14)

> To be signed by every team member and the course instructor **before** it is relied on. Names and signatures
> are left blank on purpose: they are filled in by the team, not by an AI tool.

## Statement

We, the members of the CSE487 Fall 2026 Track 2 group named below, will carry out security testing **only** on the
systems described in "Scope" below, which we built ourselves for this course. We will not test, scan, connect to
or capture traffic from any other system, including the university's, any real organisation's or any public system.

## Scope

| In scope | Out of scope |
|---|---|
| The Docker lab defined in `docker-compose.yml` of this repository, running on the team's own computer | Any host or name outside the Docker lab networks; the host PC's own network; the Internet |
| Names under `.test` only (`portal.dhrubotara.test`, `doctor.dhrubotara.test`, `upload.dhrubotara.test`, `ca.dhrubotara.test`) | Real domain names, real organisations, real people |
| Synthetic patient data and synthetic reports created by our scripts | Any real personal or health data |
| Our own CAs, certificates and keys; throwaway test CAs in the `tester` container | Certificates from public or licensed CAs |
| Written role-plays of AI impersonation (`tests/ai-social-engineering/roleplays.md`) | Fake voice or video of any real person |
| TLS scans, downgrade attempts, revoked/expired/untrusted certificates, edited PDFs, inside the lab | Exploit code; breaking cryptographic algorithms; denial of service against anything |

## Rules we follow

1. The lab networks are internal; the only published port is the loopback viewer `127.0.0.1:6080` (TC-24 checks this).
2. The lab root certificate is installed only inside lab containers, never on a member's everyday computer or browser.
3. Private keys and passphrases are never put in Git, chats, screenshots or AI tools (TC-20).
4. Any real vulnerability found by accident is reported to the instructor only.
5. Lab CA keys are destroyed at the end of the semester, on the team's instruction, and the report says so.

## Period

From _(date of first lab test, from the build log)_ to the end of the Fall 2026 semester.

## Signatures

| Role | Name | Signature | Date |
|---|---|---|---|
| Member 1 | | | |
| Member 2 | | | |
| Member 3 | | | |
| Member 4 | | | |
| Member 5 | | | |
| Course instructor (authorising) | | | |
