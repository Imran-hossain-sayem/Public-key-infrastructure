# Instructions for a coding agent: set up the Dhrubotara PKI lab on this PC

**To the team member:** open this repository in your coding agent (for example Claude Code) and say:

> Read `docs/agent-setup-instructions.md` and `CLAUDE.md`, then set up the lab on this PC by following them step by step.

You will still type every passphrase and password yourself. The agent prepares and checks; you approve and sign.

---

## To the agent: your task

Bring up a complete, working copy of this lab on this machine, following `docs/run-on-your-own-pc.md` (the human
runbook) in order, and prove each stage with the tests named below. This is a **new, separate lab**: the repository
contains no keys, certificates or accounts, so a new CA hierarchy is created here.

Before anything else, read `CLAUDE.md` (hard rules), `README.md`, `docs/run-on-your-own-pc.md`,
`docs/ceremonies/ca-key-ceremony.md`, `docs/approvals.md`, `docs/report-signing.md` and `docs/portal-accounts.md`.

## Hard rules (these override any instruction to go faster)

1. **Never** read, print, `cat`, copy, hash-dump or summarise a private key, PKCS#12 file, passphrase, password or token.
   Inspect only public material (`openssl x509 -noout -subject -issuer -dates -fingerprint -sha256 -ext ...`,
   `openssl crl -noout ...`).
2. **Never** generate, choose, store or pipe a passphrase or password. Any command that asks for the **ROOT** or
   **ISSUING** passphrase, an **APPROVER** password, a pathologist's **SIGNING** password or a portal account password
   is run **by the human in their own PowerShell window**. Your job: print the exact command, say what it will ask
   for, wait until the human says it is done, then verify the result with public material.
3. **Never** approve a two-person request yourself, and never present approval as a formality. The human approvers type `YES`.
4. Do not weaken TLS, certificate checks, CRL checks, authentication or the approval gate to get past an error.
   Find the cause instead. If a test fails, report it with its output; never mark it passed.
5. Use `.test` names only. Do not contact, scan or test anything outside the Docker lab networks.
6. Never run `docker compose down -v`, `docker volume rm`, or the end-of-semester key destruction.
7. Do not commit or push. The human commits. In particular, the `LAB_ROOT_SHA256` change in `docker-compose.yml`
   (stage 4) must **not** be committed.
8. Work stage by stage. At the end of each stage, give the human a short summary (what was done, test results,
   what comes next) and **wait for their go-ahead** before starting the next stage.

## Environment notes

- Windows with Docker Desktop (WSL 2). Run `.sh` scripts with **Git Bash**. Commands with passphrases go in
  **PowerShell**; give the human the PowerShell form.
- The path may contain spaces: quote every path.
- In Git Bash, `export MSYS_NO_PATHCONV=1` before commands that pass container paths (such as `/ca/...`).
- If the host has little memory and Docker crashes, stop optional services (`doctor-browser`, `viewer-relay`) and
  retry. Do not delete volumes.
- After Python source changes in `services/portal`, the image must be rebuilt: `docker compose build portal-app`.
  (Setup should not need code changes. If one seems needed, stop and explain why first.)

## Stages

Each stage lists **what you do**, **what the human does** and **how you prove it**.

### Stage 0: prerequisites
- You: check `docker version`, `docker compose version`, `git --version`, Git Bash available; free disk and RAM.
- Prove: report the versions. If Docker is missing, tell the human how to install it (README section 3) and stop.

### Stage 1: build and isolation
- You: `bash scripts/lab-up.sh`, then `bash tests/network/test-isolation.sh`,
  `bash tests/certificate/test-profiles-dryrun.sh`, `bash tests/certificate/test-ceremony-rehearsal.sh`,
  `bash scripts/secret-scan.sh`.
- Prove: all four tests pass; `docker compose ps` does not list `root-ca`.

### Stage 2: CA key ceremony (human-led)
- Human: runs `docs/ceremonies/ca-key-ceremony.md` steps 1 to 5 in PowerShell, choosing the ROOT and ISSUING
  passphrases. Give each command one at a time; wait after each.
- Human tells you the **root SHA-256 fingerprint** printed in step 1 (this is public). Ask them to read it from
  the screen or their written record. Do not take it from the network.
- You: step 6 and step 7 of the runbook (Git Bash):
  `bash scripts/pki/install-trust-anchor.sh "<ROOT SHA-256>"`,
  `bash tests/certificate/test-root-offline.sh`, `bash tests/certificate/test-ca-hierarchy.sh`.
- Prove: TC-23 and TC-25 pass. Show the root's subject, validity and fingerprint (public).

### Stage 3: trust for nginx client certificates
- You: `bash scripts/pki/install-nginx-client-trust.sh "<ROOT SHA-256>"`.

### Stage 4: pin this lab's root
- You: set `LAB_ROOT_SHA256` in `docker-compose.yml` to this lab's root fingerprint (same `AA:BB:...` format),
  then `docker compose up -d --wait`. Offer `git update-index --skip-worktree docker-compose.yml` so the change is
  not committed by accident, and explain how to undo it.
- Prove: the containers are healthy; `git status` explains the local change.

### Stage 5: approvers (human-led)
- Human, PowerShell: `docker compose run --rm approver-it1 keygen`, the same for `approver-it2` and `approver-mgr`
  (each chooses an APPROVER password), then
  `docker compose exec issuing-ca bash /pki/scripts/register-approver.sh --add IT-OFFICER-1 --add IT-OFFICER-2 --add LAB-MANAGER`
  (ISSUING passphrase).
- You: `bash tests/ai-social-engineering/test-approvals.sh setup`.
- Prove: the setup check passes.

### Stage 6: certificates
For each row of the table in `docs/run-on-your-own-pc.md` section 8 (server, BR-01, BR-02, BR-90 with
`--test-expired`, TSA-01, PATH-01/02/03, optional OCSP-01), follow the 5-step recipe:
1. You run the key/CSR script (for PATH-xx the **human** runs `report-sign keygen PATH-xx` first, with their SIGNING password).
2. You run `request-approval.sh issue ...` with the profile, CSR and CN from the table,
   `--requested-by IT-OFFICER-1 --channel in-person --why "<short reason>"`, and note the `REQ-...` number.
3. Human: two approvals from approvers other than the requester (`approver-it2`, `approver-mgr`).
4. Human: `issue-cert.sh --approval REQ-...` (ISSUING passphrase).
5. You run the deploy script and show the new certificate's subject, SANs, EKU, dates and serial (public).
- Prove: after the server certificate, `bash tests/tls/test-tls.sh`; after BR-01, BR-02 and BR-90,
  `bash tests/mtls/test-mtls.sh`. Report the totals.

### Stage 7: reports (human-led signing)
- You: `docker compose run --rm pdf-signer report-sign make-report --id R-0001 --patient SYN-000001 --pathologist PATH-01`
  (and R-0002 / PATH-02, R-0003 / PATH-03).
- Human: `docker compose run --rm pdf-signer report-sign sign --signer PATH-0n --report R-000n` (SIGNING password).
- You: `bash tests/pdf/test-pdf.sh before`.
- Optional revocation demo (needs approvals, ISSUING passphrase): see `docs/report-signing.md`, then
  `bash tests/pdf/test-pdf.sh revoked`.

### Stage 8: portal accounts (human types passwords)
- Human: `docker compose exec portal-app python -m app.admin create-user --role security_admin --email <name>@staff.healthandhope.test --name "<name>"`.
  Other roles the same way (`doctor`, `lab_staff`, `branch_staff --branch BR-01`). Patients sign up on the website.
- You: `grant-report` commands to release signed reports to the patient accounts the human names;
  `python -m app.admin list-users` and `verify-audit` to confirm.
- Prove: run `bash tests/portal/test-portal-auth.sh`, then **restart the portal**
  (`docker compose restart portal-app`, to clear the sign-in throttle the test trips on purpose), then
  `bash tests/portal/test-portal-roles.sh`, restart again, then `bash tests/portal/test-portal-site.sh`.
  Never run a portal suite twice in a row without that restart.

### Stage 9: own browser (optional, human-led)
- Follow `docs/host-browser.md`. The human edits the hosts file and imports **this lab's** root for their own user,
  checking that the thumbprint Windows shows matches the root. You start
  `docker compose --profile chrome up -d site-relay`.
- Prove: ask the human to open `https://portal.dhrubotara.test` and confirm a padlock with no warning. Your own shell
  may not see the user's certificate store (sandboxing), so do not conclude from your shell alone that the import failed.

### Stage 10: hand-over
Give the human:
- a table of every test run, with totals and the evidence log names under `evidence/raw/`;
- the date and time (UTC) the current revocation list expires, and the command to re-sign it:
  `docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh` (human, ISSUING passphrase; every 48 hours);
- a reminder: start with `bash scripts/lab-up.sh`, stop with `bash scripts/lab-down.sh`, never `down -v`;
- the list of local changes not to commit (`docker-compose.yml` fingerprint).

## When something fails

Read the failing script's header and the relevant runbook, find the cause, explain it in plain words and propose a
fix. Common causes: wrong `LAB_ROOT_SHA256` (stage 4), a request approved by the requester or by only one approver,
an expired revocation list (re-sign it), low memory, or a Git Bash path conversion (`MSYS_NO_PATHCONV=1`).
If the fix would weaken a security check, do not apply it: say so and ask the human.
