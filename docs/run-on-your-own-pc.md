# Run the Dhrubotara lab on your own PC

For a team member who has cloned the project from GitHub and wants the whole lab running on their own computer.

**Read this first: the GitHub repo has no keys, certificates or accounts.** Those were never committed
(`.gitignore`). So your lab is a **new, separate lab**:

- You run your **own** CA key ceremony and choose your **own** passphrases.
- Your root certificate has a **different fingerprint** from anyone else's.
- Your patients, doctors and reports are your own.

Plan about 1.5 to 2 hours the first time. You need two or three teammates for the ceremony and the approvals, or one
person playing every role in a rehearsal.

Never paste a passphrase, a private key or a `lab-state/` file into chat, an AI tool, GitHub or a screenshot.

---

## 1. Install the tools (once)

| Tool | Why |
|---|---|
| **Docker Desktop** (WSL 2 backend on Windows) | runs the lab; at least 8 GB RAM, about 10 GB free disk |
| **Git for Windows** (includes **Git Bash**) | clone the repo, run the `.sh` scripts |
| PowerShell | type the commands that ask for a passphrase |

Check that Docker works: `docker version` and `docker compose version`.
If drive C: is small, see the README (section 3) to put Docker's data on another drive.

## 2. Get the project

Git Bash:
```bash
git clone https://github.com/Imran-hossain-sayem/Public-key-infrastructure.git
cd Public-key-infrastructure
```
If your folder path has spaces, always put it in quotes.

## 3. Start the lab and check it is isolated

Git Bash:
```bash
bash scripts/lab-up.sh                              # first build downloads packages: 5-15 minutes
bash tests/network/test-isolation.sh                # the lab has no route to the Internet
bash tests/certificate/test-profiles-dryrun.sh      # certificate profiles (needs no keys)
bash tests/certificate/test-ceremony-rehearsal.sh   # the ceremony scripts on a throwaway CA
bash scripts/secret-scan.sh                         # nothing secret in Git
```
The root CA does **not** start; that is correct. It runs only during a ceremony.

## 4. CA key ceremony (root and issuing CA)

Follow **[ceremonies/ca-key-ceremony.md](ceremonies/ca-key-ceremony.md)** steps 0 to 7. Use **PowerShell** for every
step that asks for a passphrase. You will choose two passphrases:

- **ROOT**: for the offline root CA. Keep it offline (paper, sealed envelope).
- **ISSUING**: for Issuing CA 1. You type it every time a certificate is issued or revoked, and for each new
  revocation list.

At the end of step 1, write down the **root SHA-256 fingerprint** printed on screen. You need it in steps 5 and 6.

## 5. Put YOUR root fingerprint into `docker-compose.yml`

Several services check the root against a pinned fingerprint. The repo holds the original team's fingerprint, so
replace it with yours. In `docker-compose.yml`, near the top:
```yaml
  LAB_ROOT_SHA256: "91:32:B4:...:22:29"     # <- replace with YOUR fingerprint, same format (AA:BB:...)
```
Then restart the lab so the services read it (Git Bash):
```bash
docker compose up -d --wait
```
**Do not commit this change**, or it would break everyone else's lab. To keep Git from showing it:
`git update-index --skip-worktree docker-compose.yml` (undo with `--no-skip-worktree` before you pull changes to that file).

## 6. Trust anchors for the branches, the tester and nginx

Git Bash, with the fingerprint from your ceremony record:
```bash
bash scripts/pki/install-trust-anchor.sh "<YOUR ROOT SHA-256>"
bash scripts/pki/install-nginx-client-trust.sh "<YOUR ROOT SHA-256>"
bash tests/certificate/test-root-offline.sh      # TC-23
bash tests/certificate/test-ca-hierarchy.sh      # TC-25
```

## 7. Two-person approval: register three approvers (once)

Every certificate needs a request and **two** approvals. Details: **[approvals.md](approvals.md)**.
PowerShell. Each approver chooses their own APPROVER password and writes down the public-key SHA-256 it prints:
```powershell
docker compose run --rm approver-it1 keygen
docker compose run --rm approver-it2 keygen
docker compose run --rm approver-mgr keygen
docker compose exec issuing-ca bash /pki/scripts/register-approver.sh --add IT-OFFICER-1 --add IT-OFFICER-2 --add LAB-MANAGER
```
The last command asks for the ISSUING passphrase and the last 8 characters of each approver's fingerprint. Then, in Git Bash:
`bash tests/ai-social-engineering/test-approvals.sh setup`

## 8. Issue the certificates

Each certificate follows the same **recipe**:

1. **Create the key and request (CSR)** on the machine that will use it (a script; the key never leaves it).
2. **Ask for approval.** This prints a `REQ-...` number:
   `docker compose exec issuing-ca bash /pki/scripts/request-approval.sh issue --profile <P> --csr <CSR> --cn <CN> [--san ...] --requested-by IT-OFFICER-1 --channel in-person --why "<reason>"`
3. **Two approvers** (not the requester), PowerShell, each with their own password; type `YES` only after the check-back:
   `docker compose run --rm approver-it2 approve REQ-...` and `docker compose run --rm approver-mgr approve REQ-...`
4. **Issue** (PowerShell, ISSUING passphrase):
   `docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --approval REQ-...`
5. **Install the certificate** (a deploy script; copies public material only).

| Certificate | Step 1 (Git Bash) | Step 2: profile, CSR, CN | Step 5 (Git Bash) |
|---|---|---|---|
| Web server (portal, doctor, upload) | `bash scripts/pki/request-server-cert.sh` | `--profile server --csr /ca/issuing/requests/server.csr.pem --cn portal.dhrubotara.test --san portal.dhrubotara.test --san doctor.dhrubotara.test --san upload.dhrubotara.test` | `bash scripts/pki/deploy-server-cert.sh` |
| Branch 01 PC | `bash scripts/pki/request-client-cert.sh BR-01` | `--profile branch-client --csr /ca/issuing/requests/BR-01.csr.pem --cn BR-01` | `bash scripts/pki/deploy-client-cert.sh BR-01` |
| Branch 02 PC | `bash scripts/pki/request-client-cert.sh BR-02` | same, with `BR-02` | `bash scripts/pki/deploy-client-cert.sh BR-02` |
| Timestamp server | `bash scripts/pki/request-tsa-cert.sh` | `--profile tsa --csr /ca/issuing/requests/TSA-01.csr.pem --cn TSA-01` | `bash scripts/pki/deploy-tsa-cert.sh` |
| OCSP responder (optional, extension X6) | `bash scripts/pki/request-ocsp-cert.sh` | `--profile ocsp --csr /ca/issuing/requests/OCSP-01.csr.pem --cn OCSP-01` | `bash scripts/pki/deploy-ocsp-cert.sh` |
| Pathologists PATH-01, PATH-02, PATH-03 | first, the pathologist in PowerShell, choosing their own SIGNING password: `docker compose run --rm pdf-signer report-sign keygen PATH-01`; then `bash scripts/pki/request-signing-cert.sh PATH-01` | `--profile doc-signing --csr /ca/issuing/requests/PATH-01.csr.pem --cn PATH-01` | `bash scripts/pki/deploy-signing-cert.sh PATH-01` |

Each script's header (the first lines of the file) explains what it checks. Checks after this step (Git Bash):
`bash tests/tls/test-tls.sh` (after the server certificate) and `bash tests/mtls/test-mtls.sh` (after the branch
certificates). Which test covers what: **[test-plan.md](test-plan.md)**.
The mTLS test also expects the reserved test identity **BR-90**: same recipe with `BR-90` and `--test-expired` in step 2,
so the certificate is issued already expired (for the "expired certificate is refused" test).

## 9. Make and sign the sample reports

PowerShell. Each pathologist types their own SIGNING password:
```powershell
docker compose run --rm pdf-signer report-sign make-report --id R-0001 --patient SYN-000001 --pathologist PATH-01
docker compose run --rm pdf-signer report-sign sign --signer PATH-01 --report R-0001
```
Repeat for R-0002 (PATH-02) and R-0003 (PATH-03). The revocation demo (PATH-02 key compromised, PATH-03 left the lab) is
in **[report-signing.md](report-signing.md)**, "Phase 6 tests". From Phase 7 on, a revocation also needs
`request-approval.sh revoke ...` plus two approvals, then `revoke-cert.sh --approval REQ-...`.

## 10. Portal accounts

The first account is a security administrator, made from the command line (PowerShell; you type the password):
```powershell
docker compose exec portal-app python -m app.admin create-user --role security_admin --email you@staff.healthandhope.test --name "Your Name"
```
Patients sign up on the website. Doctors, staff and branch staff are created the same way as above, with
`--role doctor`, `--role lab_staff` or `--role branch_staff --branch BR-01`. To release a report to a patient:
`docker compose exec portal-app python -m app.admin grant-report R-0001 --email <patient e-mail>`.
All commands: **[portal-accounts.md](portal-accounts.md)**. Use made-up names and `.test` e-mail addresses only.

## 11. Open the website in your own Chrome (optional)

Follow **[host-browser.md](host-browser.md)**. In short:

1. Add this line to `C:\Windows\System32\drivers\etc\hosts` (Notepad as Administrator):
   `127.0.0.1 portal.dhrubotara.test doctor.dhrubotara.test ca.dhrubotara.test`
2. Import **your** root certificate for your user only, into **Trusted Root Certification Authorities** (not
   "Personal"). Simplest, in PowerShell from the project folder:
   `certutil -user -addstore Root "lab-state\dhrubotara-lab-root.crt"`
   Check that the thumbprint Windows shows is your root's, then fully restart the browser (`chrome://restart`
   or `edge://restart`); a browser that was already open keeps showing "Not secure" until it restarts.
3. Start the relay: `docker compose --profile chrome up -d site-relay`
4. Open **https://portal.dhrubotara.test**. You should see a padlock and no warning. If you see a warning, stop and check
   steps 1 and 2; do not click through it.

## 12. Every day after that

```bash
bash scripts/lab-up.sh                               # start (keeps all keys and accounts)
docker compose --profile chrome up -d site-relay     # if you use Chrome
bash scripts/lab-down.sh                             # stop (keeps everything)
```
- **Never** run `docker compose down -v`: `-v` deletes the volumes, which hold your CA keys and everything else.
- The revocation list is valid for **48 hours**. Re-sign it before it runs out (PowerShell, ISSUING passphrase):
  `docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh`
  If it expires, uploads and the site stop working on purpose (fail closed).
- Run all tests: the list and order are in **[test-plan.md](test-plan.md)**.

## If something goes wrong

| Problem | Fix |
|---|---|
| Build fails while downloading | the first build needs the Internet; try again |
| "out of memory", Docker stops | close other programs; stop optional parts: `docker compose stop doctor-browser viewer-relay` |
| A deploy script says the root does not match | `LAB_ROOT_SHA256` in `docker-compose.yml` is not your fingerprint (step 5) |
| `issue-cert.sh` refuses | it needs a request with two approvals from two different approvers, not the requester (step 8) |
| Website shows a certificate warning | hosts line or root import is missing (step 11), or the revocation list expired (step 12) |
| "Not secure" although you imported the root | it went into "Personal" instead of "Trusted Root Certification Authorities" (check with `certmgr.msc`), or the browser was not restarted after the import (step 11) |
| Paths with spaces break a command | put the path in quotes; in Git Bash, `export MSYS_NO_PATHCONV=1` for container paths |
