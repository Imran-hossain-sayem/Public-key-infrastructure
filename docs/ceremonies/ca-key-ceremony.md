# CA key ceremony runbook (root + issuing CA)

> **Who runs this:** two team members, at one computer: an **operator** at the keyboard and a **witness** who checks each step
> and fills in the ceremony record. Decision D-08: this is run by students, **never by an AI tool**.
> AI assistants wrote and rehearsed the scripts (TC-27), but they never see or choose a passphrase.
>
> **Time needed:** about 20 minutes. **Before you start:** the lab is running (`docker compose ps`), and you have a printed or
> handwritten copy of [ceremony-record-template.md](ceremony-record-template.md).

## 0. Ground rules

1. Choose **two different passphrases** (root and issuing CA) **away from the computer**. A good choice is 5–6 random words.
   Never type them into a chat, an AI tool, a document, a commit or a screenshot.
2. Decide as a team **who keeps each passphrase and how** (for example, a sealed envelope held by one member and a copy in a
   personal password manager held by another). Record only *who* holds it in the ceremony record, never the passphrase itself.
3. Use **PowerShell in the VS Code terminal** (or Windows Terminal). OpenSSL needs a real terminal to hide what you type.
   **Don't use Git Bash for steps 1–5:** it rewrites `/pki/scripts/...` into `C:/Program Files/Git/pki/...` ("No such file or directory").
   If you must, start each command with `MSYS_NO_PATHCONV=1`, and add `winpty` if you see `the input device is not a TTY`.
4. Don't record the screen during passphrase entry. OpenSSL doesn't echo it, but the terminal history may show mistakes.
5. If any step prints `ERROR`, **stop**. Note it in the record and ask before retrying. Every script refuses to overwrite an existing key.

```powershell
cd "E:\FALL 2026\CSE 487\CSE 487 project"
docker compose ps        # root-ca must NOT be listed
```

## 1. Create the offline root CA (ROOT passphrase)

```powershell
docker compose run --rm root-ca bash /pki/scripts/root-init.sh
```
- The script first checks that the container has **no network interface** except loopback.
- Type `YES` to confirm the ground rules.
- OpenSSL asks for the **root passphrase 4 times** (create, confirm, self-sign, first CRL).
- **Witness:** copy the root **subject, serial, validity dates and SHA-256 fingerprint** into the record.

## 2. Create the issuing-CA key and request (ISSUING passphrase)

```powershell
docker compose exec issuing-ca bash /pki/scripts/issuing-init.sh
```
- Type `YES`. OpenSSL asks for the **issuing passphrase 3 times**.
- **Witness:** copy the request's **public-key SHA-256** into the record.

## 3. The root signs the issuing CA (ROOT passphrase)

```powershell
docker compose run --rm root-ca bash /pki/scripts/root-sign-issuing.sh
```
- The script shows the request's public-key fingerprint. **Compare it with step 2 in the record**, then type its
  **last 8 characters**. A mismatch stops the ceremony (it would mean the request was swapped).
- Enter the **root passphrase**, then answer `y` to *Sign the certificate?* and `y` to *commit?*.
- **Witness:** copy the issuing-CA **serial, dates and fingerprint**. The root container then exits and stays OFF.

## 4. Install the issuing CA (no passphrase)

```powershell
docker compose exec issuing-ca bash /pki/scripts/issuing-install.sh
```
- Compare the **root fingerprint** with step 1 in the record and type its **last 8 characters**.
  This is how the issuing CA learns which root to trust.
- The script checks the chain, the key match, `pathlen:0` and the root CRL, then publishes the CA certificates.

## 5. First issuing-CA CRL (ISSUING passphrase)

```powershell
docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh
```
The CRL is valid for 48 hours. It must be re-signed with this same command before it expires (see decision D-14).

## 6. Give the branches and the tester the trust anchor

Steps 6 and 7 need no passphrase, so run them in **Git Bash** (in PowerShell, `bash` may start WSL instead of Git Bash).
Use the **root fingerprint from the written record** (not one copied from the network):
```bash
cd "/e/FALL 2026/CSE 487/CSE 487 project"
bash scripts/pki/install-trust-anchor.sh "<root SHA-256 fingerprint from the record>"
```
Each client downloads `root-ca.pem` from `http://ca.dhrubotara.test/` and keeps it only if the fingerprint matches.

## 7. Verify (anyone, including Claude Code: public material only)

```bash
bash tests/certificate/test-root-offline.sh    # TC-23: root offline, keys encrypted, not in other volumes
bash tests/certificate/test-ca-hierarchy.sh    # TC-25: hierarchy, CRLs, publication point, trust anchors
```
Then sign the ceremony record (operator and witness) and add a build-log entry with your names.

## Later ceremonies

| When | Command | Passphrase |
|---|---|---|
| At least every 48 h, and after every revocation | `docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh` | issuing |
| Every ≤ 6 months (root CRL `nextUpdate` is 180 days) | `docker compose run --rm root-ca bash /pki/scripts/root-gen-crl.sh`, then `docker compose exec issuing-ca bash /pki/scripts/publish.sh` | root |
| Issue / revoke / hold a certificate (from Phase 7: approved request first, [approvals.md](../approvals.md)) | `docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --approval REQ-...` | issuing |
| Add or remove an approver | `docker compose exec issuing-ca bash /pki/scripts/register-approver.sh --add ROLE` | issuing |

## If something goes wrong

| Problem | What to do |
|---|---|
| Passphrase forgotten before step 3 | Ask before doing anything. The fix is to delete that CA's volume and repeat the ceremony from the start. **Claude will not delete volumes without an explicit instruction.** |
| Fingerprint mismatch at step 3 or 4 | Stop. Something other than the ceremony's own file is in the transfer volume. Record it and investigate. |
| `the input device is not a TTY` | Use PowerShell, or prefix the command with `winpty` in Git Bash. |
