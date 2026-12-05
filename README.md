# Dhrubotara Diagnostics: PKI and Secure Communication Lab

CSE487 Cyber Security, Ethics and Law (Fall 2026), East West University. Mini Project, Track 2.

> **Current status: Phase 4 (mTLS uploads) complete.** The isolated lab is verified (TC-24). The lab root and issuing CA were created
> in a student key ceremony on 2026-12-05 (TC-23, TC-25 pass). portal, doctor and upload `.dhrubotara.test` are served over
> HTTPS only (`docs/tls-policy.md`; `bash tests/tls/test-tls.sh`: 33/33). Uploads need a branch device certificate
> (BR-01, BR-02); missing, untrusted, expired and wrong-type certificates are refused and logged (`bash tests/mtls/test-mtls.sh`: 15/15).
> Next: Phase 5, revocation (CRL), renewal and expiry warnings.
> See [docs/requirements-traceability.md](docs/requirements-traceability.md) for live status and [docs/test-plan.md](docs/test-plan.md) for test results.

## 1. Overview and scope
A small, **isolated** PKI and secure-communication demonstrator for the **fictional** Dhrubotara Diagnostics Ltd.:
- a two-tier CA (offline root, online issuing CA)
- TLS for the patient and doctor portals
- mutual TLS for branch uploads
- CRL-based revocation, renewal and expiry warnings
- cryptographically signed PDF reports
- key management, plus a dual-approval control against AI-driven impersonation

Out of scope: real domains, real CAs, real patient data, any system outside the lab, and fake voice or video.

## 2. Architecture
- Scenario (real organization): [docs/architecture/scenario-architecture.md](docs/architecture/scenario-architecture.md)
- Lab (this repo): [docs/architecture/lab-architecture.md](docs/architecture/lab-architecture.md)
- Data flows and trust boundaries: [docs/architecture/data-flow.md](docs/architecture/data-flow.md)

## 3. Prerequisites
- Windows 10/11 (or Linux/macOS) with hardware virtualization, at least 8 GB RAM (16 GB recommended) and about 10 GB free disk on the Docker data drive.
- **Docker Desktop** with the WSL 2 backend (Docker Compose v2 is included).
  On the team machine, drive C: is almost full, so install with Docker's data on **E:**. Run this in an **Administrator** PowerShell,
  after downloading the installer from Docker's official site into `E:\Downloads`:
  ```powershell
  wsl --update
  Start-Process "E:\Downloads\Docker Desktop Installer.exe" -Wait -ArgumentList 'install','--accept-license','--installation-dir=E:\Docker\Desktop','--wsl-default-data-root=E:\Docker\wsl'
  ```
  Optionally cap WSL memory by creating `%UserProfile%\.wslconfig` containing:
  ```ini
  [wsl2]
  memory=4GB
  ```
  Then reboot, start Docker Desktop, and check: `docker version` and `docker compose version`.
- Git Bash (comes with Git for Windows) to run the `.sh` scripts.

## 4. Start the isolated lab
Git Bash (Linux and macOS are the same):
```bash
cd "/e/FALL 2026/CSE 487/CSE 487 project"
bash scripts/lab-up.sh                     # builds images, starts services; root CA stays OFF
bash tests/network/test-isolation.sh       # TC-24: proves isolation (output saved under evidence/raw/)
```
PowerShell equivalent:
```powershell
cd "E:\FALL 2026\CSE 487\CSE 487 project"
docker compose up -d --build --wait
docker compose ps
```
The first build needs Internet access to download Alpine and PyPI packages. The running lab has **no** Internet route and publishes **no** host ports.

Useful commands:
```bash
docker compose ps                                  # what is running (root-ca should NOT be listed)
docker compose logs nginx                          # proxy logs
docker compose exec tester curl -s http://portal.dhrubotara.test/healthz
docker compose exec issuing-ca bash                # issuing-CA operator shell (Phase 2+)
docker compose run --rm root-ca                    # offline root ceremony shell (Phase 2, ceremonies only)
```

## 5. Stop the lab
```bash
bash scripts/lab-down.sh          # or: docker compose --profile ceremony down
```
This removes containers and networks but **keeps all volumes** (CA keys, database, certificates, uploads, logs).
**Never add `-v`** during the semester. Deleting volumes destroys the CA keys (see §14).

## 6. CA initialization (key ceremony)
Follow [docs/ceremonies/ca-key-ceremony.md](docs/ceremonies/ca-key-ceremony.md). Two team members, about 20 minutes.
Policy: [docs/certificate-policy.md](docs/certificate-policy.md). Keys: [docs/key-management.md](docs/key-management.md).

Pre-ceremony checks, which anyone can run (they need no keys or passphrases):
```bash
bash tests/certificate/test-profiles-dryrun.sh      # TC-26: profiles and policy checker
bash tests/certificate/test-ceremony-rehearsal.sh   # TC-27: the ceremony scripts end to end (throwaway)
bash scripts/secret-scan.sh                         # TC-20: no secrets in Git
```

## 7–12. Operating the PKI and services
*These sections will be written as each phase is built and tested:* CA initialization, issuing, renewing and revoking
certificates, the branch upload client, PDF signing and verification, running all tests, and where logs and evidence are stored.

## 13. Security warnings
- **Never commit, paste, screenshot or share private keys or passphrases**, including with AI tools.
- Install the lab root certificate **only inside lab containers**, never on your everyday computer or browser.
- Run tests only against this lab. Never scan or probe university, third-party or public systems.

## 14. End-of-semester cleanup
The course requires lab CA keys to be destroyed, the lab root removed, and the destruction stated in the report.
The procedure will be documented here. **It must only be run on explicit instruction from the team.**
