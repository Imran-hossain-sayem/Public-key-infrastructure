# CLAUDE.md — working rules for this repository

Project: CSE487 Mini Project, Track 2 (PKI and Secure Communication) for the fictional
**Dhrubotara Diagnostics Ltd.** This is an isolated teaching lab.

## Sources of truth (in order)
1. *Mini Project Brief and Rubric* (not in this workspace; the students must check it).
2. Course spec: `../final/CSE487_Mini_Project_Student_Instructions.docx`.
3. Build brief: `CSE487_Claude_Code_Project_Build_Spec.md` (attached to the first session).
4. `docs/project-specification-notes.md`: the differences between them and how each is resolved.

## Hard rules for Claude
- **Never read, print, cat, copy or summarise a private key, PKCS#12 file, passphrase or token.**
  Inspect only public material, for example `openssl x509 -noout -subject -issuer -dates -fingerprint -sha256 -ext ...`.
- **Never generate or choose a passphrase in a tool call.** CA key ceremonies (root and issuing CA)
  are run by a student in their own terminal; OpenSSL prompts for the passphrase interactively.
- All generated state lives in Docker named volumes or `lab-state/` (git-ignored). Never write keys into tracked paths.
- Use `.test` names only. Never contact, scan or test anything outside the Docker lab networks.
- Never mark a test as passed unless it was run. `Observed` and `Evidence` stay `PENDING` until then.
- Do not weaken TLS, certificate validation or authentication to make a demo pass.
- Do not invent team members, dates, approvals, legal sections or standard clause numbers.
- Do not run the end-of-semester key destruction unless the user explicitly instructs it.
- Work phase by phase (see `docs/requirements-traceability.md`). Wait for user approval between phases.
- Record every significant change in `docs/build-log.md`.

## Environment notes
- Host: Windows 11, VS Code, Git Bash + PowerShell. The project path contains spaces, so quote every path.
- Docker Desktop runs on the WSL 2 backend; its data root must be on drive E: because C: is almost full.
- Shell scripts that run *inside* containers are POSIX `sh`/`bash`. Scripts run on the host must work from Git Bash.
