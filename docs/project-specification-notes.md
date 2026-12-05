# Project specification notes

## 1. Sources and precedence

| Priority | Document | Location | Status |
|---|---|---|---|
| 1 | *Mini Project Brief and Rubric* (rules, deadlines, marks, Forms A–C) | **Not in this workspace** | **Students must obtain it and check it against this repo** |
| 2 | *CSE487 Mini Project, Track 2: Project Specification for Students* | `../final/CSE487_Mini_Project_Student_Instructions.docx` (and `.pdf`) | Read in full in Phase 0 (2026-12-04) |
| 3 | *CSE487 Claude Code Project Build Spec* (build brief) | Provided to Claude Code at the start of the session | Followed wherever it does not conflict with 1 or 2 |

## 2. Differences between the build brief and the course spec

The build brief agrees with the course spec on scope, R1–R18, X1–X6, the test categories and the templates.
The course spec adds or sharpens the items below. Each one is adopted.

| # | Topic | Course spec says | Build brief says | Resolution |
|---|---|---|---|---|
| N-1 | R13 deliverable | "Attack tree, mitigation and at least one test"; also "say which technical controls the attack gets around" and "look ahead" to AI agents requesting certificates | Controls and role-play test; no attack tree required | Add a **third attack tree** (AI impersonation) and a look-ahead subsection |
| N-2 | R14 testing authorization | "testing authorization included"; Step 6: "write the authorization statement for your own testing"; Week 4 proposal "with authorization statement" | Mentions lawful authorization only as a topic | Add `docs/testing-authorization.md` template, **signed by the students themselves** (Claude will not invent signatures) |
| N-3 | R5 done-when | "A TLS scan shows nothing below your policy" | Tests with `s_client` / testssl.sh "where available" | Add a TLS-scanner test (TC-18) run from inside the lab only |
| N-4 | R8 done-when | "A non-technical tester can follow your steps" | Verification procedure for a doctor | Add a usability check (TC-22) run by a non-technical person; the result is recorded by students |
| N-5 | Rules | "Remove [lab root] at the end of the semester … destroy lab CA keys … and say so in the report" | Document the cleanup; do not run it without instruction | Cleanup procedure documented in README; run **only** on explicit instruction |
| N-6 | Evidence | Label every screenshot and log extract E-01, E-02, …; the build log records date, member, what and why | Build log and evidence | `evidence/README.md` defines the E-xx scheme; the build log has a *Member* column |
| N-7 | Report §11 and §13 | §11 must say "what a failure would mean for patients, employers and Dhrubotara"; §13 needs an **innovation statement** | Lists the sections only | Recorded in `docs/report-outline.md` (Phase 8) |
| N-8 | Forms | Form B (gen-AI declaration, **required even if none used**) and Form C (peer assessment) | Forms B and C prepared by students | Students fill them in. This repo's use of Claude Code must be declared in Form B |
| N-9 | Deadlines | Weeks 2/4/7/9/12/13 milestones | Not stated | Students track these. Claude does not assume which week it is |

## 3. Environment findings (Phase 0, 2026-12-04)

| Item | Finding | Consequence |
|---|---|---|
| OS | Windows 11 Home, PowerShell + Git Bash | Host-side scripts must run in Git Bash. Lab-side logic runs inside Linux containers |
| CPU / RAM | 4 cores / 8 logical, **7.8 GB RAM** | Just meets the course minimum (8 GB). Use small Alpine/Debian-slim images and cap WSL memory |
| Virtualization | Hypervisor present; WSL default version 2; no WSL distro installed | Docker Desktop (WSL 2 backend) is feasible |
| Docker | **Not installed** | Must be installed before Phase 1 (decision D-01) |
| Disk | **C: 2.2 GB free**, E: 45.4 GB free | Docker Desktop's install location and WSL data root **must be on E:** |
| OpenSSL (host, Git Bash) | 3.5.6 | Used only for reading public certificates on the host. All CA work happens in containers |
| Python (host) | 3.13.1 | Optional. Services run in containers |
| Git | 2.54; workspace is **not** a git repo | Decision D-02 |
| Path | `e:\FALL 2026\CSE 487\CSE 487 project` contains spaces | All scripts quote paths. Keys live in Docker volumes, not bind mounts |
