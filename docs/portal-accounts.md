# Portal accounts and role-based access (Phase 9a)

Decision: **D-36**. Test: **TC-28** (`tests/portal/test-portal-auth.sh`), evidence **E-32**.
Threats: T-24 to T-27 in `threat-model.md`. Asset: A-22 in `asset-inventory.md`.

## 1. Why
Until Phase 8 the portal had **no sign-in**: anyone on the network who guessed a number such as `R-0001` could
download a patient's report. Phase 9a makes the public site and the signed-in portals one application, and a
patient now sees **only the reports released to their own account**. The PKI stays in the workflow:

| PKI part | Where it appears for users |
|---|---|
| HTTPS (TLS 1.3, lab CA) | every page, cookies are `Secure` and `__Host-` (sent only over HTTPS to this exact host) |
| Signed reports (R8) | patient dashboard: "Signed by pathologist", download |
| Signature verification and revocation check | "Verify" button per report (runs the same checker as `/verify`: signature, timestamp, CRL) |
| Report check (`/verify`) | Since D-40 (team decision 2026-12-05) only for signed-in accounts, with the form token; each check is in the audit log (`report.check`). Before D-40 it was public (D-24) |
| Audit | every sign-in, refusal, download and admin change in a hash-chained log |
| mTLS | branch uploads unchanged; branch staff sign-in on top of the device certificate follows in 9b |

## 2. Roles

| Role | How the account is made | Sees (9a) |
|---|---|---|
| Patient | self-registration at `/register` (chooses a home branch, D-43) | own released reports, verify, own account details, previous sign-in, home branch (can change it) |
| Doctor | administrator, CLI | `/doctor`: reports shared with them (by the patient or the lab), download, verify (9b) |
| Diagnostic staff | administrator, CLI | `/staff`: release desk: signed vs awaiting signature, release to patient/doctor, remove access; no download, no signing (9b) |
| Branch staff | administrator, CLI with `--branch BR-nn` | `/branch` only on a branch PC (`upload.dhrubotara.test`): device certificate + password, own branch's uploads, PC certificate, CRL (9b) |
| Security administrator | administrator, CLI | `/admin` command center (read-only, every view audited): overview, PKI & CA, secure communication, signatures, monitoring, accounts & audit log; cannot read reports or act as staff (9c) |

Self-registration can only create **patients**: the role is fixed on the server (TC-28 P-04b sends
`role=security_admin` and is ignored). Every page checks the role on the server; a wrong role gets HTTP 403 and an
`access.denied` audit event.

## 3. Security controls

| Control | Setting | Test |
|---|---|---|
| Password storage | scrypt (N=2^14, r=8, p=1), random 16-byte salt; never stored, logged or shown in clear | P-16 |
| Password rules | 10–128 characters, not a common password, not built from the e-mail name; no forced symbols (long phrases are encouraged) | P-03 |
| Sign-in errors | one generic message for wrong password, unknown account and locked account | P-06a |
| Registration privacy | an e-mail that is already registered gets the same answer as a new one, so the site does not reveal who is a patient of the lab | P-05 |
| Lockout | 5 wrong passwords lock the account 15 min; > 20 failures from one address in 10 min block that address | P-11 |
| Sessions | 32 random bytes; database keeps only SHA-256; cookie `__Host-dd_session` Secure, HttpOnly, SameSite=Strict; new token at sign-in; 30 min idle / 8 h total; deleted at sign-out | P-06b, P-12, P-13 |
| CSRF | HMAC token in every form, bound to the session (or to an anonymous cookie before sign-in); foreign `Origin` refused | P-10 |
| Report access | download and verify only for reports released to the account; "not yours" and "does not exist" give the same 404 | P-07, P-08 |
| Caching | signed-in pages and PDFs are sent with `Cache-Control: no-store` | P-07c |
| Audit log | `/var/log/dhrubotara/portal-audit.jsonl`, hash chain like X4 (`sha256(prev | canonical JSON)`), written under a file lock by the app and the CLI | P-17 |
| Storage | `portal-data` volume mounted only in `portal-app`; database file 0600; no national ID collected (data minimisation, R14) | ISO-01..11 unchanged |

## 4. Administrator commands (run by a student)
```
docker compose exec portal-app python -m app.admin create-user --role doctor --email dr.rahman@staff.healthandhope.test --name "Dr. Synthetic Rahman"
        # asks for the new password twice; type it yourself (it is never shown or logged)
docker compose exec portal-app python -m app.admin grant-report R-0002 --email <patient e-mail>
docker compose exec portal-app python -m app.admin list-users
docker compose exec portal-app python -m app.admin set-branch --email <patient e-mail> --branch BR-01   # patients only (D-43)
docker compose exec portal-app python -m app.admin set-email --email <old e-mail> --new <new e-mail>      # signs the account out; password unchanged
docker compose exec portal-app python -m app.admin unlock --email <e-mail>
docker compose exec portal-app python -m app.admin verify-audit
```
Use synthetic names and `.test` e-mail addresses only.

## 5. Limits (lab) and what comes next
- No e-mail is sent: no address confirmation and no self-service password reset (the front desk resets it).
- Single sign-in factor for patients. Staff roles get a second factor in 9b (branch: device certificate).
- The IP throttle is kept in memory and resets when the portal restarts.
- 9b: doctor portal (referred patients' reports), diagnostic staff portal (release reports; signing stays with the
  pathologist's own key), branch sign-in on top of mTLS. 9c: read-only security administration view.
