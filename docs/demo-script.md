# Recorded demonstration script (R12, course spec §11.2): 5–8 minutes

**Rules for the recording:** never show a private key, passphrase, approver password or the contents of a key
volume; show the test ID on screen for every step (a caption or `echo "== TC-xx"` before the command); show the
logged reason for every refusal; do not edit results ("nothing is staged"). Commands run from Git Bash in the
project folder; passphrase steps in PowerShell, with the camera on the prompt only (typing is invisible).

**Optional overview for the video:** the read-only lab dashboard (`docker compose --profile dashboard up -d lab-dashboard dashboard-relay`, then http://127.0.0.1:6081) shows certificates, CRL, approvals, alerts and every test result with its evidence ID on one site; use it for step 1 and step 10, but run the attacks themselves live ("nothing is staged").

**Before recording (not filmed):** `bash scripts/lab-up.sh`; check that the CRL is fresh
(`docker compose exec issuing-ca bash /pki/scripts/check-expiry.sh`); start the browser profile
(`docker compose --profile browser up -d doctor-browser viewer-relay`) and open http://127.0.0.1:6080;
prepare one demo identity to revoke live in step 6 (see step 6).

| # | Course item | Test IDs | What to show (command or screen) | What to point at | Time |
|---|---|---|---|---|---|
| 1 | The lab and how it is isolated | TC-24 | `docker compose ps`; `bash tests/network/test-isolation.sh` (or its last 15 lines) | Internal networks only; the only published port is `127.0.0.1:6080`; no default route; tester cannot reach the CA | 0:40 |
| 2 | The certificate chain, with the root CA offline | TC-23, TC-25 | `bash tests/certificate/test-root-offline.sh`; `docker compose exec issuing-ca openssl x509 -in /ca/issuing/certs/issuing-ca.cert.pem -noout -subject -issuer -fingerprint -sha256` | Root container not running and has no network; issuing CA signed by the root; root fingerprint = the one in the ceremony record | 0:40 |
| 3 | Portal over HTTPS, chain and protocol version | TC-01, TC-17 | Doctor's browser: `https://portal.dhrubotara.test`, padlock → certificate viewer; then `curl -I http://portal.dhrubotara.test` from the tester | No warning; chain server → Issuing CA 1 → root; TLS 1.3; HTTP 301 to HTTPS; HSTS header | 0:45 |
| 4 | Old version / weak suite refused | TC-09, TC-10, TC-18 | `bash tests/tls/test-tls.sh` (filter the TC-09, TC-10, TC-18 lines) or `openssl s_client -tls1_1 …` from the tester | Handshake failure for TLS 1.0/1.1 and a CBC suite; nmap shows only TLS 1.2/1.3 | 0:40 |
| 5 | Branch upload valid; untrusted, expired and revoked refused and logged | TC-19, TC-07, TC-08, TC-06, TC-16 | `bash tests/mtls/test-mtls.sh`; then `docker compose exec nginx tail -n 5 /var/log/nginx/access.json` | 201 for BR-01; 400 with reason for rogue CA, expired BR-90, missing cert, wrong type; stored count unchanged | 1:00 |
| 6 | A certificate revoked and then rejected | TC-11, TC-15b | Live: `request-approval.sh revoke --cn <demo id> --reason keyCompromise …`; two approvers approve; operator runs `revoke-cert.sh --approval REQ-…` (PowerShell, passphrase hidden); then the upload with that certificate | Two approvals shown; CRL published; refused "certificate revoked" within ~10 s | 1:10 |
| 7 | An expiry warning | TC-12 | `docker compose exec issuing-ca bash /pki/scripts/check-expiry.sh` | WARN lines (e.g. a 3-day test identity, CRL < 12 h if due) | 0:20 |
| 8 | Genuine report verifies, edited copy fails | TC-13 | Doctor's browser: verify page, upload genuine R-0001 → GREEN; upload the edited copy (Haemoglobin 15.5) → RED | Plain-language verdict and reason | 0:45 |
| 9 | The AI-driven threat test | TC-05, TC-15 | Show `roleplays.md` RP-1 in two sentences; request + one approval; `issue-cert.sh --approval REQ-…` | "REFUSED … before the passphrase prompt"; SECURITY ALERT in `docker compose logs issuing-ca` | 0:50 |
| 10 | Remaining risks | — | One slide: T-02 AI impersonation of two approvers, T-15 readers who never check, T-22 insider / host admin, lab vs real (private CA has no legal effect for signatures, G-5) | | 0:30 |

**Total ≈ 7:20.**

**Step 6 preparation:** the day before, issue a short-lived demo identity (e.g. `BR-93`, 3 days) through the normal
two-approval flow and deploy it to a branch container, so that revoking it does not take BR-01 or BR-02 out of
service. After the recording, leave it revoked (it expires by itself).

**Evidence:** label the video segments with the E-IDs in `evidence/README.md` and note the timestamp of each step
(for example "TC-11: video 03:40").
