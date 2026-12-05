# OCSP stapling and measurements under link loss (extension X6)

Decision: **D-35**. Requirement: R7 (revocation) and its fail-open / fail-closed decision **D-05**.
Test: **TC-X6** (`tests/x6/test-ocsp.sh`), evidence **E-31**. Isolation: ISO-02f in TC-24 (E-01).

## 1. What was built

| Part | Where | What it does |
|---|---|---|
| Delegated OCSP responder certificate **OCSP-01** | profile `[ ocsp_cert ]` in `pki/profiles/issuing-ca.cnf`; issued through the normal two-person approval (D-30), request `REQ-20261205T120231Z-448181` | Signed by Issuing CA 1. EKU **OCSPSigning** (critical) and **id-pkix-ocsp-nocheck**, 90 days. Its own key, so the responder never touches the issuing-CA key |
| Responder service `ocsp-responder` | `services/ocsp-responder/ocsp.py`, `docker-compose.yml` | Head-office network only, read-only file system, all capabilities dropped. Answers with `openssl ocsp` from the **public** copy of the CA database (`index.txt`) that the issuing CA exports every minute. If that copy is older than 15 min it answers **tryLater** instead of an old "good". Answers are valid 4 h (`nextUpdate`). Logs every answer to `/ocsp/log/ocsp-events.jsonl` |
| Public URL | `nginx/conf.d/10-http.conf` | `http://ocsp.dhrubotara.test/` (plain HTTP like the CRL, because answers are signed). GET and POST only, 4 KB limit |
| Stapling | `nginx/conf.d/05-ocsp-stapling.conf` | nginx fetches the answer for its own server certificate, **verifies it** to the lab root, and attaches it to every TLS handshake |
| Key and certificate scripts | `scripts/pki/request-ocsp-cert.sh`, `scripts/pki/deploy-ocsp-cert.sh` | The key is made inside the responder container and never leaves it. Deploy checks the pinned root, the chain, the EKU, nocheck and the key match before installing |

Stapling helps **browsers** checking the **server** certificate (portal, doctor). It does not replace the CRL for branch
client certificates: uploads still check the CRL at head office and fail closed when it is stale (D-05, D-19).

## 2. The measured conditions (run `20261205T124510Z`, 13/13)

All measurements are from the tester container on the branch WAN, 20 TLS handshakes to `portal.dhrubotara.test`
with `openssl s_client -status`. Times include starting the client process, so compare them with each other, not
with a browser.

| Condition | What we did | Handshakes OK | Staple present ("good") | Median handshake | Direct OCSP query by a client |
|---|---|---|---|---|---|
| **C1 normal** | everything up | 20/20 | 20/20 | 29.2 ms | answered "good" in 86 ms |
| **C2 link to responder lost, nginx has an answer** | responder stopped | 20/20 | **20/20** (cached answer, valid until 16:45 UTC) | 31.0 ms | **no answer**, gave up after 3024 ms |
| **C3 link lost, nginx reloaded** (cache gone) | responder stopped, then `nginx -s reload` | 20/20 | **0/20** (no staple sent) | 34.0 ms | (no answer) |
| **C4 recovery** | responder started, no operator action | 20/20 | 20/20 again after **296 s** | 31.2 ms | answered |

Correctness (same run): the responder answers **good** for the portal and BR-01, **revoked (keyCompromise)** for
BR-77 (the rogue certificate from X4), and **unknown** for a random serial. Every answer is signed by OCSP-01 and
verifies to the lab root. After a reload the first staple appears 1.1 s later (nginx fetches on the first handshake).
The outage is visible to operators: 4 OCSP error lines in the nginx error log.

### What this means
- **Stapling hides a short responder outage from browsers.** In C2 nothing changed for the user: same speed, same
  "good" answer. A browser that had to ask the responder itself would wait about 3 s and then either give up
  (soft fail) or block the page.
- **After a restart during an outage there is no staple, but the site still works (soft fail).** Browsers then fall
  back to their own behaviour. Uploads are not affected: they rely on the CRL (fail closed when stale, D-05).
- **Recovery is automatic but slow: about 5 minutes.** nginx tries again 5 minutes after a failed fetch. An
  operator can shorten this with `nginx -s reload`.
- **A revocation reaches the staple within hours, not instantly.** The responder sees a revocation within about
  1 minute (export interval), but nginx may keep stapling an older "good" answer until it refreshes it (nginx
  refreshes about every hour; an answer is valid at most 4 h). The CRL path for uploads is unchanged: a CRL reload
  follows every revocation within seconds (D-19).

## 3. Problems found by the measurements (and fixed)

| Run | Finding | Fix |
|---|---|---|
| `20261205T120631Z` (11/12) | C3 still showed a staple. `nginx -s reload` took about 35 s while the responder's name did not resolve, and the **old** worker (with the cached answer) kept serving during that time | Test waits until all old workers have exited (`reload_and_wait`) |
| `20261205T121355Z` (10/12) | Real design fault: when nginx loads its configuration while `ocsp-responder` does not resolve, it logs `"ssl_stapling" ignored, host not found` and **stapling stays off until the next reload**, even after the responder is back (C4 never recovered). The reload took 72 s, which would also delay a CRL reload after a revocation (D-19) | nginx now fetches through a loopback-only proxy `127.0.0.1:8081` inside its own container that resolves `ocsp-responder` per request (`05-ocsp-stapling.conf`). Check **X6-12**: a reload during the outage now takes 2 s with 0 warnings |
| `20261205T121355Z` | The host paused for about 20 min (Docker stalled). The CA export was then 1267 s old, so the responder correctly answered **tryLater** instead of a possibly out-of-date "good" | Behaviour kept (it is the safe choice). The test now waits for a fresh export before C4 |

## 4. Decision (D-35), linked to R7 / D-05
- **Keep the CRL as the revocation source that decides uploads (fail closed).** OCSP adds a second, faster
  channel for browsers; it does not decide anything that the CRL decides today.
- **Staple OCSP for the HTTPS server certificate (soft fail).** Measured cost: none worth noting (C1 vs C4 medians
  within a few ms). Benefit: browsers get revocation status without contacting the lab, also while the responder
  is down (C2).
- **Not done:** OCSP for branch client certificates (`ssl_ocsp`) — it would make every upload depend on the
  responder being up, which is worse than a 48-hour CRL for branches with unreliable links; **OCSP Must-Staple** in
  the server certificate — it would turn C3 (no staple after a restart during an outage) into a hard failure in
  clients that enforce it *(verify client support before reconsidering)*.

## 5. Re-running
```
bash tests/x6/test-ocsp.sh          # about 8 minutes (C4 waits for nginx's 5-minute retry)
bash tests/network/test-isolation.sh
```
The script always starts the responder again at the end, even if it fails.

## 6. Limits (lab)
- Link loss is simulated by stopping the responder container, not by `tc netem` (no NET_ADMIN capability is
  granted in the lab). Both look the same to nginx: connection refused or name not found.
- One responder, no redundancy. A real deployment would run two and publish both in the AIA extension.
- The certificate profiles put no OCSP URL in the AIA extension (only `caIssuers`), so a client that gets no
  staple will not ask the responder by itself; nginx is told the URL explicitly (`ssl_stapling_responder`).
  Adding `OCSP;URI:http://ocsp.dhrubotara.test/` to the profiles would take effect only for newly issued
  certificates (plan item, not done).
