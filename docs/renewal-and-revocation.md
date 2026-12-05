# Renewal, revocation and expiry warnings (R7)

Applies to certificates from **Dhrubotara Lab Issuing CA 1**. Policy: [certificate-policy.md](certificate-policy.md) §6.
Decisions: D-05 (fail closed), D-14 (CRL re-signed by a person every ≤ 48 h), D-19 (CRL watcher), D-20 (no session
resumption), D-21 (short test CRL).

> **From Phase 7 (R13):** every issue, revoke, hold and release needs an approved request first. The `issue-cert.sh` /
> `revoke-cert.sh` commands in this document now take only `--approval REQ-...`; see [approvals.md](approvals.md).

Commands marked **(student)** ask for the ISSUING passphrase. Run them yourself in **PowerShell**, from the project folder,
without `-T`. Everything else runs in **Git Bash** from the project folder and needs no passphrase.

## 1. Routine operations

| When | What | Command |
|---|---|---|
| At least every 48 h, and after every revocation | Re-sign and publish the issuing CRL **(student)** | `docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh` |
| Whenever the monitor warns | Read the warnings | `docker compose logs issuing-ca` or `docker compose exec issuing-ca bash /pki/scripts/check-expiry.sh` |
| Before a device certificate expires (warned 30 days ahead) | Re-key and renew: steps 4a–4d below | |
| Before the server certificate expires (90 days; warned 30 days ahead) | Same flow as Phase 3: `request-server-cert.sh`, issue **(student)**, `deploy-server-cert.sh` | |
| Root CRL (180 days; warned 30 days ahead) | Root CRL ceremony ([runbook](ceremonies/ca-key-ceremony.md)) | |

**What happens if nobody re-signs the CRL:** 12 hours before `nextUpdate` the monitor logs `WARN crl issuing CRL`. After
`nextUpdate`, nginx refuses **every** branch upload with `FAILED:CRL has expired` (fail closed, D-05). Branches keep their
data and retry. Re-signing the CRL restores uploads within about 10 seconds.

## 2. Revoking a certificate

```powershell
docker compose exec issuing-ca bash /pki/scripts/revoke-cert.sh --cn BR-02 --reason keyCompromise
```

| Situation | `--reason` |
|---|---|
| Key stolen, copied or device compromised | `keyCompromise` |
| Device lost, stolen or retired | `cessationOfOperation` (`keyCompromise` if it may be in someone's hands) |
| Pathologist leaves or changes role | `affiliationChanged` |
| Replaced by a new certificate | `superseded` |

The script shows the certificate, asks you to type `YES`, then asks for the passphrase **twice**: once to record the
revocation and once to sign the new CRL. It publishes the CRL, and nginx enforces it within 60 seconds (target, D-19).
Check: `docker compose exec nginx tail -n 2 /var/log/nginx/crl-reload.jsonl`.

## 3. Phase 5 tests, in order

Steps marked (student) need the passphrase; the others are Git Bash. Each test writes a log under `evidence/raw/`.

**TC-12: expiry warning**

1. `bash scripts/pki/request-client-cert.sh BR-91` (reserved test identity, key stays in the tester volume)
2. (student) `docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --profile branch-client --csr /ca/issuing/requests/BR-91.csr.pem --cn BR-91 --days 3`
3. `bash tests/revocation/test-expiry.sh` (takes about 80 s)

**TC-11: revocation**

4. `bash tests/revocation/test-revocation.sh before`
5. (student) `docker compose exec issuing-ca bash /pki/scripts/revoke-cert.sh --cn BR-02 --reason keyCompromise`
6. Wait 15 seconds, then `bash tests/revocation/test-revocation.sh revoked`

**TC-21: revocation status unavailable or stale (fail closed)**

7. `bash tests/revocation/test-revocation.sh unavailable` (publishes a broken bundle, then restores it)
8. (student) `docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh --test-valid-minutes 3` (type YES; **uploads stop after 3 minutes**)
9. `bash tests/revocation/test-revocation.sh stale` (waits for the CRL to go stale, about 3 minutes)
10. (student) `docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh` (normal 48 h CRL; uploads resume)
11. `bash tests/revocation/test-revocation.sh recovered`

## 4. Re-keying a device after revocation (BR-02)

A revoked key is never reused. The device makes a new key, and the old key and certificate are moved **unread** to
`/branch/tls/retired/<time>/`.

- 4a. `bash scripts/pki/request-client-cert.sh BR-02 --rekey`
- 4b. (student) `docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --profile branch-client --csr /ca/issuing/requests/BR-02.csr.pem --cn BR-02`
- 4c. `bash scripts/pki/deploy-client-cert.sh BR-02`
- 4d. `bash tests/revocation/test-revocation.sh recovered` (now expects BR-02 **accepted** with the new certificate), then `bash tests/mtls/test-mtls.sh`

## 5. Limits (lab)
- The CRL decides uploads (fail closed). Since X6 (D-35) an OCSP responder (`http://ocsp.dhrubotara.test/`) also answers, and nginx staples its answer for the HTTPS server certificate (soft fail for browsers). A revocation reaches the responder within about 1 minute, but a stapled answer can stay "good" for up to about 1 hour (at most 4 h) until nginx refreshes it; see `ocsp-stapling.md`.
- Revocation applies to **new** connections. The graceful reload closes open idle connections after their current request.
- The monitor writes to a log and to `docker compose logs`; it does not send e-mail or chat alerts (no outside network in the lab).
