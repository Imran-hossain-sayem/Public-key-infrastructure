# TLS policy (requirement R5)

Applies to the head-office nginx reverse proxy (`nginx/conf.d/`). Status: **implemented and tested in Phase 3**
(see `test-plan.md`: TC-01, TC-02, TC-03, TC-09, TC-10, TC-17, TC-18).

## 1. Names and certificate
| Name | Port 443 | Port 80 |
|---|---|---|
| `portal.dhrubotara.test` | HTTPS → portal-app | 301 to HTTPS |
| `doctor.dhrubotara.test` | HTTPS → portal-app | 301 to HTTPS |
| `upload.dhrubotara.test` | HTTPS + **mandatory client certificate** (mTLS, §9) → upload-app (`/stats` returns 404) | 301 to HTTPS |
| `ca.dhrubotara.test` | none | CA certificates and CRLs, plain HTTP on purpose (see §5) |
| any other name or no SNI | handshake refused (`ssl_reject_handshake`) | 421 Misdirected Request |

- One ECDSA P-256 server certificate (profile `server`, 90 days, EKU serverAuth) with SANs portal, doctor and upload (decision D-16).
- Issued by Issuing CA 1. nginx sends the leaf and the issuing CA (`server-fullchain.pem`); the root is not sent, because clients must already trust it.
- The private key was generated inside the `nginx-tls` volume and never left it. The CA saw only the CSR.

## 2. Protocols
- **TLS 1.3 preferred, TLS 1.2 allowed, nothing older** (`ssl_protocols TLSv1.2 TLSv1.3`).
- TLS 1.0 and 1.1 are refused even when the client lowers its own security level to offer them (TC-09).

## 3. Cipher suites
| Version | Allowed |
|---|---|
| TLS 1.3 | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` |
| TLS 1.2 | `ECDHE-ECDSA-AES128-GCM-SHA256`, `ECDHE-ECDSA-AES256-GCM-SHA384`, `ECDHE-ECDSA-CHACHA20-POLY1305` |

All suites give forward secrecy (ECDHE) and authenticated encryption (AEAD). CBC suites, RSA key exchange and SHA-1 MACs are not offered (TC-10). The client's order is used (`ssl_prefer_server_ciphers off`), because every allowed suite is strong.

## 4. Key-exchange groups
`X25519MLKEM768:X25519:prime256v1:secp384r1`.
- `X25519MLKEM768` is a hybrid post-quantum group (X25519 + ML-KEM-768, FIPS 203). It protects recorded traffic against a future quantum computer, and it is no weaker than X25519 alone.
- In the lab, an OpenSSL 3.5 client negotiated `X25519MLKEM768` (test check X3-01, and the `group` field of the access log).
- Older clients fall back to the classical groups.

## 5. HTTP, HSTS and other response headers
- Port 80 serves no site content: portal, doctor and upload answer `301` to the same path over HTTPS (TC-17).
- `Strict-Transport-Security: max-age=31536000` (one year) on every HTTPS response.
  - **No `includeSubDomains`:** `ca.dhrubotara.test` must stay reachable over plain HTTP for CRL and certificate downloads. CRLs and certificates are signed, so they need no TLS. Fetching them over HTTPS would create a loop, because checking that server's certificate would itself need the CRL.
  - **No `preload`:** lab names are never public.
- Also sent: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin` (not `no-referrer`, which makes browsers send `Origin: null` on form posts and breaks the portal's Origin check, B-33), and `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'`.

## 6. Sessions and logging
- Session cache 1 MB, timeout 1 h. Session tickets are off, so ticket keys can't weaken forward secrecy.
- Each access-log line (JSON) records `tls`, `cipher`, `group` and `sni`. Downgrade attempts and unusual clients can be found there.

## 7. Legacy branch PC (TLS 1.0 only)
**Decision D-06(d): the old PC is withdrawn from upload duty until it is replaced.** The head-office policy is never weakened for it. Option (c), a branch-side TLS gateway, stays documented in `design-decisions.md` as the alternative.

## 8. How it is verified
`bash tests/tls/test-tls.sh` runs from the branch and tester containers. It uses the OpenSSL 3.5 `s_client`, `curl`, and `nmap ssl-enum-ciphers` (run as a TCP connect scan with `--unprivileged`, because the containers drop all Linux capabilities). It never contacts anything outside the lab networks.

## 9. Mutual TLS for branch uploads (R6, Phase 4)
- `upload.dhrubotara.test` requires a client certificate (`ssl_verify_client on`, depth 2). Trust is `client-ca.pem`: the lab root and Issuing CA 1. It was installed by `scripts/pki/install-nginx-client-trust.sh` only after the root fingerprint matched the ceremony record.
- OpenSSL checks the chain, the validity period and the **sslclient purpose** (EKU clientAuth). Server and signing certificates are refused.
- A failure gets HTTP 400 from nginx before anything reaches the application. The reason is logged in the access log (`client_verify`: `NONE` or `FAILED:<reason>`) and in the error log.
- nginx sends the verified identity to upload-app in `X-Client-*` headers. It replaces any same-named header the client sent. upload-app accepts requests only from the nginx container, and takes the branch identity only from the certificate (D-18).
- **Asking for a certificate on one site cannot be bypassed through another:** a TLS connection opened for `portal` (no certificate requested) that asks for `Host: upload` gets 421 Misdirected Request (MT-04).
- **Revocation (Phase 5):** `ssl_crl` loads the published root + issuing CRL bundle; OpenSSL checks every certificate in the
  client's chain. A revoked branch certificate gets `FAILED:certificate revoked`; a CRL past its `nextUpdate` gets
  `FAILED:CRL has expired`, so uploads **fail closed** (D-05). A watcher in the nginx container reloads nginx within
  about 10 s of a new CRL being published, and refuses a broken bundle (D-19). Session resumption is off, so every
  connection is checked again (D-20). Tests: TC-11, TC-21, REV-05 (`tests/revocation/test-revocation.sh`).
