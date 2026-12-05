# Cryptographic inventory and post-quantum migration plan (Extension X3, R18)

Status: **draft 2026-12-05**, written by Claude Code from the live lab and the test run below; the team must
review it and verify every external source marked *(verify)* before submission.
Evidence: E-30, `evidence/raw/X3-pq-20261205T115527Z.log` (`bash tests/x3/test-pq.sh`, 16 pass / 0 fail).

## 1. Why this matters for Dhrubotara

A large enough quantum computer running Shor's algorithm would break every public-key algorithm the lab uses today
(ECDH, ECDSA, Ed25519). Symmetric ciphers and hashes are only weakened by Grover's algorithm (roughly halving the
security level), so AES-256 and SHA-384 stay safe. The two risks differ:

* **"Harvest now, decrypt later"**: someone records encrypted traffic today and decrypts it once a quantum computer
  exists. Patient reports are confidential for decades, so **key exchange is the urgent part**. It is already
  protected in the lab (section 3).
* **Forged signatures in the future**: a quantum attacker could later forge certificates or report signatures.
  This matters most for **long-lived signatures**: the root CA, and signed laboratory reports that are kept for years.

## 2. Inventory (read from the live lab on 2026-12-05)

Every certificate issued by Issuing CA 1 (11 of them) uses an **ECDSA P-256** key and an **ecdsa-with-SHA384**
signature (checked on the public copies in `newcerts/`). X3-07 confirms the chain nginx serves.

| # | Where | Purpose | Algorithm today | Lifetime | Quantum risk | Priority |
|---|---|---|---|---|---|---|
| C-01 | nginx, all HTTPS hosts | TLS 1.3 key exchange | **X25519MLKEM768 hybrid (ML-KEM-768 + X25519)** preferred; X25519, P-256, P-384 for older clients | per connection | Protected against harvest-now-decrypt-later **for clients that support it**; classical-only and TLS 1.2 clients are not | Done; watch client share |
| C-02 | nginx, TLS 1.2 fallback | TLS 1.2 key exchange | ECDHE (X25519 / P-256), AES-GCM or ChaCha20 | per connection | Vulnerable to harvest-now-decrypt-later; no hybrid exists for TLS 1.2 (X3-03) | Medium: drop TLS 1.2 when the branch PCs and doctors' browsers allow |
| C-03 | nginx server certificate (portal, doctor, upload) | TLS server authentication | ECDSA P-256, signed ECDSA-SHA384 | ≤ 90 days | Only a real-time forgery risk (an attacker needs the quantum computer during the connection); short lifetime | Medium: move with the browsers |
| C-04 | Branch device certificates BR-xx | mTLS client authentication | ECDSA P-256 | ≤ 180 days | Same as C-03 | Medium |
| C-05 | **Root CA R1** (offline) | Signs Issuing CA 1 and the root CRL | **ECDSA P-384**, SHA-384, key AES-256 encrypted | 5 years (1826 days) | Longest-lived trust anchor; a forged root signature breaks everything | **High**: first PQ ceremony |
| C-06 | Issuing CA 1 | Signs all leaf certificates and the CRL | ECDSA P-384, SHA-384, key AES-256 encrypted | 2 years | As C-05 | **High** |
| C-07 | Pathologist signing keys PATH-xx | PAdES signatures on lab reports | ECDSA P-256, SHA-256 digest | cert ≤ 365 days; **reports are kept for years** | A forged signature on an archived report in the future | **High** |
| C-08 | Timestamp authority TSA-01 | RFC 3161 timestamps on reports | ECDSA P-256; SHA-256 (accepts SHA-256/384/512) | ≤ 365 days | As C-07: timestamps must prove the signing time for years | **High**, together with C-07 |
| C-09 | Approver keys (IT-OFFICER-1/2, LAB-MANAGER) | Two-person approval signatures | Ed25519, key AES-256 encrypted | until rotated | Real-time forgery only; approvals expire after 24 h | Low |
| C-10 | Approver registry | Binds approver public keys | ECDSA P-384 (issuing-CA key), SHA-384 | until changed | As C-06 | Moves with C-06 |
| C-11 | CA and signing private keys at rest | Passphrase encryption | AES-256-CBC (PBKDF2 from passphrase) | key lifetime | Symmetric: Grover leaves about 128-bit security | None |
| C-12 | TLS record protection | Bulk encryption | AES-128/256-GCM, ChaCha20-Poly1305 (observed: TLS_AES_256_GCM_SHA384) | per connection | Symmetric; AES-128 drops to about 64-bit against Grover in theory | Low: prefer AES-256 suites |
| C-13 | Fingerprints, CSR binding, X4 hash chain, report hashes | Integrity | SHA-256 / SHA-384 | permanent | Hash functions keep enough security | None |
| C-14 | CRLs (root and issuing) | Revocation status | ECDSA P-384 signatures | 48 h / 6 months | Real-time forgery only; short-lived | Moves with C-05/C-06 |
| C-15 | OCSP responses (delegated responder OCSP-01, X6) | Revocation status for the server certificate | ECDSA P-256 signature (OCSP-01 key), chain ECDSA P-384 | 4 h answers / 90-day certificate | Real-time forgery only; short-lived | Moves with C-05/C-06 |

## 3. What the lab already does (measured, live)

| Check | Result |
|---|---|
| X3-01 | portal, doctor and upload all negotiate **X25519MLKEM768** with a default OpenSSL 3.5.10 client, certificate verified |
| X3-02 | a client that offers only X25519 still connects (backward compatible) |
| X3-03 | a TLS 1.2 client gets classical ECDHE only: the hybrid exists only in TLS 1.3 (limitation) |
| X3-04 | a client offering **pure** ML-KEM-768 is refused: ML-KEM is used only together with X25519 (D-34) |
| X3-05 | cost of the hybrid: client sends **+1234 bytes**, receives **+1073 bytes** per new connection (3240/1635 vs 2167/401 bytes read/written) |
| X3-06 | 20 handshakes each: hybrid median **26.6 ms**, classical **25.9 ms** (difference +0.7 ms, including starting the client) |
| X3-07 | every signature in the served chain is ECDSA (quantum-vulnerable): the open migration item |

The browser on the lab's doctor PC (Firefox ESR) and the patients' real browsers were **not** measured here:
whether they offer X25519MLKEM768 depends on their version. If they do not, they fall back to X25519 (X3-02).

## 4. Rehearsal of the signature migration (throwaway keys, no network)

All in a disposable container; nothing touches a lab key.

| Check | Result |
|---|---|
| X3-R1 | A complete **ML-DSA** chain works in OpenSSL 3.5.10: root ML-DSA-87 → issuing ML-DSA-65 (pathlen 0) → server ML-DSA-65 |
| X3-R2 | **Fully post-quantum TLS 1.3**: X25519MLKEM768 key exchange + ML-DSA-65 server signature, certificate verified |
| X3-R3 | Size cost: the client receives **17 285 bytes** with the ML-DSA chain vs **2 572** with ECDSA (+14 713 bytes per full handshake) |
| X3-R4 | A client that does not support ML-DSA **cannot connect** to an ML-DSA-only server (TLS alert 40, handshake failure) |
| X3-R5 | Report signatures: ECDSA P-256, ML-DSA-65 and SLH-DSA-SHA2-128s all verify, and all refuse the edited report |

Measured sizes (DER / raw bytes):

| Item | Classical | Post-quantum |
|---|---|---|
| Server certificate | ECDSA P-256: 572 | ML-DSA-65: 5 666 |
| Issuing CA certificate | ECDSA P-384: 535 | ML-DSA-65: 6 917 |
| Root certificate | ECDSA P-384: 548 | ML-DSA-87: 7 570 |
| Report signature | ECDSA P-256: 71 (public key 91) | ML-DSA-65: 3 309 (public key 1 974); SLH-DSA-SHA2-128s: 7 856 (public key 50) |
| Signing time, one report | ECDSA: 17 ms | ML-DSA-65: 20 ms; SLH-DSA-SHA2-128s: about 1.3–1.5 s |

Lessons: ML-DSA is fast but large; SLH-DSA is slow to sign with very large signatures but rests only on hash
functions, so it suits a **root key that signs rarely**. Large chains matter on the branch WAN link.

## 5. Migration plan (FIPS 203 / 204 / 205)

Standards: **FIPS 203** (ML-KEM), **FIPS 204** (ML-DSA) and **FIPS 205** (SLH-DSA), published by NIST in August 2024
*(verify)*. NIST IR 8547 (final, October 2026) deprecates quantum-vulnerable public-key algorithms after 2030 and
disallows them after 2035 *(verify the exact rules, including how hybrids are treated)*. The TLS hybrid groups,
including X25519MLKEM768, are specified in RFC 10024 (August 2026) *(verify)*. Bangladesh has no PQC rule that we
know of; the team should check the BCC/CCA guidance (see `legal-analysis-research.md`).

The steps are a **proposal for the team**; no dates are promised.

| Step | What | Why first | Depends on |
|---|---|---|---|
| P-1 | **Keep hybrid key exchange on** (done) and add the measurement to the monthly review: share of connections that negotiate X25519MLKEM768 (add `$ssl_curve` to the nginx access log) | Harvest-now-decrypt-later is the only threat that is already real | nothing |
| P-2 | Prefer AES-256 suites; plan to retire TLS 1.2 once every branch PC and doctor browser supports TLS 1.3 with the hybrid (C-02) | Closes the last classical key exchange | inventory of client software |
| P-3 | **New post-quantum root** at a ceremony: ML-DSA-87, or SLH-DSA (e.g. SLH-DSA-SHA2-256s) for a root that signs rarely; run **in parallel** with the ECDSA root (two trust anchors, distributed with fingerprint checks like today) | Longest-lived key; must exist before anything can chain to it | OpenSSL ≥ 3.5 (present), ceremony scripts updated for ML-DSA (no `-sha384` digest option) |
| P-4 | Post-quantum issuing CA under the new root (ML-DSA-65); policy-check and the X4 auditor taught the new key types | Needed for every PQ leaf | P-3 |
| P-5 | **Report signatures**: dual-sign new reports (ECDSA + ML-DSA) as soon as the PDF tooling and verifiers support ML-DSA in CMS/PAdES; re-timestamp archived reports with a post-quantum TSA before ECDSA is disallowed | Reports are kept for years (C-07, C-08) | pyHanko / verifier support for ML-DSA *(check)* |
| P-6 | Branch mTLS: issue ML-DSA client certificates to branch PCs (we control both ends, so this can happen before browsers) | Lab-controlled, so the easiest full PQ path | P-4; nginx/OpenSSL ≥ 3.5 (present) |
| P-7 | Public web certificates (portal, doctor): dual certificates (ECDSA + ML-DSA) once doctors' and patients' browsers accept ML-DSA (X3-R4 shows an ML-DSA-only server would lock them out) | Last, because we do not control the clients | browser support |
| P-8 | Retire the ECDSA root and issuing CA (revoke, publish final CRL, remove from trust stores) | Completes the migration | all above |

Costs to plan for: certificate chains grow from about 1.7 KB to about 20 KB (X3-R3), so check the branch links
(R7 / D-05); HSM or token support for ML-DSA keys (links to X2, not selected); retraining for the key ceremony.

## 6. Decision

**D-34**: keep **hybrid** X25519MLKEM768 first in nginx; do not offer pure ML-KEM; keep ECDSA certificates for now,
and follow the migration plan in section 5, starting with a post-quantum root (P-3). See `design-decisions.md`.
