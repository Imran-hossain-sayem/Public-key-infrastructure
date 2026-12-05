# Standards and guides: comparison and gap analysis (R10, Template A5)

Nine standards or guides compared (course minimum 5). Clause references are given only where the team can point
to them in the document; **before submission, a team member opens each document and checks the clause and the
current version** (column "checked by" in §3). Rows G-1…G-7 are the gaps or conflicts (course minimum 3).

## 1. How each standard was applied

| # | Standard or guide | Topic used | How applied in the design | Evidence |
|---|---|---|---|---|
| S1 | **RFC 5280** (X.509 certificate and CRL profile) | Basic constraints, key usage, extended key usage, name constraints (§4.2.1.x); CRL profile (§5); path validation (§6) | CA certificates `CA:TRUE` with `pathlen:0` on the issuing CA; leaves `CA:FALSE`; EKU per profile (serverAuth, clientAuth, documentSigning, timeStamping); name constraints `dhrubotara.test`; signed CRLs with `nextUpdate` | TC-04, TC-16, TC-26, TC-11 |
| S2 | **RFC 8446** (TLS 1.3) | Version negotiation and downgrade protection in ServerHello (§4.1.3); 0-RTT replay (§2.3) | TLS 1.3 preferred; TLS 1.2 only as fallback; 0-RTT (early data) is not enabled in nginx | TC-09, TC-18 |
| S3 | **NIST SP 800-52 Rev. 2** (TLS guidelines) | TLS 1.3 support; TLS 1.2 only with ECDHE and AEAD suites; certificate and revocation checking | Only `ECDHE-ECDSA` with AES-GCM or ChaCha20 for 1.2; TLS 1.0/1.1 refused; CRL checking for clients | TC-09, TC-10, TC-18 |
| S4 | **NIST SP 800-57 Part 1 Rev. 5** (key management) | Comparable security strengths; cryptoperiods; key states and compromise recovery | P-384 for CA keys (192-bit strength), P-256 for leaves (128-bit); validity periods (D-04); key table and compromise steps (`key-management.md`) | TC-20, TC-23 |
| S5 | **CA/Browser Forum Baseline Requirements** (TLS server certificates) | Maximum validity; CA must not copy CSR extensions blindly; revocation duties | 90-day server certificates; profile sets all extensions, CSR extensions are ignored; revoke on request with approval | TC-26, TC-12 |
| S6 | **Mozilla Server Side TLS** guidelines ("Intermediate" profile) and **OWASP Transport Layer Security Cheat Sheet** | Recommended versions, suites, HSTS, redirect | Intermediate profile minus CBC and RSA suites (ECDSA certificate only); HSTS 1 year; HTTP → HTTPS | TC-17, TC-18 |
| S7 | **RFC 3161** (Time-Stamp Protocol) and **ETSI EN 319 142** (PAdES) | Trusted signing time; PDF signature formats | Lab TSA issues RFC 3161 tokens; pyHanko embeds them in a PAdES signature with CRLs | TC-13, TC-14 |
| S8 | **RFC 6797** (HSTS) | Strict-Transport-Security header | `max-age=31536000` on every HTTPS response | TC-17 |
| S9 | **Bangladesh CCA framework**: ICT Act 2006 (as amended), Information Technology (Certifying Authority) Rules 2010, CCA guidelines and the Bangladesh Root CA CPS | Who may issue certificates with legal effect | Used to decide where a private CA is enough and where a licensed CA is needed (G-5) | `legal-analysis-research.md` |

## 2. Gaps and conflicts (Template A5)

| ID | Standard | Clause or topic | How applied | Gap or conflict | How resolved |
|---|---|---|---|---|---|
| G-1 | CA/B Forum BR (S5) | Maximum validity of TLS server certificates (398 days today, falling in steps toward 47 days by 2029 under ballot SC-081; **check the current schedule**) | Benchmark for the portal certificate | Written for **public** CAs; a private CA is not bound by it, and the IT officers renew by hand | 90 days (D-04): inside every step of the schedule up to 2027, short enough to limit a stolen key, long enough for manual renewal with a 30-day warning (TC-12). Moving to ACME (X1) is in the adaptation plan when the limit reaches 47 days |
| G-2 | NIST SP 800-52 Rev. 2 (S3) vs. Mozilla Intermediate (S6) | Which TLS 1.2 suites are allowed | Both allow TLS 1.2 | NIST still accepts some CBC-mode suites; Mozilla Intermediate allows only AEAD suites but also includes DHE and RSA-certificate suites. The old branch PC needs TLS 1.0, which **both** forbid | Strictest common set: ECDHE + AEAD only, ECDSA certificate. The old PC is withdrawn from uploads instead of weakening the policy (D-06). Tested: TC-09, TC-10 |
| G-3 | RFC 5280 (S1) §6 / revocation checking | What to do when revocation status cannot be obtained | Leaves it to the relying party | Browsers usually **soft-fail** (accept); fail-closed can stop emergency work during link failures (course constraint: reports within 1 hour, 24/7) | Split decision (D-05): uploads fail **closed** only when the CRL is **stale** (48 h validity covers normal outages); reports show AMBER, never GREEN, when status is unknown. Tested: TC-21 |
| G-4 | SP 800-57 (S4) | Signing keys under the user's sole control; key backup | Pathologist key encrypted, password typed at use | In the lab the key sits in a Docker volume, not a personal token; anyone with host admin rights could copy the encrypted file | Accepted for the lab and stated in the report; real deployment: pathologist key on a smart card or token (X2 path). Password still required (D-23) |
| G-5 | CCA framework (S9) | Legal effect of a digital signature | Considered for report signing | A signature under a **private** CA may not have the legal effect of a signature under a CCA-**licensed** CA (see legal analysis); our root is not under the Bangladesh Root CA | Private CA kept for TLS, mTLS and internal integrity checks. For reports used in job and visa checks the team recommends pathologist certificates from a licensed CA in production; the design already uses one certificate per pathologist (D-07), so only the issuer changes |
| G-6 | RFC 3161 (S7) / ETSI EN 319 142 | Trusted timestamps for long-term validation | Lab TSA | Our TSA is trusted only inside the lab; a court or third party has no reason to trust its clock | Real deployment: use a timestamp service from a licensed CA. The lab still proves the mechanism (D-22, TC-14 back-dating case) |
| G-7 | RFC 6797 HSTS (S8) and HSTS preload | Preloading | HSTS header sent | `.test` names cannot be preloaded, so the very first visit is unprotected | Accepted in the lab. Real deployment: submit the public portal name to the preload list once HTTPS is stable |

## 3. Checklist for the team (before submission)

| Standard | Version / clause to confirm | Checked by | Date |
|---|---|---|---|
| RFC 5280 | §4.2.1.3, §4.2.1.9, §4.2.1.10, §4.2.1.12, §5, §6 | _(student name)_ | |
| RFC 8446 | §2.3, §4.1.3 | _(student name)_ | |
| NIST SP 800-52 Rev. 2 | sections on version support and cipher suites | _(student name)_ | |
| NIST SP 800-57 Part 1 Rev. 5 | security-strength table; cryptoperiods | _(student name)_ | |
| CA/B Forum BR | current maximum validity and the SC-081 schedule | _(student name)_ | |
| Mozilla Server Side TLS / OWASP TLS cheat sheet | current Intermediate profile | _(student name)_ | |
| RFC 3161, ETSI EN 319 142 | | _(student name)_ | |
| CCA documents | current titles on cca.gov.bd | _(student name)_ | |
