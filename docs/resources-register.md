# Resources register (Template A8)

Tools, standards and other sources the project used, why each was chosen, and its limits.
Generative AI use is also declared in **Form B** (course spec §11.4).

## Tools

| Resource | Type | Used for | Why chosen | Limitations |
|---|---|---|---|---|
| Docker Desktop (WSL 2 backend) + Docker Compose | Container platform | The isolated lab: 15 services, internal networks, named volumes | Lighter than VMs on a 7.8 GB RAM laptop; whole lab in one file; true no-network root (`network_mode: none`) (D-01) | One host runs everything, so a host administrator can reach every volume; subscription terms for commercial use |
| Alpine Linux 3.22 | Base image | All service containers | Small, current OpenSSL 3.5 | musl / busybox differences (e.g. `wget` altered binary bodies, B-19) |
| OpenSSL 3.5 | Cryptographic toolkit | Both CAs, CSRs, CRLs, TSA (`openssl ts`), approval signatures (Ed25519), TLS tests (`s_client`) | Standard, scriptable, supports ML-KEM hybrid groups (X3) | Command-line only; easy to misuse without profiles and checks |
| nginx 1.28 | Web server / reverse proxy | TLS, mTLS, CRL checking, HSTS, redirects | Widely used, fine-grained TLS settings, `ssl_crl` | CRL reload needs a reload (watcher, D-19); no OCSP for client certificates |
| Python 3.13 + FastAPI + Uvicorn | Web framework | Placeholder portal, upload service, verify page | Small and readable | Placeholder apps only, not a lab system |
| pyHanko (with pyhanko-certvalidator) | PDF signing library | PAdES signatures with timestamps; verification | Open source, supports PAdES and RFC 3161 | Synchronous API needed a thread pool in FastAPI (B-19) |
| nmap (`ssl-enum-ciphers` script) and `openssl s_client` | TLS scanner | TC-18 policy scan, downgrade tests (TC-09, TC-10) | Standard, runs inside the lab's `tester` container only | Unprivileged TCP-connect scan; results depend on the client's OpenSSL build |
| Firefox ESR + Xvfb + noVNC | Browser in a container | TC-22 and the demonstration (D-11 b) | Lab root stays out of the students' own browsers (course rule) | Viewer on loopback only; heavy image (318 MB) |
| Git | Version control | Code and docs; secret scan (TC-20) | Standard | Must never hold keys (`.gitignore`, scan) |
| Claude Code (AI coding assistant) | Generative AI | Writing scripts, tests and documents; running tests that need no secret | Speed; explains steps in plain words | Never shown keys or passphrases; every result checked by running tests; law sources to be verified by students (D-30); declared in Form B |

## Standards and guides

| Resource | Type | Used for | Why chosen | Limitations |
|---|---|---|---|---|
| RFC 5280 | Standard | Certificate and CRL profiles | The X.509 reference | Leaves revocation failure behaviour open (G-3) |
| RFC 8446 | Standard | TLS 1.3 policy | Defines TLS 1.3 and its downgrade protection | |
| NIST SP 800-52 Rev. 2 | Guidance | TLS policy | Authoritative and specific | Written for US government systems; allows some CBC suites (G-2) |
| NIST SP 800-57 Part 1 Rev. 5 | Guidance | Key sizes, cryptoperiods, key lifecycle | Authoritative on key management | Assumes hardware protection we do not have (G-4) |
| CA/Browser Forum Baseline Requirements | Industry rules | Benchmark for server certificate lifetime and CA conduct | What browsers require of public CAs | Written for public CAs (G-1) |
| Mozilla Server Side TLS; OWASP TLS Cheat Sheet | Guidance | Cipher suites, HSTS | Practical and current | Change often; check the version |
| RFC 3161; ETSI EN 319 142 (PAdES) | Standards | Timestamps and PDF signatures | Required for long-term report validity | Our lab TSA is not trusted outside the lab (G-6) |
| RFC 6797 | Standard | HSTS | | No preload for `.test` (G-7) |
| Bangladesh CCA documents, ICT Act 2006 | Law / regulation | Legal effect of signatures | Required by the course | See legal analysis; to be verified |

## Course and other sources

| Resource | Type | Used for | Limitations |
|---|---|---|---|
| CSE487 Mini Project specification (Track 2) | Course document | Requirements R1–R18, templates | The Brief and Rubric overrides it |
| Lectures CySec3–CySec18, LW1–LW3, Lecture 11 (ACM Code) | Course lectures | Threat modelling, PKI, TLS, law, ethics | Lecture summaries, not legal texts |
| News and law-firm articles listed in `legal-analysis-research.md` | Secondary sources | Finding current Bangladeshi laws | Must be checked against the official texts |
