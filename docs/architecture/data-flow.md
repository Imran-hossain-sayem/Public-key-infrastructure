# Data flows and trust boundaries (lab, proposed)

> Status: **design only.** It will be updated after each build phase.

```mermaid
flowchart LR
  PAT(["Patient / doctor<br/>(simulated by tester)"])
  BR(["Branch client<br/>BR-01 / BR-02"])
  OP(["CA operator +<br/>2nd approver"])
  VER(["Doctor / employer<br/>verifying a report"])

  subgraph TBW["TB-L1 · wan-net"]
    NGX["nginx<br/>TLS termination"]
  end
  subgraph TBH["TB-L2 · ho-net"]
    APP["app"]
    ST[("uploads store")]
    SIGN["pdf-signing"]
    ICA["issuing CA"]
    LOG[("security logs")]
  end
  subgraph TBO["TB-L5 · offline"]
    ROOT["root CA"]
  end

  PAT -- "DF-1 HTTPS (server auth)" --> NGX
  BR -- "DF-2 mTLS upload (synthetic registration)" --> NGX
  NGX -- "DF-3 proxied request + verified client DN/serial" --> APP
  APP -- "DF-4 store only if accepted" --> ST
  APP -- "DF-5 report → sign" --> SIGN
  SIGN -- "DF-6 signed PDF" --> APP
  APP -- "DF-7 download over HTTPS" --> NGX
  OP -- "DF-8 CSR + two approvals" --> ICA
  ICA -. "DF-9 issuing-CA CSR / cert via transfer volume" .-> ROOT
  ICA -- "DF-10 CRL + CA certs publish" --> NGX
  VER -- "DF-11 fetch CRL / verify page" --> NGX
  NGX -- "DF-12 access + rejection logs" --> LOG
  APP -- "DF-12" --> LOG
  ICA -- "DF-12 issuance / revocation / approval log" --> LOG
```

| Flow | Data | Crosses | Protection | Linked tests (planned) |
|---|---|---|---|---|
| DF-1 | Portal pages, report downloads | TB-L1 | TLS 1.3 / 1.2-strong, full chain, HSTS, redirect | TC-01, TC-02, TC-03, TC-09, TC-10, TC-17, TC-18 |
| DF-2 | Synthetic sample registrations | TB-L1 | mTLS, per-branch cert, CRL check, profile check | TC-06–TC-08, TC-11, TC-16, TC-19 |
| DF-3 | Request + client identity headers | TB-L1→TB-L2 | Only nginx can reach app; headers overwritten by nginx | TC-19 (header spoof check added in Phase 4) |
| DF-4 | Upload files + metadata | TB-L2 | Stored only after accepted mTLS; idempotency key | TC-06–TC-08, TC-11, TC-16 (count before/after) |
| DF-5/6 | Synthetic report PDF | TB-L2 | Cryptographic signature (PAdES via pyHanko) | TC-13, TC-14 |
| DF-7 | Signed PDF | TB-L1 | TLS | TC-13 |
| DF-8 | CSR, approval records | TB-L4 (CA) | Dual approval, policy checks, alert | TC-05, TC-15 |
| DF-9 | Issuing-CA CSR/cert (public) | TB-L5 | No network; transfer volume carries no private keys | TC-23 |
| DF-10/11 | CRL, CA certs (public, signed) | TB-L1/TB-L2 | Signed CRL; nextUpdate enforced | TC-11, TC-14, TC-21 |
| DF-12 | Security events (no keys, minimal identifiers) | TB-L2 | Append-only files, timestamps, event IDs | All negative tests |

**Known internal plaintext hop:** DF-3 (nginx → app) is plain HTTP inside `ho-net`. It's acceptable in the lab because
only head-office containers are on `ho-net` and branches can't reach it. It's recorded as a remaining risk, with re-encryption as a future option (decision D-12).
