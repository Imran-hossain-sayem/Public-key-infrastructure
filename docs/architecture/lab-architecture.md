# Lab architecture (proposed, pending approval of Phase 1)

> Status: **Phase 1 topology built and verified**: TC-24 ran on 2026-12-04 with 43/43 ISO checks passing.
> Phase 2: CA scripts built and rehearsed; the real CA waits for the student key ceremony. TLS, mTLS and signing (Phases 3–6) are still design only.
>
> **Phase 1 change from the Phase 0 draft:** the single "app" container is split into **`portal-app`** (patient and doctor portal)
> and **`upload-app`** (branch upload API). A flaw in one placeholder app can't touch the other's data, and the mTLS
> virtual host proxies only to `upload-app`. The split costs about 50 MB of extra RAM.

## 1. Topology

The lab runs on one Windows host using Docker Desktop (WSL 2). It has **five roles in separate containers**,
which exceeds the course minimum of three (CA, head-office server, branch client), plus an offline root.

```mermaid
flowchart TB
  subgraph HOST["Windows host: Docker Desktop (WSL 2). No lab root installed on host browser"]
    direction TB

    subgraph NONET["TB-L5 · network_mode: none (no network interface at all)"]
      ROOT["root-ca container<br/>runs ONLY via 'docker compose run --rm'<br/>for ceremonies, then exits (OFF)"]
      RV[("vol: root-ca-state<br/>root key (encrypted, passphrase)<br/>root cert · root CRL")]
      ROOT --- RV
    end

    XFER[("vol: ca-transfer<br/>public material only:<br/>issuing-CA CSR ⇄ signed cert, root CRL")]

    subgraph HONET["ho-net · internal: true (head office, no Internet egress)"]
      ICA["issuing-ca container<br/>OpenSSL CA · approval workflow<br/>no listening service"]
      IV[("vol: issuing-ca-state<br/>issuing key (encrypted) · index.txt<br/>serial · CRL · issuance log")]
      APP["portal-app (FastAPI)<br/>patient + doctor portal<br/>report verify page"]
      UAPP["upload-app (FastAPI)<br/>branch upload API"]
      UV[("vol: upload-store + app-logs")]
      SIGN["pdf-signing (pyHanko)<br/>per-pathologist signing certs"]
      ICA --- IV
      UAPP --- UV
    end

    PUB[("vol: pki-public<br/>root + issuing certs, CRLs")]

    subgraph BOTH["Head-office reverse proxy (on ho-net AND wan-net)"]
      NGX["nginx container<br/>portal / doctor / upload / ca .dhrubotara.test<br/>TLS 1.3 + 1.2-strong · HSTS · 80→443<br/>mTLS on upload vhost · ssl_crl"]
      NV[("vol: nginx-tls<br/>server key (0600) + chain")]
      NGX --- NV
    end

    subgraph WANNET["wan-net · internal: true (simulated branch WAN, can be cut)"]
      B1["branch-01 container<br/>upload client · BR-01 client cert"]
      B2["branch-02 container<br/>upload client · BR-02 client cert"]
      T["tester container<br/>openssl s_client · curl · testssl.sh<br/>untrusted 'rogue' CA for negative tests"]
    end
  end

  ROOT <-.->|"ceremony only: CSR in, cert out"| XFER
  ICA <-.->|"CSR out, cert in"| XFER
  ICA -- "publishes certs + CRL" --> PUB
  PUB -- "served at http://ca.dhrubotara.test/" --> NGX
  ICA -. "issues server cert (copied to nginx-tls)" .-> NV
  NGX -- "HTTP on ho-net only" --> APP
  NGX -- "HTTP on ho-net only<br/>+ verified client-cert headers" --> UAPP
  APP --- SIGN
  B1 -- "HTTPS + client cert (mTLS)" --> NGX
  B2 -- "HTTPS + client cert (mTLS)" --> NGX
  T -- "TLS / mTLS tests" --> NGX
```

### Why this shape
- **Root CA is truly offline.** `network_mode: none` gives the container no network interface. It's never
  started by `docker compose up` (Compose *profile* `ceremony`) and runs only for a documented ceremony, then exits.
  Public material moves through a dedicated transfer volume, which acts like removable media. No private key is in it.
- **Issuing CA is "online" but exposes nothing.** It's operated with `docker compose exec`. It publishes certs and
  CRLs to a public volume that nginx serves over HTTP at `ca.dhrubotara.test`. CRLs are signed, so HTTP is normal (RFC 5280 §4.2.1.13).
- **Two internal networks** make trust boundaries enforceable: branches can reach only nginx, never the app or CA.
  `internal: true` blocks Internet egress. A branch link failure is simulated with `docker network disconnect`.
- **Keys stay in Docker named volumes** (Linux filesystem, real `chmod 600`/`700`), not in the Windows project folder.
  The project folder contains scripts and profiles only.
- **No published host ports by default.** Tests and demos run from lab containers, so the lab root is never trusted on
  the everyday host browser (course spec §6). The containerized browser (D-11 b, profile `browser`, started only for TC-22 or the video) is the one
  exception: its relay publishes `127.0.0.1:6080` (loopback only). The host browser only *displays* that Firefox;
  the lab root is trusted inside the container, never on the host.

### Lab trust boundaries

| ID | Boundary | Enforced by | Maps to scenario |
|---|---|---|---|
| TB-L1 | Branch / tester (`wan-net`) ↔ nginx | TLS and mTLS at nginx; `wan-net` holds only nginx and clients | TB-1, TB-2 |
| TB-L2 | nginx ↔ head-office internals (`ho-net`) | Separate Docker network; branches aren't attached | TB-3, TB-4 |
| TB-L3 | App ↔ signing keys | Signing keys only in the `pdf-signing` volume | TB-4 |
| TB-L4 | Issuing CA ↔ other head-office services | No listening service; exec-only access; dual-approval workflow | TB-5 |
| TB-L5 | Offline root ↔ everything | `network_mode: none`; not running by default; transfer volume carries public material only | TB-6 |

## 2. Hostnames and name resolution

| Name | Resolves to | How | Purpose |
|---|---|---|---|
| `portal.dhrubotara.test` | nginx | Docker network alias on `wan-net` and `ho-net` | Patient portal (HTTPS) |
| `doctor.dhrubotara.test` | nginx | Docker network alias | Doctor portal and report verification (HTTPS) |
| `upload.dhrubotara.test` | nginx | Docker network alias | Branch upload API (**mTLS required**) |
| `ca.dhrubotara.test` | nginx | Docker network alias | CRL and CA-certificate publication (HTTP, read-only) |
| `wrong.dhrubotara.test` | nginx | Docker network alias | Hostname-mismatch test target (not in any SAN) |

Name resolution uses Docker's embedded DNS (127.0.0.11) inside the lab networks only. **No host `hosts`-file edits are needed.**

## 3. Keys and certificates: where each one lives

| Item | Container / volume | Public? | Notes |
|---|---|---|---|
| Root CA private key | `root-ca-state` (only mounted in `root-ca`) | **No** | Encrypted. The student types the passphrase interactively |
| Root CA certificate | `root-ca-state` → `ca-transfer` → `pki-public` | Yes | Trust anchor for lab containers only |
| Issuing CA private key | `issuing-ca-state` (only mounted in `issuing-ca`) | **No** | Encrypted. X2 would move it to a token |
| Issuing CA certificate | `issuing-ca-state` → `pki-public` | Yes | Served in the chain by nginx |
| Server key (portal/doctor/upload) | `nginx-tls` | **No** | Unencrypted for unattended restart; `0600`, root-only (trade-off) |
| Server certificate + chain | `nginx-tls` | Yes | SANs: the four `.test` names above minus `wrong.` |
| Branch client keys (BR-01, BR-02) | Each branch container's own volume | **No** | One identity per branch, never shared |
| Document-signing keys (per pathologist) | `pdf-signing` volume, PKCS#12 encrypted | **No** | Decision D-07 |
| CRL (issuing CA) | `issuing-ca-state` → `pki-public` → nginx `ssl_crl` | Yes | Pulled by nginx every `CRL_PULL_INTERVAL_SECONDS` |
| Rogue CA key + cert (negative tests) | `tester` container only | No (test-only) | Deliberately untrusted |

## 4. Container hardening (Phase 1)

| Control | Where | Why |
|---|---|---|
| `internal: true` on both networks | `ho-net`, `wan-net` | No gateway means no Internet egress and no published ports |
| No `ports:` anywhere | All services | Lab services are unreachable from the host LAN or Wi-Fi |
| `network_mode: none` + `ceremony` profile | `root-ca` | Offline root: not started by `up`, and no NIC when it does run |
| `cap_drop: [ALL]` | All except nginx | Least privilege |
| nginx keeps only `CHOWN, SETUID, SETGID, NET_BIND_SERVICE, DAC_OVERRIDE` | nginx | Master process binds :80/:443 and drops to the `nginx` user |
| `no-new-privileges` | All | Blocks setuid privilege escalation |
| Non-root user (uid 10001) + `read_only` root filesystem | `portal-app`, `upload-app` | Only the upload and log volumes are writable |
| `mem_limit` per container | All running services | Keeps the lab within the host's 7.8 GB RAM |
| `/stats` blocked at nginx | `upload.dhrubotara.test` | Internal upload counter isn't exposed to branches |

## 5. Lab vs real deployment (to state in the report)

| Aspect | Lab | Real Dhrubotara |
|---|---|---|
| Hosts | Containers on one laptop | Separate servers and branch PCs |
| Root offline | Container with no network, normally not running | Air-gapped machine in a safe |
| Key protection | Encrypted files in Docker volumes | TPM or token for the issuing CA (X2), HSM not available |
| WAN | Docker internal bridge network | Broadband plus VPN or Internet |
| Public portal trust | Private lab root in lab containers | Publicly trusted or licensed-CA server cert needed for patients |
