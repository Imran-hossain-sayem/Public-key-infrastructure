# Scenario architecture: Dhrubotara Diagnostics Ltd. (fictional)

> This is the **real-world scenario** from the course spec, §2. It is not the lab.
> The lab copy is in [lab-architecture.md](lab-architecture.md).
> All names, people and domains are fictional. The `.test` names are reserved under RFC 2606/RFC 6761.

**Organization:** central laboratory in Dhaka, three sample-collection branches, ~140 staff
(12 pathologists, ~70 technicians, 2 IT officers), ~1,200 samples a day, ~40,000 portal patients,
~300 referring doctors, and corporate clients.

## 1. As-is (current state, with the weaknesses from the scenario)

The `W-n` labels are the scenario weaknesses. Each one maps to threats in `threat-model.md` (Phase 8).

```mermaid
flowchart LR
  subgraph INET["TB-1 · Internet (untrusted)"]
    PAT["Patients<br/>(phones, browsers)"]
    DOC["Referring doctors"]
    EMP["Employers / corporate clients"]
    ATK(["Attacker"])
  end

  subgraph BR["TB-2 · Branches x3 (semi-trusted, broadband drops weekly)"]
    BPC["Branch PCs<br/>shared password  W-1"]
    OLD["Old branch PC<br/>TLS 1.0 only  W-4"]
  end

  subgraph HO["Head office, Dhaka"]
    subgraph DMZ["TB-3 · Internet-facing services"]
      PORTAL["Patient portal<br/>self-signed cert  W-2<br/>TLS 1.0 + weak ciphers  W-4"]
      DPORT["Doctor portal"]
      UPL["Branch upload service<br/>plain HTTP  W-1"]
    end
    subgraph INT["TB-4 · Internal network"]
      LIS["Laboratory system /<br/>report server"]
      PDF["PDF reports<br/>scanned signature image  W-5"]
      SHARE[("Shared network drive<br/>portal private key  W-3")]
    end
    ADM["Remote administration<br/>2 IT officers"]
  end

  PAT -- "HTTPS, users told to click through warning" --> PORTAL
  DOC -- "HTTPS" --> DPORT
  BPC -- "HTTP + shared password" --> UPL
  OLD -- "TLS 1.0" --> PORTAL
  UPL --> LIS
  LIS --> PDF
  PDF -- "download" --> PORTAL
  PDF -- "forwarded via messaging apps" --> DOC
  DOC -. "forwards report" .-> EMP
  SHARE -. "key read by anyone with share access" .-> PORTAL
  ADM -- "server settings, credentials" --> INT
  ATK -. "edited report  (incident 2026)" .-> EMP
  ATK -. "AI-cloned voice call: send cert files  (incident 2026)" .-> ADM
```

**Incidents (course spec §2):** in 2025 the portal certificate expired and the portal was down for about a day (W-6: no tracking).
In early 2026 an edited "normal" report reached an employer. In 2026 a suspected AI-cloned voice asked for "the server certificate files".

**Constraints:** small budget (open source preferred); TPM on newer servers, no HSM; two IT officers with no PKI experience;
emergency reports must be available within one hour, 24×7, even when branch links fail; one old branch PC can't be upgraded until next year;
reports are used for job and visa medicals, so forgery has legal and financial consequences.

## 2. Target state (what the design proposes for the real organization)

```mermaid
flowchart LR
  subgraph INET["TB-1 · Internet (untrusted)"]
    PAT["Patients"]
    DOC["Referring doctors"]
    EMP["Employers"]
  end

  subgraph BR["TB-2 · Branches x3"]
    BPC["Branch PC / upload client<br/>own branch client cert + key<br/>(EKU clientAuth)"]
    QUEUE[("Encrypted local<br/>retry queue")]
    GW["Branch TLS gateway<br/>(mitigation for old PC)"]
    OLD["Old branch PC<br/>(LAN only, never on Internet)"]
  end

  subgraph HO["Head office"]
    subgraph DMZ["TB-3 · Reverse proxy (TLS 1.3 preferred, 1.2 strong only)"]
      RP["Nginx<br/>server cert + key (EKU serverAuth)<br/>HSTS · HTTP→HTTPS · full chain"]
      CRLP["CRL publication point<br/>(HTTP, signed CRL)"]
    end
    subgraph INT["TB-4 · Internal"]
      APP["Portal / doctor portal /<br/>upload API"]
      LIS["Laboratory system"]
      SIGN["Report signing service<br/>per-pathologist signing certs<br/>(EKU documentSigning)"]
    end
    subgraph CAZ["TB-5 · CA zone (2 IT officers, dual approval)"]
      ICA["Online issuing CA<br/>key in TPM / token<br/>CA database · CRL"]
      APPROVE["Approval workflow<br/>+ issuance alerting"]
    end
  end

  subgraph OFF["TB-6 · Offline (air-gapped, normally powered OFF)"]
    ROOT["Root CA<br/>key encrypted, offline backup"]
  end

  PAT -- "HTTPS (server auth)" --> RP
  DOC -- "HTTPS" --> RP
  BPC -- "mTLS (client + server auth)" --> RP
  BPC <--> QUEUE
  OLD -- "LAN" --> GW
  GW -- "mTLS" --> RP
  RP --> APP
  APP --> LIS
  LIS --> SIGN
  SIGN -- "signed PDF" --> APP
  DOC -. "verify signature (PDF reader / verify page)" .-> CRLP
  EMP -. "verify forwarded report" .-> CRLP
  ICA -- "publish CRL" --> CRLP
  APPROVE -- "two distinct approvals" --> ICA
  ROOT -. "signs issuing-CA cert (offline transfer, removable media)" .-> ICA
```

**Trust anchor distribution in the real organization:** branch devices and staff machines get the root certificate
through managed configuration. Public patients' browsers **will not** trust a private root, so the real public
portal needs a publicly trusted (or licensed-CA) server certificate. This gap is recorded for R10/R14 (see
`standards-gap-analysis.md` and `legal-analysis-research.md`, Phase 8). In the lab, the private root is trusted
only inside lab containers.

## 3. Trust boundaries (scenario)

| ID | Boundary | Crossed by | Main protection (target) |
|---|---|---|---|
| TB-1 | Internet ↔ head-office reverse proxy | Patient, doctor and employer traffic | TLS 1.3/1.2-strong, HSTS, trusted chain |
| TB-2 | Branch ↔ head office (broadband WAN) | Sample registrations, scanned forms | mTLS with per-branch certificates; local encrypted queue |
| TB-3 | Reverse proxy ↔ internal apps | Proxied requests and verified client identity | Proxy-only network path; identity headers set only by the proxy |
| TB-4 | Internal apps ↔ lab system / signing | Results, reports | Role-based access; signing keys held by the signing service |
| TB-5 | CA zone ↔ everything else | CSRs, issued certs, CRLs | Dual approval; key never leaves the CA; issuance log and alerts |
| TB-6 | Offline root ↔ issuing CA | Issuing-CA CSR and cert, root CRL | Air gap; powered on only for documented ceremonies |
