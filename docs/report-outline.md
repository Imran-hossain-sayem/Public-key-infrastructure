# Report outline (R16, course spec §11.1): 16 sections, 12–20 pages plus appendices

Each section lists where its content already exists in this repository, the page budget, and what the team still
has to write in its own words. Cite every source in **one** style (IEEE or APA) throughout. "Writer" is filled in
by the team (it also feeds section 15, "who did what").

| # | Section | Course asks for (Track 2) | Source in the repo | Pages | Still to write by the team | Writer |
|---|---|---|---|---|---|---|
| 1 | Executive summary | What we protected, main remaining risks, decisions management must take | `threat-model.md` §4 (highest remaining risks), this table's "decisions for management" below | 1 | The whole summary, in plain words for the board | |
| 2 | System, diagrams and assets | Real system and lab copy; A1 | `architecture/scenario-architecture.md`, `lab-architecture.md`, `data-flow.md`, `asset-inventory.md` | 2 | Export the mermaid diagrams as images; one paragraph per diagram | |
| 3 | Stakeholders | A2 | `stakeholder-register.md` | 1 | — | |
| 4 | Threat model and risks | STRIDE, two attack trees, the three attack classes; A3 | `threat-model.md` §1–§4 | 2.5 | Short text on how ratings were chosen | |
| 5 | AI-driven threat | Section 8 tasks 1–4 | `threat-model.md` §5, `approvals.md`, `tests/ai-social-engineering/roleplays.md`, E-19…E-26 | 1.5 | — | |
| 6 | Security design | CA hierarchy, certificate policy, TLS, mTLS, revocation, signing, keys, each with why it works | `certificate-policy.md` (≤ 3 pages, appendix), `tls-policy.md`, `renewal-and-revocation.md`, `report-signing.md`, `key-management.md` | 3 | "Why it works" sentence per control (chain validation, EKU, forward secrecy, downgrade sentinel) | |
| 7 | Standards and gaps | A5 | `standards-gap-analysis.md` | 1 | Tick the clause checklist | |
| 8 | Design decisions | A4, at least three trade-offs | `design-decisions.md` Part B (D-04, D-05, D-06, D-14, D-26, D-27 …) | 1.5 | Pick 4–6 for the report; others to the appendix | |
| 9 | Implementation | Build notes, certificate details (no private keys) | `build-log.md`, certificate fingerprints in B-xx entries, `docker-compose.yml` | 1.5 | Table of issued certificates (subject, serial, validity, SHA-256) | |
| 10 | Testing | A7 and the remaining risk | `test-plan.md`, `evidence/README.md` (E-01…E-26) | 2 | Remaining-risk paragraph; TC-22 result when run | |
| 11 | Legal analysis | Section 9, incl. what a failure means for patients, employers and Dhrubotara | `legal-analysis-research.md` (§8 is the failure table), `testing-authorization.md` | 2 | **Verify every law** (checklist §9) and rewrite in the team's words | |
| 12 | Ethical analysis | Section 10 | `ethical-analysis.md` | 1.5 | Agree the decision as a team; defend it in the viva | |
| 13 | Interactions and innovation | A6; what is our own work and why it is better | `interaction-matrix.md`, innovation statement draft below | 1 | Final innovation statement in the team's words | |
| 14 | Adaptation and reflection | R18; A9 | `adaptation-plan.md`, `learning-log.md` | 1 | **Each member writes their own learning-log rows** | |
| 15 | Resources, limits, conclusion, contributions | A8; who did what | `resources-register.md`, `lab-architecture.md` §5 (lab vs real) | 1 | Contributions table; conclusion | |
| 16 | References and appendices | Sanitized configurations, test evidence, Form B | `nginx/conf.d/`, `pki/profiles/`, `evidence/`, certificate policy | — | Form B (AI-use declaration), sanitized config excerpts | |

**Total ≈ 19–20 pages** before appendices; shorten sections 6 and 9 first if over 20.

## Decisions management must take (for section 1)

1. Buy publicly trusted / licensed-CA certificates for the **public portal** and the **pathologists' report signing**
   (gap G-5, legal analysis §4); keep the private CA for branches and internal services.
2. Name the three approvers and an **Eid / holiday roster** (approvals.md, ethics decision).
3. Replace the old branch PC on schedule (D-06).
4. Approve a log-retention period and a breach procedure with the legal deadline (legal analysis §3, AP-8).
5. Decide on backup of the CA keys (key-management open item).
6. Fund hardware tokens for CA and pathologist keys when the budget allows (X2, G-4).

## Innovation statement: draft for the team to rewrite

What we believe goes beyond a standard lab PKI (the team states which parts it designed and how AI help was used,
consistent with Form B):

- **Approvals that a cloned voice cannot fake:** issuance and revocation need Ed25519 signatures from two
  registered approvers over the exact request bytes, checked before the CA passphrase is even asked for, with a
  one-approver **reversible hold** for real emergencies (D-26, D-27; E-21…E-24).
- **A revocation rule that follows the reason:** a pathologist revoked for key compromise turns all their reports RED,
  while other reasons keep reports signed before revocation GREEN thanks to the trusted timestamp; a held signer
  shows AMBER (D-25).
- **Fail-closed only when it matters:** uploads stop on a **stale** CRL, not on a link failure, which keeps the
  24/7 emergency constraint (D-05, E-11…E-13).
- **A verify page a non-technical doctor can use** without any certificate software (D-24, TC-22).
