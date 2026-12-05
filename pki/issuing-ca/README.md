# Online issuing CA

**Status: Phase 2 scripts built and rehearsed (TC-27); the real issuing CA is created by the students' key ceremony ([runbook](../../docs/ceremonies/ca-key-ceremony.md)).**

- Runs in the `issuing-ca` container on the internal `ho-net` network. It has no listening service and is operated with `docker compose exec`.
- It issues server, branch-client and document-signing certificates using the profiles in `../profiles/`.
  `issue-cert.sh` enforces the issuance policy (`policy-check.sh`). Two signed approvals (decision D-09) are added in Phase 7.
- It keeps the OpenSSL CA database (`index.txt`, `serial`, `crlnumber`) and an issuance/revocation event log in the volume `issuing-ca-state`.
- It publishes its certificate and CRL to the `pki-public` volume, which nginx serves at `http://ca.dhrubotara.test/`.
- This folder holds documentation only. **No key, certificate or CA database file is committed here.**
