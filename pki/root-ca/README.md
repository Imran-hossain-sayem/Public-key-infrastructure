# Offline root CA

**Status: Phase 2 scripts built and rehearsed (TC-27); the real root is created by the students' key ceremony ([runbook](../../docs/ceremonies/ca-key-ceremony.md)).**

- Runs in the `root-ca` container with `network_mode: none` (no network interface) under the Compose profile `ceremony`.
  It isn't started by `docker compose up`.
- It's used only for documented ceremonies: creating the root, signing the issuing-CA certificate, and issuing the root CRL.
- The private key lives only in the Docker volume `root-ca-state`, encrypted with a passphrase that **a student types at the OpenSSL prompt**.
  The passphrase isn't stored in any file, script, chat or AI tool.
- Only public material (the issuing-CA CSR in, its certificate and the root CRL out) crosses the `ca-transfer` volume.
- This folder holds documentation only. **No key, certificate or CA database file is committed here.**
