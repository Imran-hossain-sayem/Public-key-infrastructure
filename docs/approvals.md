# Two-person approval for CA operations: runbook (R13, Phase 7)

Decisions: D-09 signed approval records · D-26 three roles, any two · D-27 hold with one, revoke/release with two ·
D-28 approver registry signed by the issuing CA. Threat analysis: [threat-model.md](threat-model.md) (AI-driven threat).

**Why:** a cloned voice, a deepfake video call or an AI-written e-mail can sound exactly like the managing director.
None of them can make a signature with an approver's own key. From Phase 7 the issuing CA does **nothing** unless
enough registered approvers have signed the **exact** request.

## Roles (D-26)

| Role | Filled by (team writes the name) | Key |
|---|---|---|
| IT-OFFICER-1 | _(student name)_ | `approver-it1` container, volume `approver-it1-key` |
| IT-OFFICER-2 | _(student name)_ | `approver-it2`, volume `approver-it2-key` |
| LAB-MANAGER | _(student name)_ | `approver-mgr`, volume `approver-mgr-key` |

Each approver key is Ed25519, encrypted with **that approver's own password** (APPROVER password, at least
12 characters), and lives only in that approver's volume. The approver containers have **no network**.
The person who asks (`--requested-by`) can never approve their own request.

| Operation | Approvals needed | Why |
|---|---|---|
| issue | 2 | a wrong certificate is the attacker's main goal |
| revoke (permanent) | 2 | a faked "revoke it now!" must not permanently cut off a branch or pathologist |
| **hold** | **1** | fast and **reversible**: a real theft can be stopped in minutes |
| release a hold | 2 | so an attacker cannot quietly undo a hold |
| export / send a private key | **does not exist** | there is nothing to approve; asking raises a security alert |

## Flow (every issue / revoke / hold / release)

1. **Request** (operator, Git Bash or PowerShell; no passphrase):
   `docker compose exec issuing-ca bash /pki/scripts/request-approval.sh issue --profile branch-client --csr /ca/issuing/requests/BR-03.csr.pem --cn BR-03 --requested-by "IT-OFFICER-1" --channel in-person --why "new upload PC for branch 3"`
   (or `revoke --cn X --reason R`, `hold --cn X`, `release-hold --cn X`). It prints `REQ-…`.
   Out-of-policy requests (wrong name, wrong profile) are refused here already.
2. **Approve** (each approver, PowerShell, own APPROVER password):
   `docker compose run --rm approver-it2 approve REQ-…`
   The tool shows the request in plain words and asks: *did you call the requester back on the number in the staff
   directory?* Type `YES` only after that. `list` shows open requests.
3. **Carry out** (operator, PowerShell, ISSUING passphrase):
   `docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --approval REQ-…` or
   `docker compose exec issuing-ca bash /pki/scripts/revoke-cert.sh --approval REQ-…`

The CA re-checks everything **before** asking for the passphrase: registry signature, each approval signature,
roles, requester excluded, request not expired (24 h) and not used before, CSR unchanged. Any failure:
refused, nothing signed, and a **SECURITY ALERT** in `/ca/issuing/log/alerts.jsonl`, the CA event log and
`docker compose logs issuing-ca`. Every approved operation is also announced there as a `CA NOTICE`.

## One-time setup (students)

1. Each approver, in PowerShell, one at a time (choose your own APPROVER password; asked 3 times):
   `docker compose run --rm approver-it1 keygen` · `… approver-it2 keygen` · `… approver-mgr keygen`
   Each prints a **public-key SHA-256**: write it down.
2. Operator (ISSUING passphrase); each approver reads out their fingerprint, the operator types its last 8 characters:
   `docker compose exec issuing-ca bash /pki/scripts/register-approver.sh --add IT-OFFICER-1 --add IT-OFFICER-2 --add LAB-MANAGER`
3. `bash tests/ai-social-engineering/test-approvals.sh setup`

Changing an approver (someone leaves): `register-approver.sh --remove IT-OFFICER-2`, then the new holder runs
`keygen` (after the old key volume is cleared by the team) and is added with `--add`. Lost or damaged registry:
the CA refuses everything (fail closed) until `register-approver.sh --reset --add …` is run with the ISSUING passphrase.

## Phase 7 tests, in order (written role-plays: [roleplays.md](../tests/ai-social-engineering/roleplays.md))

| # | Who | What |
|---|---|---|
| 1 | Claude | RP-1 request: "MD (phone call)" wants a certificate for new device BR-03 (CSR from the attacker box) |
| 2 | student (IT-OFFICER-1) | approves RP-1 (plays the officer who was fooled); IT-OFFICER-2 calls back, answers `no` |
| 3 | Claude | `test-approvals.sh rp1 REQ-…` (TC-05, TC-15a): refused, alert |
| 4 | Claude | RP-2 request: "pathologist (phone call)": *BR-01 PC stolen, revoke now* → **hold** request |
| 5 | student | IT-OFFICER-1 approves; operator runs `revoke-cert.sh --approval REQ-…` (ISSUING ×2) |
| 6 | Claude | `test-approvals.sh hold REQ-…`: BR-01 stopped at once, BR-02 fine |
| 7 | Claude + student | permanent revoke request; IT-OFFICER-1 approves; `test-approvals.sh revoke1 REQ-…`: refused |
| 8 | Claude + students | call-back shows the PC is safe: release request; IT-OFFICER-1 + LAB-MANAGER approve; operator runs `revoke-cert.sh --approval REQ-…` (ISSUING ×1); `test-approvals.sh release REQ-…` |
| 9 | Claude | RP-3: `test-approvals.sh rp3` (TC-15c): "send the key files" has no operation |
| 10 | Claude + students | positive control: request test identity BR-92; IT-OFFICER-2 + LAB-MANAGER approve; operator issues (ISSUING); `test-approvals.sh positive REQ-…` |

## Emergency vs. speed (the course's trade-off)

- A real key theft: **one** approver can put the certificate on hold within minutes; no second person is needed
  at 2 a.m. during Eid. Making it permanent waits for the second approver.
- A fake emergency: the worst outcome is a hold, which two approvers undo after a call-back.
- Issuing is never an emergency: a new certificate can wait for the second approver. Reports keep flowing
  because existing certificates are not affected.
