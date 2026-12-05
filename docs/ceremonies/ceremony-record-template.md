# CA key ceremony record

> Copy this template, fill it in **by hand or in a private copy during the ceremony**, and sign it.
> It contains **public values only**. **Never write a passphrase here.**
> The completed record is evidence for R4 and R9 (give it an E-xx label in `evidence/README.md`).

| Field | Value |
|---|---|
| Date and time (local) | |
| Location / computer | |
| Operator (name, ID) | |
| Witness (name, ID) | |
| Lab commit (`git rev-parse --short HEAD`) | |
| `docker compose ps` checked: root-ca not running | ☐ |

## Passphrase custody (who, not what)

| Passphrase | Held by | Storage method | Backup held by |
|---|---|---|---|
| Root CA | | | |
| Issuing CA | | | |

## Step 1: root CA (`root-init.sh`)

| Item | Value |
|---|---|
| Subject | |
| Serial | |
| Not before / not after | |
| **SHA-256 fingerprint** | |

## Step 2: issuing-CA request (`issuing-init.sh`)

| Item | Value |
|---|---|
| Subject | |
| **Public-key SHA-256** | |

## Step 3: issuing-CA certificate (`root-sign-issuing.sh`)

| Item | Value |
|---|---|
| Fingerprint typed matched step 2 | ☐ |
| Serial | |
| Not before / not after | |
| **SHA-256 fingerprint** | |

## Steps 4–7

| Step | Done | Notes |
|---|---|---|
| 4. `issuing-install.sh`: root fingerprint matched step 1 | ☐ | |
| 5. `gen-crl.sh`: first CRL number and nextUpdate | ☐ | |
| 6. `install-trust-anchor.sh`: all three clients OK | ☐ | |
| 7. TC-23 result (pass/fail counts) | ☐ | |
| 7. TC-25 result (pass/fail counts) | ☐ | |

## Deviations and errors

| Time | What happened | Action taken |
|---|---|---|
| | | |

## Signatures

| Role | Name | Signature | Date |
|---|---|---|---|
| Operator | | | |
| Witness | | | |
