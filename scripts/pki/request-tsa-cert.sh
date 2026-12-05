#!/usr/bin/env bash
# =====================================================================
# Phase 6 (D-22): create the TSA service key + CSR INSIDE the tsa container and hand the CSR to the issuing CA.
#
#   bash scripts/pki/request-tsa-cert.sh
#
# * ECDSA P-256 service key at tsa:/tsa/tls/tsa.key (0600, owned by the tsa user, unencrypted so the TSA
#   answers unattended: same trade-off as the nginx key, D-08). Never read or printed by this script.
# * Refuses to replace an existing key.
# Next (STUDENT, ISSUING passphrase), PowerShell:
#   docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --profile tsa --csr /ca/issuing/requests/TSA-01.csr.pem --cn TSA-01
# then: bash scripts/pki/deploy-tsa-cert.sh
# NOTE (Phase 7): issue-cert.sh / revoke-cert.sh now need an approved request (--approval REQ-...);
# the commands above show how this step was run before Phase 7. See docs/approvals.md.
# =====================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

echo "==> generating the TSA key and CSR inside the tsa container (key stays in /tsa/tls)"
docker compose exec -T tsa sh -c '
  set -e; umask 077; mkdir -p /tsa/tls
  if [ -s /tsa/tls/tsa.key ]; then echo "ERROR: /tsa/tls/tsa.key already exists. Not replacing it." >&2; exit 1; fi
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out /tsa/tls/tsa.key
  chmod 600 /tsa/tls/tsa.key
  openssl req -new -key /tsa/tls/tsa.key -subj "/CN=TSA-01" -out /tsa/tls/tsa.csr
  chmod 644 /tsa/tls/tsa.csr'
echo "==> copying the CSR (public) to the issuing CA"
docker compose exec -T tsa cat /tsa/tls/tsa.csr \
  | docker compose exec -T issuing-ca sh -c 'umask 022; cat > /ca/issuing/requests/TSA-01.csr.pem'
docker compose exec -T issuing-ca sh -c '
  f=/ca/issuing/requests/TSA-01.csr.pem
  openssl req -in "$f" -noout -verify 2>&1 | tail -n1
  printf "public-key SHA-256: "; openssl req -in "$f" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d" " -f1'
echo "==> done. A student now issues the TSA certificate (ISSUING passphrase); see the header of this script."
