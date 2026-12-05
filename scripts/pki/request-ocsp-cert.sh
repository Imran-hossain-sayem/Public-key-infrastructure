#!/usr/bin/env bash
# =====================================================================
# Extension X6 (D-35): create the OCSP responder's DELEGATED key + CSR INSIDE the ocsp-responder container and
# hand the CSR (public) to the issuing CA.
#
#   bash scripts/pki/request-ocsp-cert.sh
#
# * ECDSA P-256 service key at ocsp-responder:/ocsp/tls/ocsp.key (0600, owned by the ocsp user, unencrypted so the
#   responder answers unattended: same trade-off as nginx and the TSA, D-08 / D-22). Never read or printed here.
# * Refuses to replace an existing key.
# Next (two-person rule, Phase 7):
#   docker compose exec issuing-ca bash /pki/scripts/request-approval.sh issue --profile ocsp \
#       --csr /ca/issuing/requests/OCSP-01.csr.pem --cn OCSP-01 --requested-by ... --channel ... --why ...
#   two approvers:  docker compose run --rm approver-<it1|it2|mgr> approve REQ-...
#   STUDENT (ISSUING passphrase): docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --approval REQ-...
# then: bash scripts/pki/deploy-ocsp-cert.sh
# =====================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

echo "==> generating the OCSP responder key and CSR inside the ocsp-responder container (key stays in /ocsp/tls)"
docker compose exec -T ocsp-responder sh -c '
  set -e; umask 077; mkdir -p /ocsp/tls
  if [ -s /ocsp/tls/ocsp.key ]; then echo "ERROR: /ocsp/tls/ocsp.key already exists. Not replacing it." >&2; exit 1; fi
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out /ocsp/tls/ocsp.key
  chmod 600 /ocsp/tls/ocsp.key
  openssl req -new -key /ocsp/tls/ocsp.key -subj "/CN=OCSP-01" -out /ocsp/tls/ocsp.csr
  chmod 644 /ocsp/tls/ocsp.csr'
echo "==> copying the CSR (public) to the issuing CA"
docker compose exec -T ocsp-responder cat /ocsp/tls/ocsp.csr | tr -d '\r' \
  | docker compose exec -T issuing-ca sh -c 'umask 022; cat > /ca/issuing/requests/OCSP-01.csr.pem'
docker compose exec -T issuing-ca sh -c '
  f=/ca/issuing/requests/OCSP-01.csr.pem
  openssl req -in "$f" -noout -verify 2>&1 | tail -n1
  printf "public-key SHA-256: "; openssl req -in "$f" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d" " -f1'
echo "==> done. Next: an approval request for profile ocsp, two approvals, then a student issues it (see the header)."
