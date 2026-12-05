#!/usr/bin/env bash
# =====================================================================
# Phase 6 (R8): hand a pathologist's CSR to the issuing CA.
#
# Before this, the PATHOLOGIST (a student) creates the encrypted key + CSR in their own PowerShell:
#   docker compose run --rm pdf-signer report-sign keygen PATH-01
# Then (Git Bash):
#   bash scripts/pki/request-signing-cert.sh PATH-01
# Then (STUDENT, ISSUING passphrase), PowerShell:
#   docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --profile doc-signing --csr /ca/issuing/requests/PATH-01.csr.pem --cn PATH-01
# Then: bash scripts/pki/deploy-signing-cert.sh PATH-01
#
# Only the CSR (public) is copied. The key stays in the pdf-signing-keys volume and is never read here.
# NOTE (Phase 7): issue-cert.sh / revoke-cert.sh now need an approved request (--approval REQ-...);
# the commands above show how this step was run before Phase 7. See docs/approvals.md.
# =====================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
id="${1:-}"
[[ "$id" =~ ^PATH-[0-9]{2}$ ]] || { echo "usage: $0 PATH-nn" >&2; exit 1; }

echo "==> copying the $id CSR (public) from the signing volume to the issuing CA"
docker compose run --rm -T --no-deps pdf-signer cat "/signing/$id/request.csr" \
  | docker compose exec -T -e ID="$id" issuing-ca sh -c 'umask 022; cat > "/ca/issuing/requests/$ID.csr.pem"'
docker compose exec -T -e ID="$id" issuing-ca sh -c '
  f="/ca/issuing/requests/$ID.csr.pem"
  openssl req -in "$f" -noout -verify 2>&1 | tail -n1
  printf "public-key SHA-256: "; openssl req -in "$f" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d" " -f1'
echo "==> done. Compare the SHA-256 with what keygen printed, then a student issues the certificate."
