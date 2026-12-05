#!/usr/bin/env bash
# =====================================================================
# Phase 6 (R8): install an issued pathologist certificate in the signing volume.
#
#   bash scripts/pki/deploy-signing-cert.sh PATH-01
#
# Pipes the issued certificate (public) into `report-sign install-cert`, which checks: chain to Issuing CA 1
# and the PINNED lab root, OU=Pathology + CN, EKU exactly id-kp-documentSigning, and that the public key
# matches the CSR made by keygen. The encrypted key is not opened.
# =====================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
id="${1:-}"
[[ "$id" =~ ^PATH-[0-9]{2}$ ]] || { echo "usage: $0 PATH-nn" >&2; exit 1; }

echo "==> installing the issued $id certificate (public) in the signing volume"
docker compose exec -T -e ID="$id" issuing-ca sh -c 'cat "/ca/issuing/issued/$ID.cert.pem"' \
  | docker compose run --rm -T --no-deps pdf-signer report-sign install-cert "$id"
echo "==> $id can now sign reports."
