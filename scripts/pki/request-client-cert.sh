#!/usr/bin/env bash
# =====================================================================
# Phase 4, step A: create a branch device key + CSR ON THE DEVICE and hand the CSR to the issuing CA.
#
#   bash scripts/pki/request-client-cert.sh BR-01     # key in branch-01 volume (/branch/tls/)
#   bash scripts/pki/request-client-cert.sh BR-02     # key in branch-02 volume (/branch/tls/)
#   bash scripts/pki/request-client-cert.sh BR-90     # reserved TEST identity, key in tester volume
#                                                     # (/tester/br-90/), used only for TC-08 (expired)
#   bash scripts/pki/request-client-cert.sh BR-91     # reserved TEST identity (/tester/br-91/), TC-12 (short-lived)
#   bash scripts/pki/request-client-cert.sh BR-02 --rekey
#                                                     # Phase 5 RE-KEY (after revocation, or at renewal): the old
#                                                     # key and certificate are moved, unread, to <dir>/retired/<time>/
#                                                     # and a NEW key is generated. The old key is never reused.
#
# * ECDSA P-256 key generated inside the device container. It never leaves that volume, and this
#   script never reads or prints it (0600).
# * Only the CSR (public) is copied, through the host, to /ca/issuing/requests/<id>.csr.pem.
# * Refuses to replace an existing key unless --rekey is given (Phase 5 renewal / re-key path).
#
# Next (STUDENT, ISSUING passphrase), one line in PowerShell:
#   docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --profile branch-client --csr /ca/issuing/requests/BR-01.csr.pem --cn BR-01
#   (BR-90 only: add --test-expired)
# NOTE (Phase 7): issue-cert.sh / revoke-cert.sh now need an approved request (--approval REQ-...);
# the commands above show how this step was run before Phase 7. See docs/approvals.md.
# =====================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

id="${1:-}" rekey="${2:-}"
case "$id" in
  BR-01) svc=branch-01 dir=/branch/tls ;;
  BR-02) svc=branch-02 dir=/branch/tls ;;
  BR-90|BR-91) svc=tester dir="/tester/$(echo "$id" | tr 'A-Z' 'a-z')" ;;
  *) echo "usage: $0 BR-01|BR-02|BR-90|BR-91 [--rekey]" >&2; exit 1 ;;
esac
case "$rekey" in ""|--rekey) ;; *) echo "unknown option '$rekey' (only --rekey)" >&2; exit 1 ;; esac

echo "==> generating the $id device key and CSR inside $svc (key stays in $dir)"
docker compose exec -T -e DIR="$dir" -e ID="$id" -e REKEY="$rekey" "$svc" sh -c '
  set -e; umask 077; mkdir -p "$DIR"
  if [ -s "$DIR/client.key" ]; then
    if [ "$REKEY" != --rekey ]; then echo "ERROR: $DIR/client.key already exists. Not replacing it (use --rekey to retire it)." >&2; exit 1; fi
    old="$DIR/retired/$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p "$old"
    for f in client.key client.csr client.pem client-chain.pem; do [ -e "$DIR/$f" ] && mv "$DIR/$f" "$old/"; done
    echo "    re-key: old key and certificate moved (not read) to $old; the device has no usable certificate until the new one is deployed"
  fi
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$DIR/client.key"
  chmod 600 "$DIR/client.key"
  # The CA ignores this subject (it sets its own); it is only a label for the request.
  openssl req -new -key "$DIR/client.key" -subj "/CN=$ID" -out "$DIR/client.csr"
  chmod 644 "$DIR/client.csr"'

echo "==> copying the CSR (public) to the issuing CA"
docker compose exec -T "$svc" cat "$dir/client.csr" \
  | docker compose exec -T -e ID="$id" issuing-ca sh -c 'umask 022; cat > "/ca/issuing/requests/$ID.csr.pem"'
docker compose exec -T -e ID="$id" issuing-ca sh -c '
  f="/ca/issuing/requests/$ID.csr.pem"
  openssl req -in "$f" -noout -verify 2>&1 | tail -n1
  printf "public-key SHA-256: "; openssl req -in "$f" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d" " -f1'
echo "==> done. A student now issues the certificate (ISSUING passphrase); see the header of this script."
