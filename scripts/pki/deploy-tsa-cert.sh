#!/usr/bin/env bash
# =====================================================================
# Phase 6 (D-22): install the issued TSA-01 certificate in the tsa container.
#
#   bash scripts/pki/deploy-tsa-cert.sh
#
# Copies ONLY public material (TSA certificate, issuing CA, root). Before installing it checks, inside the
# tsa container, that:
#   * the root is the ceremony root (pinned SHA-256 from docker-compose.yml, LAB_ROOT_SHA256)
#   * the certificate chains to it with OpenSSL purpose timestampsign (critical EKU timeStamping, RFC 3161)
#   * its public key matches the TSA key (derived public key only; the key is never printed)
# =====================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
PIN="$(sed -n 's/^ *LAB_ROOT_SHA256: *"\([0-9A-F:]*\)".*/\1/p' docker-compose.yml | head -n1)"
[ -n "$PIN" ] || { echo "ERROR: LAB_ROOT_SHA256 not found in docker-compose.yml" >&2; exit 1; }

echo "==> fetching TSA-01 certificate, issuing CA and root (public)"
{ docker compose exec -T issuing-ca cat /ca/issuing/issued/TSA-01.cert.pem
  docker compose exec -T issuing-ca cat /ca/issuing/certs/issuing-ca.cert.pem
  docker compose exec -T issuing-ca cat /ca/issuing/certs/root-ca.cert.pem; } \
| docker compose exec -T -e PIN="$PIN" tsa sh -c '
  set -e; umask 022; cd /tsa/tls
  cat > bundle.new
  awk "/BEGIN CERTIFICATE/{n++} n==1" bundle.new > tsa.pem.new
  awk "/BEGIN CERTIFICATE/{n++} n==2" bundle.new > issuing-ca.pem.new
  awk "/BEGIN CERTIFICATE/{n++} n==3" bundle.new > root.tmp
  fail() { rm -f bundle.new tsa.pem.new issuing-ca.pem.new root.tmp; echo "ERROR: $1" >&2; exit 1; }
  fp="$(openssl x509 -in root.tmp -noout -fingerprint -sha256 | cut -d= -f2)"
  [ "$fp" = "$PIN" ] || fail "root fingerprint $fp does not match the pinned ceremony fingerprint"
  openssl verify -CAfile root.tmp -untrusted issuing-ca.pem.new -purpose timestampsign tsa.pem.new >/dev/null \
    || fail "TSA certificate does not verify to the lab root for time stamping"
  want="$(openssl x509 -in tsa.pem.new -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d" " -f1)"
  have="$(openssl pkey -in tsa.key -pubout -outform DER | sha256sum | cut -d" " -f1)"
  [ "$have" = "$want" ] || fail "certificate does not match /tsa/tls/tsa.key"
  mv -f tsa.pem.new tsa.pem; mv -f issuing-ca.pem.new issuing-ca.pem; rm -f bundle.new root.tmp
  echo "    pinned root + chain + timestampsign purpose + key match: OK"
  openssl x509 -in tsa.pem -noout -subject -serial -enddate -ext extendedKeyUsage | sed "s/^/    /"'
docker compose exec -T tsa wget -qO- http://127.0.0.1:8318/healthz
echo "==> TSA-01 installed. The TSA now answers on http://tsa:8318/ (head-office network only)."
