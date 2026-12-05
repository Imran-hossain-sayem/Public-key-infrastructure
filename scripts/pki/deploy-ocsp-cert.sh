#!/usr/bin/env bash
# =====================================================================
# Extension X6 (D-35): install the issued OCSP-01 certificate in the ocsp-responder container.
#
#   bash scripts/pki/deploy-ocsp-cert.sh
#
# Copies ONLY public material (OCSP-01 certificate, issuing CA, root). Before installing it checks, inside the
# ocsp-responder container, that:
#   * the root is the ceremony root (pinned SHA-256 from docker-compose.yml, LAB_ROOT_SHA256)
#   * the certificate chains to it through Issuing CA 1 and carries the critical EKU OCSPSigning + ocsp-nocheck
#   * its public key matches the responder key (derived public key only; the key is never printed)
# =====================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
PIN="$(sed -n 's/^ *LAB_ROOT_SHA256: *"\([0-9A-F:]*\)".*/\1/p' docker-compose.yml | head -n1)"
[ -n "$PIN" ] || { echo "ERROR: LAB_ROOT_SHA256 not found in docker-compose.yml" >&2; exit 1; }

echo "==> fetching OCSP-01 certificate, issuing CA and root (public)"
{ docker compose exec -T issuing-ca cat /ca/issuing/issued/OCSP-01.cert.pem
  docker compose exec -T issuing-ca cat /ca/issuing/certs/issuing-ca.cert.pem
  docker compose exec -T issuing-ca cat /ca/issuing/certs/root-ca.cert.pem; } | tr -d '\r' \
| docker compose exec -T -e PIN="$PIN" ocsp-responder sh -c '
  set -e; umask 022; cd /ocsp/tls
  cat > bundle.new
  awk "/BEGIN CERTIFICATE/{n++} n==1" bundle.new > ocsp.pem.new
  awk "/BEGIN CERTIFICATE/{n++} n==2" bundle.new > issuing-ca.pem.new
  awk "/BEGIN CERTIFICATE/{n++} n==3" bundle.new > root.tmp
  fail() { rm -f bundle.new ocsp.pem.new issuing-ca.pem.new root.tmp; echo "ERROR: $1" >&2; exit 1; }
  fp="$(openssl x509 -in root.tmp -noout -fingerprint -sha256 | cut -d= -f2)"
  [ "$fp" = "$PIN" ] || fail "root fingerprint $fp does not match the pinned ceremony fingerprint"
  openssl verify -CAfile root.tmp -untrusted issuing-ca.pem.new ocsp.pem.new >/dev/null \
    || fail "OCSP certificate does not verify to the lab root"
  openssl x509 -in ocsp.pem.new -noout -ext extendedKeyUsage | grep -q "OCSP Signing" || fail "no OCSPSigning extended key usage"
  openssl x509 -in ocsp.pem.new -noout -text | grep -q "OCSP No Check" || fail "no id-pkix-ocsp-nocheck extension"
  want="$(openssl x509 -in ocsp.pem.new -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d" " -f1)"
  have="$(openssl pkey -in ocsp.key -pubout -outform DER | sha256sum | cut -d" " -f1)"
  [ "$have" = "$want" ] || fail "certificate does not match /ocsp/tls/ocsp.key"
  mv -f ocsp.pem.new ocsp.pem; mv -f issuing-ca.pem.new issuing-ca.pem; rm -f bundle.new root.tmp
  echo "    pinned root + chain + OCSPSigning + ocsp-nocheck + key match: OK"
  openssl x509 -in ocsp.pem -noout -subject -serial -enddate -ext extendedKeyUsage | sed "s/^/    /"'
docker compose exec -T ocsp-responder wget -qO- http://127.0.0.1:8080/healthz
echo "==> OCSP-01 installed. nginx can now staple answers (see nginx/conf.d/05-ocsp-stapling.conf)."
