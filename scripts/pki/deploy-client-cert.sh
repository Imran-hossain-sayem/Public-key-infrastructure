#!/usr/bin/env bash
# =====================================================================
# Phase 4, step C: install an issued branch client certificate on its device.
#
#   bash scripts/pki/deploy-client-cert.sh BR-01|BR-02|BR-90|BR-91
#
# Copies ONLY public material (the issued certificate + issuing CA certificate) to the device as
#   <dir>/client.pem            leaf
#   <dir>/client-chain.pem      leaf + issuing CA (what curl sends during the TLS handshake)
# Before installing it checks, inside the device container (lab OpenSSL 3.5), that:
#   * the certificate chains to the device's trust anchor with purpose sslclient
#     (BR-90 is a reserved TEST identity issued already expired: checked with -no_check_time)
#   * its subject CN is the requested branch id
#   * its public key matches the device key (derived public key only; the key is never printed)
# =====================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

id="${1:-}"
case "$id" in
  BR-01) svc=branch-01 dir=/branch/tls   ta=/branch/trust/root-ca.pem ;;
  BR-02) svc=branch-02 dir=/branch/tls   ta=/branch/trust/root-ca.pem ;;
  BR-90|BR-91) svc=tester dir="/tester/$(echo "$id" | tr 'A-Z' 'a-z')" ta=/tester/trust/root-ca.pem ;;
  *) echo "usage: $0 BR-01|BR-02|BR-90|BR-91" >&2; exit 1 ;;
esac
timeflag=""; [ "$id" = BR-90 ] && timeflag="-no_check_time"

echo "==> fetching the issued $id certificate and the issuing CA certificate (public)"
{ docker compose exec -T -e ID="$id" issuing-ca sh -c 'cat "/ca/issuing/issued/$ID.cert.pem"'
  docker compose exec -T issuing-ca cat /ca/issuing/certs/issuing-ca.cert.pem; } \
| docker compose exec -T -e DIR="$dir" -e ID="$id" -e TA="$ta" -e TF="$timeflag" "$svc" sh -c '
  set -e; umask 022; cd "$DIR"
  cat > client-chain.pem.new
  awk "/BEGIN CERTIFICATE/{n++} n==1" client-chain.pem.new > client.pem.new
  awk "/BEGIN CERTIFICATE/{n++} n==2" client-chain.pem.new > issuing.pem.new
  fail() { rm -f client-chain.pem.new client.pem.new issuing.pem.new; echo "ERROR: $1" >&2; exit 1; }
  openssl verify $TF -CAfile "$TA" -untrusted issuing.pem.new -purpose sslclient client.pem.new >/dev/null \
    || fail "certificate does not verify to the lab root for TLS client use"
  cn="$(openssl x509 -in client.pem.new -noout -subject -nameopt multiline | sed -n "s/^ *commonName *= *//p")"
  [ "$cn" = "$ID" ] || fail "certificate CN is \"$cn\", expected $ID"
  want="$(openssl x509 -in client.pem.new -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d" " -f1)"
  have="$(openssl pkey -in client.key -pubout -outform DER | sha256sum | cut -d" " -f1)"
  [ "$have" = "$want" ] || fail "certificate does not match $DIR/client.key"
  mv -f client.pem.new client.pem; mv -f client-chain.pem.new client-chain.pem; rm -f issuing.pem.new
  chmod 644 client.pem client-chain.pem
  echo "    chain + sslclient purpose + CN + key match: OK"
  openssl x509 -in client.pem -noout -subject -serial -dates -fingerprint -sha256 -ext extendedKeyUsage | sed "s/^/    /"'
echo "==> $id certificate installed at $svc:$dir/client.pem"
