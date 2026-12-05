#!/usr/bin/env bash
# =====================================================================
# Phase 3, step C: install the issued server certificate for nginx.
#
#   bash scripts/pki/deploy-server-cert.sh
#
# Copies ONLY public material (the issued certificate and the issuing-CA certificate) from the
# issuing CA into the nginx-tls volume as server-fullchain.pem (leaf + issuing CA; the root is
# not sent: clients must already trust it). Before installing it checks that:
#   * the certificate chains to the lab root and is valid for TLS server use on every vhost name
#   * its public key matches the key already in nginx-tls (derived public key only; the private
#     key is never printed or copied)
# Then it tests the nginx configuration and reloads nginx.
# =====================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

VOL=dhrubotara-lab_nginx-tls
IMG=dhrubotara-lab/nginx:local
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

echo "==> fetching the issued certificate and CA chain (public)"
docker compose exec -T issuing-ca cat /ca/issuing/issued/portal.dhrubotara.test.cert.pem > "$tmp/leaf.pem"
docker compose exec -T issuing-ca cat /ca/issuing/certs/issuing-ca.cert.pem             > "$tmp/issuing.pem"
docker compose exec -T issuing-ca cat /ca/issuing/certs/root-ca.cert.pem                > "$tmp/root.pem"
cat "$tmp/leaf.pem" "$tmp/issuing.pem" > "$tmp/fullchain.pem"

echo "==> checking chain, purpose and names (inside a throwaway container, lab OpenSSL)"
# Run openssl in the nginx image, not on the host: Git Bash's Windows openssl cannot open the
# POSIX temp paths when MSYS path conversion is off, and this way every host gets OpenSSL 3.5.
pub() { docker run --rm -i --network none --cap-drop ALL --entrypoint sh "$IMG" -c "$1"; }
for h in portal doctor upload; do
  cat "$tmp/root.pem" "$tmp/issuing.pem" "$tmp/leaf.pem" | pub "
    set -e; cd /tmp; awk '/BEGIN CERTIFICATE/{n++} {print > (\"c\" n)}'
    openssl verify -CAfile c1 -untrusted c2 -purpose sslserver -verify_hostname $h.dhrubotara.test c3" >/dev/null \
    || { echo "ERROR: certificate not valid for $h.dhrubotara.test" >&2; exit 1; }
  echo "    $h.dhrubotara.test: chain + sslserver + hostname OK"
done
want="$(pub 'openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d" " -f1' < "$tmp/leaf.pem")"

echo "==> installing into $VOL and checking the key match"
docker run --rm -i --network none --cap-drop ALL --entrypoint sh -e WANT="$want" -v "$VOL:/tls" "$IMG" -c '
  set -e; umask 022
  cat > /tls/server-fullchain.pem.new
  have="$(openssl pkey -in /tls/server.key -pubout -outform DER | sha256sum | cut -d" " -f1)"
  [ "$have" = "$WANT" ] || { rm -f /tls/server-fullchain.pem.new; echo "ERROR: certificate does not match /tls/server.key" >&2; exit 1; }
  mv -f /tls/server-fullchain.pem.new /tls/server-fullchain.pem
  chmod 644 /tls/server-fullchain.pem
  echo "    key match: OK"' < "$tmp/fullchain.pem"

pub 'openssl x509 -noout -subject -serial -enddate -fingerprint -sha256 -ext subjectAltName' < "$tmp/leaf.pem" | sed 's/^/    /'

if docker compose exec -T nginx nginx -t >/dev/null 2>&1; then
  docker compose exec -T nginx nginx -s reload && echo "==> nginx configuration OK; reloaded"
else
  echo "==> NOTE: nginx -t failed (expected if the TLS configuration is not installed yet):"
  docker compose exec -T nginx nginx -t || true
fi
