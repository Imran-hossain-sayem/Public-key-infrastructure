#!/usr/bin/env bash
# =====================================================================
# Phase 4, step 0: give nginx the CA certificates it uses to verify branch CLIENT certificates.
#
#   bash scripts/pki/install-nginx-client-trust.sh <ROOT-SHA256-FINGERPRINT>
#
# Writes nginx-tls/client-ca.pem = lab root + Issuing CA 1 (public certificates only), after checking
#   * the root fingerprint against the WRITTEN ceremony record (argument), not against the network
#   * the issuing CA certificate verifies under that root (purpose any, pathlen:0 already enforced)
# Only certificates that chain to this root AND pass the sslclient purpose check are accepted by
# nginx on upload.dhrubotara.test (see nginx/conf.d/20-https.conf).
# =====================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

VOL=dhrubotara-lab_nginx-tls
IMG=dhrubotara-lab/nginx:local
want="$(printf '%s' "${1:-}" | tr -d ': ' | tr 'a-f' 'A-F')"
[[ "$want" =~ ^[0-9A-F]{64}$ ]] || { echo "usage: $0 <root SHA-256 fingerprint from the ceremony record>" >&2; exit 1; }

{ docker compose exec -T issuing-ca cat /ca/issuing/certs/root-ca.cert.pem
  docker compose exec -T issuing-ca cat /ca/issuing/certs/issuing-ca.cert.pem; } \
| docker run --rm -i --network none --cap-drop ALL --entrypoint sh -e WANT="$want" -v "$VOL:/tls" "$IMG" -c '
  set -e; umask 022; cd /tmp
  cat > both.pem
  awk "/BEGIN CERTIFICATE/{n++} n==1" both.pem > root.pem
  awk "/BEGIN CERTIFICATE/{n++} n==2" both.pem > issuing.pem
  fp="$(openssl x509 -in root.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d :)"
  [ "$fp" = "$WANT" ] || { echo "ERROR: root fingerprint $fp does not match the ceremony record. Nothing installed." >&2; exit 1; }
  openssl verify -CAfile root.pem issuing.pem >/dev/null || { echo "ERROR: issuing CA does not verify under the root." >&2; exit 1; }
  cat root.pem issuing.pem > /tls/client-ca.pem.new && mv -f /tls/client-ca.pem.new /tls/client-ca.pem
  chmod 644 /tls/client-ca.pem
  echo "OK    nginx client trust installed: /etc/nginx/tls/client-ca.pem"
  for f in root.pem issuing.pem; do openssl x509 -in $f -noout -subject -fingerprint -sha256 | sed "s/^/      /"; done'
