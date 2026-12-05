#!/usr/bin/env bash
# =====================================================================
# Publish CA certificates and CRLs to the pki-public volume (served by nginx at
# http://ca.dhrubotara.test/). Public material only; no passphrase needed.
#
#   docker compose exec issuing-ca bash /pki/scripts/publish.sh
#
# Also imports a NEWER root CRL from the transfer volume (after root-gen-crl.sh),
# but only if it verifies against the installed root and has a higher CRL number.
#
# Layout (DER at the URLs written into certificates; PEM copies for tools and nginx):
#   certs/root-ca.crt  certs/root-ca.pem  certs/issuing-ca.crt  certs/issuing-ca.pem  certs/ca-chain.pem
#   crl/root-ca.crl    crl/root-ca.crl.pem  crl/issuing-ca.crl  crl/issuing-ca.crl.pem
#   crl/crl-bundle.pem   (root + issuing CRL, for nginx ssl_crl in Phase 4)
# =====================================================================
source /pki/scripts/lib.sh
umask 022

root="$ISSUING_DIR/certs/root-ca.cert.pem"
[ -s "$root" ] || die "issuing CA not installed yet (run issuing-install.sh)."

# CRL number as a decimal integer (OpenSSL 3.5 prints it as hex, e.g. crlNumber=0x1001).
crl_num() { local v; v="$(openssl crl -in "$1" -noout -crlnumber | cut -d= -f2)"; v="${v#0x}"; echo $((16#$v)); }

# ---- newer root CRL from the transfer volume? ----------------------
new_root_crl="$TRANSFER_DIR/from-root/root-ca.crl.pem"
cur_root_crl="$ISSUING_DIR/crl/root-ca.crl.pem"
if [ -s "$new_root_crl" ] && openssl crl -in "$new_root_crl" -CAfile "$root" -noout 2>&1 | grep -q 'verify OK'; then
  if [ "$(crl_num "$new_root_crl")" -gt "$(crl_num "$cur_root_crl")" ]; then
    install -m 0644 "$new_root_crl" "$cur_root_crl"
    log_event root_crl_imported ok crl_number="$(crl_num "$cur_root_crl")"
    info "imported newer root CRL (number $(crl_num "$cur_root_crl"))"
  fi
fi

mkdir -p -m 755 "$PUBLIC_DIR/certs" "$PUBLIC_DIR/crl"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

publish_file "$root"                                  "$PUBLIC_DIR/certs/root-ca.pem"
openssl x509 -in "$root" -outform DER -out "$tmp/root.der"
publish_file "$tmp/root.der"                          "$PUBLIC_DIR/certs/root-ca.crt"
publish_file "$ISSUING_DIR/certs/issuing-ca.cert.pem" "$PUBLIC_DIR/certs/issuing-ca.pem"
openssl x509 -in "$ISSUING_DIR/certs/issuing-ca.cert.pem" -outform DER -out "$tmp/issuing.der"
publish_file "$tmp/issuing.der"                       "$PUBLIC_DIR/certs/issuing-ca.crt"
publish_file "$ISSUING_DIR/certs/ca-chain.pem"        "$PUBLIC_DIR/certs/ca-chain.pem"

publish_file "$cur_root_crl"                          "$PUBLIC_DIR/crl/root-ca.crl.pem"
openssl crl -in "$cur_root_crl" -outform DER -out "$tmp/root-crl.der"
publish_file "$tmp/root-crl.der"                      "$PUBLIC_DIR/crl/root-ca.crl"

bundle="$tmp/bundle.pem"; cat "$cur_root_crl" > "$bundle"
if [ -s "$ISSUING_DIR/crl/issuing-ca.crl.pem" ]; then
  publish_file "$ISSUING_DIR/crl/issuing-ca.crl.pem"  "$PUBLIC_DIR/crl/issuing-ca.crl.pem"
  openssl crl -in "$ISSUING_DIR/crl/issuing-ca.crl.pem" -outform DER -out "$tmp/issuing-crl.der"
  publish_file "$tmp/issuing-crl.der"                 "$PUBLIC_DIR/crl/issuing-ca.crl"
  cat "$ISSUING_DIR/crl/issuing-ca.crl.pem" >> "$bundle"
fi
publish_file "$bundle"                                "$PUBLIC_DIR/crl/crl-bundle.pem"

info "published to $PUBLIC_DIR (served at http://ca.dhrubotara.test/):"
(cd "$PUBLIC_DIR" && find . -type f | sort | sed 's/^/      /')
