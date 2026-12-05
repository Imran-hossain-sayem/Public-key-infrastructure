#!/usr/bin/env bash
# =====================================================================
# CEREMONY 4: install the signed issuing-CA certificate (run by a STUDENT)
#
#   docker compose exec issuing-ca bash /pki/scripts/issuing-install.sh
#
# No passphrase is needed. The operator confirms the ROOT fingerprint against the
# ceremony record: this is how the issuing CA learns which root to trust.
# =====================================================================
source /pki/scripts/lib.sh
need_tty

[ -s "$ISSUING_DIR/private/issuing-ca.key.pem" ] || die "no issuing-CA key. Run issuing-init.sh first."
[ -e "$ISSUING_DIR/certs/issuing-ca.cert.pem" ] && die "an issuing-CA certificate is already installed."
root_in="$TRANSFER_DIR/from-root/root-ca.cert.pem"
cert_in="$TRANSFER_DIR/from-root/issuing-ca.cert.pem"
crl_in="$TRANSFER_DIR/from-root/root-ca.crl.pem"
for f in "$root_in" "$cert_in" "$crl_in"; do [ -s "$f" ] || die "missing $f. Run the root ceremonies first."; done

say "Step 1/3: trust anchor"
openssl x509 -in "$root_in" -noout -subject | sed 's/^/    /'
openssl verify -CAfile "$root_in" "$root_in" >/dev/null || die "root certificate is not a valid self-signed CA."
confirm_fingerprint "Root CA certificate" "$(cert_fp "$root_in")"

say "Step 2/3: issuing-CA certificate"
openssl verify -CAfile "$root_in" "$cert_in" >/dev/null || die "issuing-CA certificate does not chain to the confirmed root."
[ "$(cert_pubkey_fp "$cert_in")" = "$(csr_pubkey_fp "$ISSUING_DIR/certs/issuing-ca.csr.pem")" ] \
  || die "the certificate's public key does not match this CA's own request. Wrong certificate."
openssl x509 -in "$cert_in" -noout -ext basicConstraints | grep -q 'CA:TRUE, pathlen:0' \
  || die "certificate is not a pathlen:0 CA certificate."
openssl crl -in "$crl_in" -CAfile "$root_in" -noout 2>&1 | grep -q 'verify OK' || die "root CRL does not verify."
info "chain, key match, constraints and root CRL: OK"

say "Step 3/3: installing and publishing (public material only)"
install -m 0644 "$root_in" "$ISSUING_DIR/certs/root-ca.cert.pem"
install -m 0644 "$cert_in" "$ISSUING_DIR/certs/issuing-ca.cert.pem"
cat "$ISSUING_DIR/certs/issuing-ca.cert.pem" "$ISSUING_DIR/certs/root-ca.cert.pem" > "$ISSUING_DIR/certs/ca-chain.pem"
chmod 0644 "$ISSUING_DIR/certs/ca-chain.pem"
install -m 0644 "$crl_in" "$ISSUING_DIR/crl/root-ca.crl.pem"
log_event issuing_ca_installed ok \
  root_fp="$(cert_fp "$ISSUING_DIR/certs/root-ca.cert.pem")" \
  issuing_fp="$(cert_fp "$ISSUING_DIR/certs/issuing-ca.cert.pem")"
bash /pki/scripts/publish.sh

say "Issuing CA installed. WRITE IN THE CEREMONY RECORD:"
info "Issuing CA SHA-256: $(cert_fp "$ISSUING_DIR/certs/issuing-ca.cert.pem")"
info ""
info "Next (publishes the first issuing-CA CRL, asks for the ISSUING passphrase):"
info "  docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh"
