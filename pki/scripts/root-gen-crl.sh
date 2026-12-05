#!/usr/bin/env bash
# =====================================================================
# Root CRL ceremony (run by a STUDENT at least every 6 months, or after revoking the issuing CA)
#
#   docker compose run --rm root-ca bash /pki/scripts/root-gen-crl.sh
#
# Then publish it from the issuing CA (no passphrase needed):
#   docker compose exec issuing-ca bash /pki/scripts/publish.sh
# =====================================================================
source /pki/scripts/lib.sh
need_tty
[ "$(ls /sys/class/net)" = "lo" ] || die "the root CA container has a network interface."
[ -s "$ROOT_DIR/certs/root-ca.cert.pem" ] || die "no root CA in this volume."

say "Signing a new root CRL (valid 180 days). Enter the ROOT passphrase."
openssl ca -config "$PROFILES/root-ca.cnf" -gencrl -out "$ROOT_DIR/crl/root-ca.crl.pem.new"
openssl crl -in "$ROOT_DIR/crl/root-ca.crl.pem.new" -CAfile "$ROOT_DIR/certs/root-ca.cert.pem" -noout 2>&1 \
  | grep -q 'verify OK' || die "new root CRL does not verify."
mv -f "$ROOT_DIR/crl/root-ca.crl.pem.new" "$ROOT_DIR/crl/root-ca.crl.pem"

mkdir -p -m 755 "$TRANSFER_DIR/from-root"
install -m 0644 "$ROOT_DIR/crl/root-ca.crl.pem" "$TRANSFER_DIR/from-root/root-ca.crl.pem"
openssl crl -in "$ROOT_DIR/crl/root-ca.crl.pem" -noout -crlnumber -lastupdate -nextupdate | sed 's/^/    /'
info "Next: docker compose exec issuing-ca bash /pki/scripts/publish.sh"
