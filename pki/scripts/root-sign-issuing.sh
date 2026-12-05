#!/usr/bin/env bash
# =====================================================================
# CEREMONY 3: the offline root signs the issuing-CA certificate (run by a STUDENT)
#
#   docker compose run --rm root-ca bash /pki/scripts/root-sign-issuing.sh
#
# Reads transfer/to-root/issuing-ca.csr.pem (public). The operator must confirm the
# request's public-key fingerprint against the ceremony record before anything is signed.
# Writes transfer/from-root/issuing-ca.cert.pem (public).
# =====================================================================
source /pki/scripts/lib.sh
need_tty

[ "$(ls /sys/class/net)" = "lo" ] || die "the root CA container has a network interface. It must run with network_mode: none."
[ -s "$ROOT_DIR/certs/root-ca.cert.pem" ] || die "no root CA in this volume. Run root-init.sh first."
csr="$TRANSFER_DIR/to-root/issuing-ca.csr.pem"
[ -s "$csr" ] || die "no request at $csr. Run issuing-init.sh in the issuing-ca container first."

say "Checking the issuing-CA request"
openssl req -in "$csr" -noout -verify >/dev/null 2>&1 || die "request self-signature does not verify."
openssl req -in "$csr" -noout -text | grep -q 'ASN1 OID: secp384r1' || die "issuing-CA key must be ECDSA P-384 (D-03)."
openssl req -in "$csr" -noout -subject | sed 's/^/    /'
confirm_fingerprint "Issuing-CA public key" "$(csr_pubkey_fp "$csr")"

say "Signing (730 days, pathlen:0, name-constrained to dhrubotara.test). Enter the ROOT passphrase,"
info "then answer y to 'Sign the certificate?' and y to 'commit?'."
openssl ca -config "$PROFILES/root-ca.cnf" -extensions v3_issuing_ca -days 730 -notext \
  -in "$csr" -out "$ROOT_DIR/certs/issuing-ca.cert.pem"

openssl verify -CAfile "$ROOT_DIR/certs/root-ca.cert.pem" "$ROOT_DIR/certs/issuing-ca.cert.pem" >/dev/null \
  || die "the new issuing-CA certificate does not verify against the root."

mkdir -p -m 755 "$TRANSFER_DIR/from-root"
install -m 0644 "$ROOT_DIR/certs/issuing-ca.cert.pem" "$TRANSFER_DIR/from-root/issuing-ca.cert.pem"
install -m 0644 "$ROOT_DIR/crl/root-ca.crl.pem"       "$TRANSFER_DIR/from-root/root-ca.crl.pem"

say "Issuing-CA certificate signed. WRITE THESE IN THE CEREMONY RECORD (public values):"
openssl x509 -in "$ROOT_DIR/certs/issuing-ca.cert.pem" -noout -subject -serial -startdate -enddate | sed 's/^/    /'
info "SHA-256 fingerprint: $(cert_fp "$ROOT_DIR/certs/issuing-ca.cert.pem")"
info ""
info "The root container now exits and stays OFF. Next:"
info "  docker compose exec issuing-ca bash /pki/scripts/issuing-install.sh"
