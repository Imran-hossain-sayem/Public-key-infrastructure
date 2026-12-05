#!/usr/bin/env bash
# =====================================================================
# CEREMONY 1: create the offline root CA (run by a STUDENT, never by an AI tool)
#
#   docker compose run --rm root-ca bash /pki/scripts/root-init.sh
#
# Creates in the root-ca-state volume:
#   private/root-ca.key.pem   ECDSA P-384, encrypted with AES-256 (passphrase typed at the prompt)
#   certs/root-ca.cert.pem    self-signed, 5 years (D-04)
#   crl/root-ca.crl.pem       first root CRL (empty)
# Copies ONLY the certificate and CRL (public) to the transfer volume.
# OpenSSL asks for the passphrase 4 times: create, confirm, sign the cert, sign the CRL.
# =====================================================================
source /pki/scripts/lib.sh
need_tty

[ "$(ls /sys/class/net)" = "lo" ] || die "the root CA container has a network interface. It must run with network_mode: none."
KEY="$ROOT_DIR/private/root-ca.key.pem"
CERT="$ROOT_DIR/certs/root-ca.cert.pem"
# A finished root is never touched again. A key WITHOUT a certificate means an earlier run stopped
# after step 1 (e.g. a mistyped passphrase): resume from step 2 with the SAME key.
[ -s "$CERT" ] && die "a root CA already exists in this volume. Refusing to overwrite it."
resume=no; [ -s "$KEY" ] && resume=yes

say "Offline root CA ceremony. Network interfaces: $(ls /sys/class/net | tr '\n' ' ')(none besides loopback)"
info "Have the ceremony record (docs/ceremonies/ceremony-record-template.md) ready. A witness is recommended;"
info "if you are alone, write 'solo ceremony' on the record."
[ "$resume" = yes ] && info "RESUMING: the root key from an earlier run exists; key generation is skipped. Use the SAME passphrase."
confirm_yes "ROOT passphrase chosen offline (written on paper) and NOT typed into any chat or AI tool?"

if [ "$resume" = no ]; then
  mkdir -p "$ROOT_DIR"/{certs,crl,newcerts,private}
  chmod 700 "$ROOT_DIR/private"
  : > "$ROOT_DIR/index.txt"
  echo 1000 > "$ROOT_DIR/crlnumber"

  say "Step 1/3: generating the root key (ECDSA P-384). Enter the ROOT passphrase twice."
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve \
    -aes-256-cbc -out "$KEY"
  chmod 400 "$KEY"
fi

say "Step 2/3: self-signing the root certificate (1826 days). Enter the ROOT passphrase."
with_retries openssl req -config "$PROFILES/root-ca.cnf" -new -x509 -days 1826 -sha384 \
  -key "$KEY" -out "$CERT"

say "Step 3/3: signing the first root CRL. Enter the ROOT passphrase."
with_retries openssl ca -config "$PROFILES/root-ca.cnf" -gencrl -out "$ROOT_DIR/crl/root-ca.crl.pem"

mkdir -p -m 755 "$TRANSFER_DIR/from-root"
install -m 0644 "$ROOT_DIR/certs/root-ca.cert.pem" "$TRANSFER_DIR/from-root/root-ca.cert.pem"
install -m 0644 "$ROOT_DIR/crl/root-ca.crl.pem"    "$TRANSFER_DIR/from-root/root-ca.crl.pem"

say "Root CA created. WRITE THESE IN THE CEREMONY RECORD (public values):"
openssl x509 -in "$ROOT_DIR/certs/root-ca.cert.pem" -noout -subject -serial -startdate -enddate | sed 's/^/    /'
info "SHA-256 fingerprint: $(cert_fp "$ROOT_DIR/certs/root-ca.cert.pem")"
info ""
info "Next: docker compose exec issuing-ca bash /pki/scripts/issuing-init.sh"
