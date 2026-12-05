#!/usr/bin/env bash
# =====================================================================
# CEREMONY 2: create the issuing-CA key and request (run by a STUDENT)
#
#   docker compose exec issuing-ca bash /pki/scripts/issuing-init.sh
#
# Creates in the issuing-ca-state volume:
#   private/issuing-ca.key.pem   ECDSA P-384, encrypted with AES-256 (its OWN passphrase,
#                                different from the root's)
#   certs/issuing-ca.csr.pem     certificate request for the root
# Copies only the CSR (public) to the transfer volume for the offline root.
# =====================================================================
source /pki/scripts/lib.sh
need_tty

KEY="$ISSUING_DIR/private/issuing-ca.key.pem"
# A request already made means this step is finished. A key WITHOUT a request means an earlier
# run stopped after step 1: resume from step 2 with the SAME key.
[ -s "$ISSUING_DIR/certs/issuing-ca.csr.pem" ] && die "the issuing-CA key and request already exist. Refusing to overwrite them."
resume=no; [ -s "$KEY" ] && resume=yes

say "Issuing CA key ceremony"
[ "$resume" = yes ] && info "RESUMING: the issuing key from an earlier run exists; key generation is skipped. Use the SAME passphrase."
confirm_yes "Issuing-CA passphrase chosen offline, different from the root passphrase, and NOT typed into any chat or AI tool?"

if [ "$resume" = no ]; then
  mkdir -p "$ISSUING_DIR"/{certs,crl,newcerts,private,requests,issued,log,tmp}
  chmod 700 "$ISSUING_DIR/private"
  : > "$ISSUING_DIR/index.txt"
  echo 1000 > "$ISSUING_DIR/crlnumber"

  say "Step 1/2: generating the issuing-CA key (ECDSA P-384). Enter the ISSUING passphrase twice."
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve \
    -aes-256-cbc -out "$KEY"
  chmod 400 "$KEY"
fi

say "Step 2/2: creating the certificate request. Enter the ISSUING passphrase."
with_retries openssl req -config "$PROFILES/issuing-ca.cnf" -new -sha384 \
  -key "$ISSUING_DIR/private/issuing-ca.key.pem" -out "$ISSUING_DIR/certs/issuing-ca.csr.pem"

mkdir -p -m 755 "$TRANSFER_DIR/to-root"
install -m 0644 "$ISSUING_DIR/certs/issuing-ca.csr.pem" "$TRANSFER_DIR/to-root/issuing-ca.csr.pem"
log_event issuing_ca_key_created ok subject="$(openssl req -in "$ISSUING_DIR/certs/issuing-ca.csr.pem" -noout -subject)"

say "Request ready. WRITE THIS IN THE CEREMONY RECORD (public value):"
openssl req -in "$ISSUING_DIR/certs/issuing-ca.csr.pem" -noout -subject | sed 's/^/    /'
info "Public-key SHA-256: $(csr_pubkey_fp "$ISSUING_DIR/certs/issuing-ca.csr.pem")"
info ""
info "Next: docker compose run --rm root-ca bash /pki/scripts/root-sign-issuing.sh"
