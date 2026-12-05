#!/usr/bin/env bash
# =====================================================================
# Sign and publish a new issuing-CA CRL (run by a STUDENT; asks for the ISSUING passphrase)
#
#   docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh
#
# The CRL is valid for 48 h (D-04, D-14). It must be re-signed before nextUpdate; after that
# nginx refuses uploads (fail-closed on a stale CRL, D-05, TC-21). check-expiry.sh warns 12 h ahead.
#
# TEST ONLY (TC-21, D-21):
#   docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh --test-valid-minutes 3
# signs a CRL that goes stale after N minutes (2..30), to show that uploads then FAIL CLOSED.
# Uploads stay refused until a normal gen-crl.sh run. Logged with test_short_crl=yes.
# =====================================================================
source /pki/scripts/lib.sh

test_minutes=""
while [ $# -gt 0 ]; do
  case "$1" in
    --test-valid-minutes) test_minutes="$2"; shift 2 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) die "unknown argument '$1' (see --help)" ;;
  esac
done
need_tty
[ -s "$ISSUING_DIR/certs/issuing-ca.cert.pem" ] || die "issuing CA not installed yet."

validity=()                       # default_crl_days = 2 from the profile
label="48 h"
if [ -n "$test_minutes" ]; then
  [[ "$test_minutes" =~ ^[0-9]+$ ]] && [ "$test_minutes" -ge 2 ] && [ "$test_minutes" -le 30 ] \
    || die "--test-valid-minutes must be 2..30."
  validity=(-crlsec $((test_minutes * 60)))
  label="$test_minutes minutes (TEST)"
  info "TEST CRL: it goes stale in $test_minutes minutes. From then on, EVERY branch upload is refused"
  info "until someone runs gen-crl.sh again without this option."
  confirm_yes "Sign a short-lived test CRL?"
fi

say "Signing a new issuing-CA CRL (nextUpdate in $label). Enter the ISSUING passphrase."
new="$ISSUING_DIR/crl/issuing-ca.crl.pem.new"
with_retries openssl ca -config "$PROFILES/issuing-ca.cnf" -gencrl "${validity[@]}" -out "$new"
openssl crl -in "$new" -CAfile "$ISSUING_DIR/certs/ca-chain.pem" -noout 2>&1 | grep -q 'verify OK' \
  || { rm -f "$new"; die "new CRL does not verify."; }
mv -f "$new" "$ISSUING_DIR/crl/issuing-ca.crl.pem"

num="$(openssl crl -in "$ISSUING_DIR/crl/issuing-ca.crl.pem" -noout -crlnumber | cut -d= -f2)"
next="$(openssl crl -in "$ISSUING_DIR/crl/issuing-ca.crl.pem" -noout -nextupdate | cut -d= -f2)"
revoked="$(openssl crl -in "$ISSUING_DIR/crl/issuing-ca.crl.pem" -noout -text | grep -c 'Serial Number:' || true)"
log_event crl_published ok crl_number="$num" next_update="$next" revoked_count="$revoked" \
  test_short_crl="$([ -n "$test_minutes" ] && echo yes || echo no)"

bash /pki/scripts/publish.sh
say "CRL $num published: $revoked revoked certificate(s); nextUpdate $next"
