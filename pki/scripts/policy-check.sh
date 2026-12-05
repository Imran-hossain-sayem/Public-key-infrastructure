#!/usr/bin/env bash
# =====================================================================
# Certificate-request policy check (certificate policy, "Issuance rules").
# Called by issue-cert.sh BEFORE the CA key is touched. Also run on its own by
# the profile dry-run test. It reads only the PUBLIC CSR.
#
# Usage: policy-check.sh --profile server|branch-client|doc-signing|tsa|ocsp --csr FILE
#                        --cn NAME [--san host]... [--days N]
# Exit 0 = request complies (prints the decision); exit 2 = refused (prints why).
# =====================================================================
set -euo pipefail
PROFILES="${PROFILES:-/pki/profiles}"

profile="" csr="" cn="" days=""
sans=()
while [ $# -gt 0 ]; do
  case "$1" in
    --profile) profile="$2"; shift 2 ;;
    --csr)     csr="$2"; shift 2 ;;
    --cn)      cn="$2"; shift 2 ;;
    --san)     sans+=("$2"); shift 2 ;;
    --days)    days="$2"; shift 2 ;;
    *) echo "REFUSED: unknown argument '$1'"; exit 2 ;;
  esac
done

refuse() { echo "REFUSED: $*"; exit 2; }

# ---- profile → limits ------------------------------------------------
case "$profile" in
  server)        max_days=90;  cn_re='^[a-z0-9]([a-z0-9-]*[a-z0-9])?\.dhrubotara\.test$' ;;
  branch-client) max_days=180; cn_re='^BR-[0-9]{2}(-D[0-9]{2})?$' ;;
  doc-signing)   max_days=365; cn_re='^PATH-[0-9]{2}$' ;;
  tsa)           max_days=365; cn_re='^TSA-[0-9]{2}$' ;;
  ocsp)          max_days=90;  cn_re='^OCSP-[0-9]{2}$' ;;   # X6, D-35: delegated OCSP responder
  *) refuse "unknown profile '$profile' (allowed: server, branch-client, doc-signing, tsa, ocsp)" ;;
esac
[ -n "$days" ] || days=$max_days
[[ "$days" =~ ^[0-9]+$ ]] && [ "$days" -ge 1 ] && [ "$days" -le "$max_days" ] \
  || refuse "validity '$days' days is outside 1..$max_days for profile $profile"

# ---- subject ---------------------------------------------------------
[[ "$cn" =~ $cn_re ]] || refuse "common name '$cn' does not match the $profile naming rule ($cn_re)"

# ---- SANs ------------------------------------------------------------
if [ "$profile" = server ]; then
  [ "${#sans[@]}" -ge 1 ] || refuse "a server certificate needs at least one --san"
  [ "${#sans[@]}" -le 4 ] || refuse "at most 4 SANs per server certificate"
  cn_in_sans=no
  for s in "${sans[@]}"; do
    grep -qxF -- "$s" <(grep -v '^#' "$PROFILES/allowed-server-names.txt" | sed '/^$/d') \
      || refuse "host name '$s' is not in allowed-server-names.txt"
    [ "$s" = "$cn" ] && cn_in_sans=yes
  done
  [ "$cn_in_sans" = yes ] || refuse "the common name must also be one of the SANs"
else
  [ "${#sans[@]}" -eq 0 ] || refuse "profile $profile does not carry host-name SANs"
fi

# ---- CSR -------------------------------------------------------------
[ -s "$csr" ] || refuse "CSR file '$csr' not found or empty"
openssl req -in "$csr" -noout 2>/dev/null || refuse "CSR is not a valid PEM certificate request"
openssl req -in "$csr" -noout -verify >/dev/null 2>&1 \
  || refuse "CSR self-signature does not verify (request was altered or the requester doesn't hold the key)"

csr_text="$(openssl req -in "$csr" -noout -text)"
grep -q 'Public Key Algorithm: id-ecPublicKey' <<<"$csr_text" \
  || refuse "key algorithm must be ECDSA (D-03); RSA and others are refused"
grep -Eq 'ASN1 OID: (prime256v1|secp384r1)' <<<"$csr_text" \
  || refuse "EC curve must be P-256 or P-384 (D-03)"

echo "ALLOWED: profile=$profile cn=$cn days=$days sans=${sans[*]:-none}"
