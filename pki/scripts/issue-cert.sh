#!/usr/bin/env bash
# =====================================================================
# Issue ONE leaf certificate from an APPROVED request (run by a STUDENT; asks for the ISSUING passphrase)
#
#   docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --approval REQ-20261205T090000Z-a1b2c3
#
# Phase 7 (R13, D-09): the request is made first with request-approval.sh issue --profile ... --csr ... --cn ...
# [--san ...] [--days N] [--test-expired], and two registered approvers sign it. The profile, names, days and
# the exact CSR (SHA-256) are taken FROM THE SIGNED REQUEST; they cannot be given here.
#
#   profiles   server | branch-client | doc-signing | tsa | ocsp; days at most 90 / 180 / 365 / 365 / 90
#   test-expired  ONLY for profile branch-client with a reserved TEST identity BR-90..BR-99:
#              issue a certificate that is already expired (valid from 2 days ago to 1 day ago),
#              for the expired-certificate test TC-08. Refused for every other name. Logged.
#
# Controls, in order (certificate policy, "Issuance rules"):
#   0. approval gate: 2 valid approvals from registered approvers (not the requester), request unused and
#      not expired, CSR unchanged since approval. Otherwise: refused + SECURITY ALERT, before any prompt.
#   1. policy-check.sh: profile, naming rule, SAN allow-list, CSR signature, ECDSA P-256/P-384
#   2. the CA certificate must outlive the new certificate
#   3. the SUBJECT and EXTENSIONS come from this script and the profile, never from the CSR
#      (openssl ca -subj, copy_extensions = none)
#   4. OpenSSL asks for the passphrase and for y/y confirmation (a human decision)
# Every refusal and every issuance is written to /ca/issuing/log/ca-events.jsonl; alerts also go to alerts.jsonl
# and the issuing-ca container log.
# =====================================================================
source /pki/scripts/lib.sh
source /pki/scripts/approvals-lib.sh

approval=""
while [ $# -gt 0 ]; do
  case "$1" in
    --approval) approval="${2:-}"; shift $(( $# > 1 ? 2 : 1 )) ;;
    --profile|--csr|--cn|--san|--days|--test-expired)
      die "from Phase 7 the certificate details come only from the APPROVED request. First:
       bash /pki/scripts/request-approval.sh issue $1 ... --requested-by ... --channel ... --why ...
       then two approvers sign it, then: issue-cert.sh --approval REQ-..." ;;
    -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
    *) die "unknown argument '$1' (see --help)" ;;
  esac
done

ca_cert="$ISSUING_DIR/certs/issuing-ca.cert.pem"
[ -s "$ca_cert" ] || die "issuing CA not installed yet."

# ---- 0. approval gate (before any prompt) ----------------------------
if [ -z "$approval" ]; then
  alert approval_missing action=issue why="issue-cert.sh run without --approval"
  log_event issue refused reason="no approval request given"
  die "REFUSED: issuing needs an approved request (--approval REQ-...). Nothing was signed."
fi
approval_gate "$approval" issue
profile="$(req_field .op.profile)" csr="$(req_field .op.csr)" cn="$(req_field .op.cn)"
days="$(req_field .op.days)" test_expired="$(req_field .op.test_expired)"
mapfile -t sans < <(jq -r '.op.sans[]?' "$REQ_FILE")
if [ ! -s "$csr" ] || [ "$(openssl req -in "$csr" -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)" != "$(req_field .op.csr_sha256)" ]; then
  alert csr_changed_after_approval request="$approval" cn="$cn" csr="$csr" why="the CSR file is not the one the approvers signed"
  log_event issue refused request="$approval" cn="$cn" reason="CSR changed after approval"
  die "REFUSED: the CSR $csr is NOT the one that was approved (SHA-256 differs). Nothing was signed."
fi
args=(--profile "$profile" --csr "$csr" --cn "$cn" --days "$days")     # what policy-check.sh sees
for s_ in "${sans[@]}"; do args+=(--san "$s_"); done

# ---- 1. policy -------------------------------------------------------
if ! decision="$(bash /pki/scripts/policy-check.sh "${args[@]}")"; then
  log_event issue refused profile="$profile" cn="$cn" reason="${decision#REFUSED: }"
  die "$decision"
fi
info "$decision"
if [ "$test_expired" = yes ]; then
  if [ "$profile" != branch-client ] || ! [[ "$cn" =~ ^BR-9[0-9]$ ]]; then
    log_event issue refused profile="$profile" cn="$cn" reason="--test-expired is only for reserved test identities BR-90..BR-99"
    die "--test-expired is only allowed for profile branch-client with CN BR-90..BR-99 (reserved test identities)."
  fi
fi
case "$profile" in
  server)        section=server_cert;        ou="Head Office Services";  : "${days:=90}"  ;;
  branch-client) section=branch_client_cert; ou="Branch Upload Devices"; : "${days:=180}" ;;
  doc-signing)   section=doc_signing_cert;   ou="Pathology";             : "${days:=365}" ;;
  tsa)           section=tsa_cert;           ou="Head Office Services";  : "${days:=365}" ;;
  ocsp)          section=ocsp_cert;          ou="Head Office Services";  : "${days:=90}"  ;;
esac

# ---- 2. CA lifetime --------------------------------------------------
if ! openssl x509 -in "$ca_cert" -noout -checkend $((days * 86400)) >/dev/null; then
  log_event issue refused profile="$profile" cn="$cn" reason="issuing CA expires before the requested certificate"
  die "the issuing CA expires within $days days. Renew the issuing CA first."
fi

need_tty

# ---- 3. build the per-request config (validated SANs only) ----------
tmpdir="$(mktemp -d "$ISSUING_DIR/tmp/issue.XXXXXX")"
trap 'rm -rf "$tmpdir"' EXIT
cnf="$tmpdir/issue.cnf"
cat "$PROFILES/issuing-ca.cnf" > "$cnf"
printf '\n[ san_names ]\n' >> "$cnf"
if [ "${#sans[@]}" -eq 0 ]; then
  printf 'DNS.1 = unused.dhrubotara.test\n' >> "$cnf"   # section must exist; not referenced by this profile
else
  i=1; for s in "${sans[@]}"; do printf 'DNS.%d = %s\n' "$i" "$s" >> "$cnf"; i=$((i+1)); done
fi

subj="$SUBJ_PREFIX/OU=$ou/CN=$cn"
say "Issuing: profile=$profile  subject=$subj  days=$days"
info "Enter the ISSUING passphrase, then answer y and y."

# ---- 4. sign ---------------------------------------------------------
validity=(-days "$days")
if [ "$test_expired" = yes ]; then
  now="$(date -u +%s)"
  validity=(-startdate "$(date -u -d "@$((now - 172800))" +%Y%m%d%H%M%SZ)"
            -enddate   "$(date -u -d "@$((now - 86400))"  +%Y%m%d%H%M%SZ)")
  info "TEST IDENTITY: this certificate is issued ALREADY EXPIRED (for TC-08). It can never be used successfully."
fi
openssl ca -config "$cnf" -extensions "$section" "${validity[@]}" -notext \
  -subj "$subj" -in "$csr" -out "$tmpdir/cert.pem"

vflags=(); [ "$test_expired" = yes ] && vflags=(-no_check_time)   # expired test cert: verify all but time
openssl verify "${vflags[@]}" -CAfile "$ISSUING_DIR/certs/ca-chain.pem" "$tmpdir/cert.pem" >/dev/null \
  || die "issued certificate does not verify against the CA chain."
serial="$(openssl x509 -in "$tmpdir/cert.pem" -noout -serial | cut -d= -f2)"
fp="$(cert_fp "$tmpdir/cert.pem")"
out="$ISSUING_DIR/issued/${cn}.${serial}.cert.pem"
install -m 0644 "$tmpdir/cert.pem" "$out"
install -m 0644 "$tmpdir/cert.pem" "$ISSUING_DIR/issued/${cn}.cert.pem"     # "latest" for this name

approval_consume "$approval"
log_event issue ok profile="$profile" cn="$cn" serial="$serial" sha256="$fp" days="$days" test_expired="$test_expired" \
  sans="${sans[*]:-}" not_after="$(openssl x509 -in "$out" -noout -enddate | cut -d= -f2)" \
  request="$approval" approved_by="$APPROVED_BY"
notice "certificate ISSUED: CN=$cn profile=$profile serial=$serial request=$approval approved_by=[$APPROVED_BY]"

say "Issued:"
openssl x509 -in "$out" -noout -subject -serial -enddate -ext subjectAltName,extendedKeyUsage 2>/dev/null | sed 's/^/    /'
info "SHA-256: $fp"
info "File:    $out"
