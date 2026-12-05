#!/usr/bin/env bash
# =====================================================================
# Revoke, HOLD or RELEASE a leaf certificate from an APPROVED request and publish a new CRL
# (run by a STUDENT; asks for the ISSUING passphrase twice: once for the CA database, once to sign the CRL)
#
#   docker compose exec issuing-ca bash /pki/scripts/revoke-cert.sh --approval REQ-20261205T090000Z-a1b2c3
#
# Phase 7 (R13, D-09, D-27): the operation comes from the signed request (request-approval.sh):
#   hold          1 approval   fast, REVERSIBLE: the certificate stops working at once (CRL reason certificateHold)
#   revoke        2 approvals  permanent; reasons keyCompromise | affiliationChanged | superseded |
#                              cessationOfOperation | unspecified. A held certificate can be made permanent.
#   release-hold  2 approvals  the certificate works again (removed from the next CRL)
# So a faked urgent "revoke it now!" call can cause at most a short, undoable outage, and a real compromise
# can still be stopped within minutes by one approver.
#
# Only certificates issued by this CA can be changed; CA certificates cannot (the issuing CA is revoked only
# on the ROOT CRL, at a root ceremony). nginx picks up the new CRL within about 10 s (D-19).
# =====================================================================
source /pki/scripts/lib.sh
source /pki/scripts/approvals-lib.sh

approval=""
while [ $# -gt 0 ]; do
  case "$1" in
    --approval) approval="${2:-}"; shift $(( $# > 1 ? 2 : 1 )) ;;
    --cn|--serial|--reason)
      die "from Phase 7 the certificate and reason come only from the APPROVED request. First:
       bash /pki/scripts/request-approval.sh revoke|hold|release-hold --cn ... --requested-by ... --channel ... --why ...
       then the approvers sign it, then: revoke-cert.sh --approval REQ-..." ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) die "unknown argument '$1' (see --help)" ;;
  esac
done
[ -s "$ISSUING_DIR/certs/issuing-ca.cert.pem" ] || die "issuing CA not installed yet."
if [ -z "$approval" ]; then
  alert approval_missing action=revoke why="revoke-cert.sh run without --approval"
  log_event revoke refused reason="no approval request given"
  die "REFUSED: revoking or holding needs an approved request (--approval REQ-...). Nothing was changed."
fi
valid_req_id "$approval" && [ -s "$APPROVALS_DIR/requests/$approval.json" ] \
  || { alert approval_refused request="$approval" why="no such request"; die "no approval request $approval."; }
action="$(jq -r '.op.action' "$APPROVALS_DIR/requests/$approval.json")"
case "$action" in revoke|hold|release-hold) ;; *) die "request $approval is a '$action' request, not revoke/hold/release-hold." ;; esac
approval_gate "$approval" "$action"
serial="$(req_field .op.serial)" reason="$(req_field .op.reason)"

db="$ISSUING_DIR/index.txt"
# index.txt columns (tab separated): status, notAfter, revocationDate[,reason], serial, file, subject
[[ "$serial" =~ ^[0-9A-F]+$ ]] || die "serial '$serial' is not hexadecimal."
row="$(awk -F'\t' -v s="$serial" '$4==s {print $1 "|" $3}' "$db")"
st="${row%%|*}" revf="${row#*|}"
held=no; [ "$st" = R ] && [[ "$revf" == *,certificateHold ]] && held=yes
case "$action:$st:$held" in
  hold:V:no|revoke:V:no|revoke:R:yes|release-hold:R:yes) ;;
  *) log_event "$action" refused serial="$serial" request="$approval" reason="certificate state '$st' (held=$held) does not allow $action"
     die "serial $serial is in state '$st' (on hold: $held); '$action' is not possible." ;;
esac
cert="$ISSUING_DIR/newcerts/$serial.pem"
[ -s "$cert" ] || die "the CA's copy of $serial ($cert) is missing."
openssl x509 -in "$cert" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE' && die "refusing to change a CA certificate here."

case "$action" in
  hold)         what="put ON HOLD (reversible: stops working now; release needs 2 approvals)" ;;
  revoke)       what="REVOKED permanently (reason: $reason)"; if [ "$held" = yes ]; then what+=", replacing its hold"; fi ;;
  release-hold) what="RELEASED from hold (it will work again)" ;;
esac
say "Certificate to be $what:"
openssl x509 -in "$cert" -noout -subject -serial -enddate | sed 's/^/    /'
info "SHA-256: $(cert_fp "$cert")"
info "approved by: $APPROVED_BY   (request $approval)"
need_tty
confirm_yes "This changes which certificates the lab accepts."

# Undo a hold in the CA database (the entry goes back to V; the next CRL no longer lists it).
unhold_db() {
  local t; t="$(mktemp "$ISSUING_DIR/tmp/index.XXXXXX")"
  awk -F'\t' -v OFS='\t' -v s="$serial" '$4==s && $1=="R" && $3 ~ /,certificateHold$/ {$1="V"; $3=""} {print}' "$db" > "$t"
  cp -p "$db" "$db.before-release"; cat "$t" > "$db"; rm -f "$t"
}

case "$action" in
  hold)
    say "Recording the HOLD in the CA database. Enter the ISSUING passphrase."
    with_retries openssl ca -config "$PROFILES/issuing-ca.cnf" -revoke "$cert" -crl_reason certificateHold ;;
  revoke)
    [ "$held" = yes ] && unhold_db
    say "Recording the revocation in the CA database. Enter the ISSUING passphrase."
    if ! with_retries openssl ca -config "$PROFILES/issuing-ca.cnf" -revoke "$cert" -crl_reason "$reason"; then
      [ "$held" = yes ] && cp -p "$db.before-release" "$db"; exit 1
    fi ;;
  release-hold)
    unhold_db ;;
esac
want=R; [ "$action" = release-hold ] && want=V
[ "$(awk -F'\t' -v s="$serial" '$4==s {print $1}' "$db")" = "$want" ] || die "the CA database does not show $serial as $want."
approval_consume "$approval"
log_event "$action" ok serial="$serial" subject="$(openssl x509 -in "$cert" -noout -subject -nameopt compat | cut -d= -f2-)" \
  reason="${reason:-}" sha256="$(cert_fp "$cert")" request="$approval" approved_by="$APPROVED_BY"
notice "certificate $action: serial=$serial CN=$(req_field .op.cn) ${reason:+reason=$reason }request=$approval approved_by=[$APPROVED_BY]"

say "Signing and publishing the new CRL ($([ "$action" = release-hold ] && echo 'first' || echo 'second') passphrase prompt)."
bash /pki/scripts/gen-crl.sh
crl="$(openssl crl -in "$ISSUING_DIR/crl/issuing-ca.crl.pem" -noout -text)"
if [ "$action" = release-hold ]; then
  ! grep -q "Serial Number: $serial" <<<"$crl" || die "the new CRL still lists $serial. Investigate."
  say "Released $serial: it is accepted again once nginx reloads the CRL (about 10 s)."
else
  grep -q "Serial Number: $serial" <<<"$crl" || die "the new CRL does not list $serial. Investigate before relying on it."
  say "$([ "$action" = hold ] && echo "Put $serial ON HOLD" || echo "Revoked $serial ($reason)") and published it on the CRL."
fi
info "nginx reloads the CRL within about 10 seconds; check: docker compose exec nginx tail -n 3 /var/log/nginx/crl-reload.jsonl"
