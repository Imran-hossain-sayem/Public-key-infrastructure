#!/usr/bin/env bash
# =====================================================================
# Phase 7 (R13): write down a CA operation as an APPROVAL REQUEST. No passphrase; nothing is signed here.
#
#   docker compose exec issuing-ca bash /pki/scripts/request-approval.sh issue \
#       --profile branch-client --csr /ca/issuing/requests/BR-03.csr.pem --cn BR-03 \
#       --requested-by "IT-OFFICER-1" --channel in-person --why "new upload PC for branch 3"
#   ... request-approval.sh revoke       --cn BR-02 --reason keyCompromise   --requested-by ... --channel ... --why ...
#   ... request-approval.sh hold         --cn BR-01                          --requested-by ... --channel ... --why ...
#   ... request-approval.sh release-hold --cn BR-01                          --requested-by ... --channel ... --why ...
#
#   --requested-by  who ASKED (a role such as IT-OFFICER-1, or e.g. "MD (phone call)"). That role cannot approve it.
#   --channel       how the request arrived: in-person | phone | email | video | ticket
#   --why           the reason, in plain words (shown to the approvers)
#
# Then approvers sign it (each with their own key and password, on their own "PC"):
#   docker compose run --rm approver-it2 approve REQ-...
# and the operator runs issue-cert.sh / revoke-cert.sh with --approval REQ-... (ISSUING passphrase).
#
# There is deliberately NO operation for sending, exporting or copying a private key. Asking for one raises
# a SECURITY ALERT.
# =====================================================================
source /pki/scripts/lib.sh
source /pki/scripts/approvals-lib.sh

action="${1:-}"; [ $# -gt 0 ] && shift
case "$action" in
  issue|revoke|hold|release-hold) ;;
  -h|--help|"") sed -n '2,24p' "$0"; exit 0 ;;
  *) alert no_such_operation requested_action="$action" \
           why="only issue, revoke, hold and release-hold exist; private keys are never exported"
     die "there is no '$action' operation. The CA can only issue, revoke, hold or release certificates. Private keys are NEVER sent, exported or copied, whoever asks and however urgent it sounds. This request has been reported as a security alert." ;;
esac

profile="" csr="" cn="" days="" test_expired=no reason="" serial="" requested_by="" channel="" why=""
sans=(); pc_args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --profile) profile="$2"; pc_args+=("$1" "$2"); shift 2 ;;
    --csr)     csr="$2";     pc_args+=("$1" "$2"); shift 2 ;;
    --cn)      cn="$2";      pc_args+=("$1" "$2"); shift 2 ;;
    --san)     sans+=("$2"); pc_args+=("$1" "$2"); shift 2 ;;
    --days)    days="$2";    pc_args+=("$1" "$2"); shift 2 ;;
    --test-expired) test_expired=yes; shift ;;
    --serial)  serial="$(printf '%s' "$2" | tr 'a-f' 'A-F' | tr -d ':')"; shift 2 ;;
    --reason)  reason="$2"; shift 2 ;;
    --requested-by) requested_by="$2"; shift 2 ;;
    --channel) channel="$2"; shift 2 ;;
    --why)     why="$2"; shift 2 ;;
    *) die "unknown argument '$1' (see --help)" ;;
  esac
done
[ -n "$requested_by" ] && [ ${#requested_by} -le 60 ] || die "--requested-by is required (at most 60 characters)."
case "$channel" in in-person|phone|email|video|ticket) ;; *) die "--channel must be in-person, phone, email, video or ticket." ;; esac
[ -n "$why" ] && [ ${#why} -le 200 ] || die "--why is required (at most 200 characters)."
[ -s "$ISSUING_DIR/certs/issuing-ca.cert.pem" ] || die "issuing CA not installed yet."
mkdir -p "$APPROVALS_DIR/requests" "$APPROVALS_DIR/signatures"
chmod 755 "$APPROVALS_DIR/requests" "$APPROVALS_DIR/signatures"   # public material; read by the read-only dashboard

db="$ISSUING_DIR/index.txt"
status_of() { awk -F'\t' -v s="$1" '$4==s {print $1 "|" $3}' "$db"; }
cn_of()     { awk -F'\t' -v s="$1" '$4==s {n=split($6,a,"/CN="); print a[n]}' "$db"; }

if [ "$action" = issue ]; then
  [ -n "$profile" ] && [ -n "$csr" ] && [ -n "$cn" ] || die "issue needs --profile, --csr and --cn."
  [ -s "$csr" ] || die "CSR $csr not found."
  if ! decision="$(bash /pki/scripts/policy-check.sh "${pc_args[@]}")"; then
    log_event approval_request refused action=issue cn="$cn" reason="${decision#REFUSED: }"
    die "$decision (not sent for approval)"
  fi
  : "${days:=$(profile_default_days "$profile")}"
  csr_sha="$(openssl req -in "$csr" -outform DER | sha256sum | cut -d' ' -f1)"
  op="$(jq -cn --arg p "$profile" --arg csr "$csr" --arg cn "$cn" --arg d "$days" --arg te "$test_expired" \
        --arg h "$csr_sha" --arg k "$(csr_pubkey_fp "$csr")" '$ARGS.positional as $s |
        {action:"issue", profile:$p, cn:$cn, sans:$s, days:($d|tonumber), test_expired:$te, csr:$csr,
         csr_sha256:$h, csr_public_key_sha256:$k}' --args "${sans[@]}")"
else
  { [ -n "$cn" ] && [ -z "$serial" ]; } || { [ -z "$cn" ] && [ -n "$serial" ]; } || die "give exactly one of --cn or --serial."
  if [ -n "$cn" ]; then
    case "$action" in
      release-hold) serial="$(awk -F'\t' -v cn="$cn" '$1=="R" && $3 ~ /,certificateHold$/ && $6 ~ ("/CN=" cn "$") {s=$4} END{print s}' "$db")" ;;
      revoke)       serial="$(awk -F'\t' -v cn="$cn" '($1=="V" || ($1=="R" && $3 ~ /,certificateHold$/)) && $6 ~ ("/CN=" cn "$") {s=$4} END{print s}' "$db")" ;;
      *)            serial="$(awk -F'\t' -v cn="$cn" '$1=="V" && $6 ~ ("/CN=" cn "$") {s=$4} END{print s}' "$db")" ;;
    esac
    [ -n "$serial" ] || die "no certificate for CN=$cn in a state that allows '$action'."
  fi
  st="$(status_of "$serial")"
  case "$action:$st" in
    hold:V\|*|revoke:V\|*|revoke:R\|*,certificateHold|release-hold:R\|*,certificateHold) ;;
    *) die "serial $serial (state '${st:-unknown}') does not allow '$action'." ;;
  esac
  if [ "$action" = revoke ]; then
    case "$reason" in keyCompromise|affiliationChanged|superseded|cessationOfOperation|unspecified) ;;
      *) die "--reason must be one of keyCompromise, affiliationChanged, superseded, cessationOfOperation, unspecified" ;; esac
  else
    [ -z "$reason" ] || die "--reason is only for revoke."
  fi
  op="$(jq -cn --arg a "$action" --arg s "$serial" --arg cn "$(cn_of "$serial")" --arg r "$reason" \
        '{action:$a, serial:$s, cn:$cn} + (if $r == "" then {} else {reason:$r} end)')"
fi

id="REQ-$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 3)"
now="$(date -u +%s)"; exp=$((now + APPROVAL_VALID_HOURS * 3600))
umask 022
jq -S -n --arg id "$id" --arg by "$requested_by" --arg ch "$channel" --arg why "$why" --argjson op "$op" \
  --arg created "$(utc_now)" --arg expires "$(date -u -d "@$exp" +%Y-%m-%dT%H:%M:%SZ)" --argjson exp "$exp" \
  --argjson need "$(approvals_needed "$action")" \
  '{id:$id, requested_by:$by, channel:$ch, why:$why, op:$op, created:$created, expires:$expires,
    expires_epoch:$exp, approvals_needed:$need}' > "$APPROVALS_DIR/requests/$id.json"
log_event approval_request ok request="$id" action="$action" requested_by="$requested_by" channel="$channel"
notice "approval request $id: $action $(jq -r '.op.cn' "$APPROVALS_DIR/requests/$id.json") requested by $requested_by via $channel"

say "Approval request created: $id"
jq -r '"    action:        \(.op.action)\n    certificate:   \(.op.cn) \(.op.serial // "") \(.op.profile // "")\n    requested by:  \(.requested_by) (via \(.channel))\n    why:           \(.why)\n    needs:         \(.approvals_needed) approval(s) from registered approvers other than the requester\n    valid until:   \(.expires)"' \
  "$APPROVALS_DIR/requests/$id.json"
info "Approvers sign it with:  docker compose run --rm approver-<it1|it2|mgr> approve $id"
