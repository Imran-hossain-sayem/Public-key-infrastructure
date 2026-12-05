#!/usr/bin/env bash
# =====================================================================
# Phase 7 (R13, D-09, D-26..D-28): two-person approval for CA operations. Sourced by request-approval.sh,
# issue-cert.sh, revoke-cert.sh and register-approver.sh, after lib.sh. Never executed directly.
#
# The idea in one line: a voice, a video or an e-mail can be faked; a signature made with an approver's own
# key cannot. The issuing CA does nothing unless enough REGISTERED approvers have signed the exact request.
#
#   request   /ca/approvals/requests/REQ-<time>-<rand>.json    (written by request-approval.sh; public)
#   signature /ca/approvals/signatures/REQ-....<ROLE>.sig      (Ed25519 over the request file's exact bytes)
#   registry  /ca/issuing/approvers/registry.json + .sig        (approver public keys; signed by the issuing CA,
#                                                                so only someone with the ISSUING passphrase can
#                                                                add or remove an approver, D-28)
#   used      /ca/issuing/approvals-used/REQ-...                (in the CA's OWN volume: an approval works once)
#
# Approvals needed (D-27): issue 2, revoke 2, release-hold 2, hold 1. The requester never counts as an
# approver of their own request. Operations that do not exist cannot be approved: there is NO operation
# that exports a private key.
# =====================================================================

APPROVALS_DIR="${APPROVALS_DIR:-/ca/approvals}"
REGISTRY_DIR="$ISSUING_DIR/approvers"
USED_DIR="$ISSUING_DIR/approvals-used"
APPROVER_ROLES="IT-OFFICER-1 IT-OFFICER-2 LAB-MANAGER"
APPROVAL_VALID_HOURS=24
OPERATIONS="issue revoke hold release-hold"

approvals_needed() {
  case "$1" in hold) echo 1 ;; issue|revoke|release-hold) echo 2 ;; *) echo 99 ;; esac
}

profile_default_days() {
  case "$1" in server|ocsp) echo 90 ;; branch-client) echo 180 ;; doc-signing|tsa) echo 365 ;; *) echo 0 ;; esac
}

# SECURITY ALERT: CA event log + alerts log + the issuing-ca container log (seen by `docker compose logs`).
alert() {
  local what="$1"; shift
  log_event alert "$what" "$@"
  local logdir="$ISSUING_DIR/log"
  if [ -d "$logdir" ]; then
    local args=(--arg ts "$(utc_now)" --arg alert "$what" --arg operator "${CA_OPERATOR:-unrecorded}") f='{ts:$ts, alert:$alert, operator:$operator}' kv
    for kv in "$@"; do args+=(--arg "${kv%%=*}" "${kv#*=}"); f="${f%\}}, ${kv%%=*}:\$${kv%%=*}}"; done
    jq -cn "${args[@]}" "$f" >> "$logdir/alerts.jsonl"
  fi
  { [ -w /proc/1/fd/1 ] && printf '[SECURITY ALERT] %s %s %s\n' "$(utc_now)" "$what" "$*" > /proc/1/fd/1; } 2>/dev/null || true
  printf '\n    !!! SECURITY ALERT: %s  (%s)\n' "$what" "$*" >&2
}

# NOTICE: every approved CA operation is announced the same way, so a wrongly approved one is noticed.
notice() {
  { [ -w /proc/1/fd/1 ] && printf '[CA NOTICE] %s %s\n' "$(utc_now)" "$*" > /proc/1/fd/1; } 2>/dev/null || true
}

ed25519_pub_fp() { openssl pkey -pubin -in "$1" -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1; }

# Verify the registry signature with the issuing CA's public key. Prints nothing; returns 0/1.
registry_ok() {
  local reg="$REGISTRY_DIR/registry.json" sig="$REGISTRY_DIR/registry.sig" pub
  [ -s "$reg" ] && [ -s "$sig" ] || return 1
  pub="$(mktemp)"; openssl x509 -in "$ISSUING_DIR/certs/issuing-ca.cert.pem" -noout -pubkey > "$pub"
  openssl dgst -sha384 -verify "$pub" -signature "$sig" "$reg" >/dev/null 2>&1; local rc=$?
  rm -f "$pub"; return $rc
}

registry_pubkey() {   # role -> writes that role's registered public key PEM to stdout
  jq -r --arg r "$1" '.approvers[] | select(.role == $r) | .public_key_pem' "$REGISTRY_DIR/registry.json"
}

valid_req_id() { [[ "$1" =~ ^REQ-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$ ]]; }

# approval_gate <REQ-id> <action>
# On success: sets APPROVED_BY (space-separated roles) and REQ_FILE; returns 0.
# On failure: raises a SECURITY ALERT, logs a refusal, and exits (die). Runs BEFORE any passphrase prompt.
approval_gate() {
  local id="$1" action="$2" need now exp requester f role pubf valid=() invalid=() self=""
  need="$(approvals_needed "$action")"
  valid_req_id "$id" || { alert approval_refused action="$action" request="$id" why="malformed request id"; die "'$id' is not an approval request id."; }
  REQ_FILE="$APPROVALS_DIR/requests/$id.json"
  [ -s "$REQ_FILE" ] || { alert approval_refused action="$action" request="$id" why="no such request"; die "no approval request $id."; }

  if ! registry_ok; then
    alert approver_registry_invalid request="$id" why="registry missing or its issuing-CA signature does not verify"
    die "the approver registry is missing or has been ALTERED (its signature does not verify). Nothing can be approved until it is re-registered with the ISSUING passphrase."
  fi
  [ "$(jq -r '.op.action' "$REQ_FILE")" = "$action" ] \
    || { alert approval_refused request="$id" why="request is for $(jq -r '.op.action' "$REQ_FILE"), not $action"; die "request $id is not a '$action' request."; }
  if [ -e "$USED_DIR/$id" ]; then
    alert approval_replay request="$id" action="$action" why="approval already used"
    die "request $id was ALREADY USED. An approval is valid for one operation only; make a new request."
  fi
  now="$(date -u +%s)"; exp="$(jq -r '.expires_epoch' "$REQ_FILE")"
  [ "$now" -lt "$exp" ] || { alert approval_refused request="$id" why="request expired"; die "request $id expired at $(jq -r .expires "$REQ_FILE"). Make a new request."; }

  requester="$(jq -r '.requested_by' "$REQ_FILE")"
  for f in "$APPROVALS_DIR"/signatures/"$id".*.sig; do
    [ -e "$f" ] || continue
    role="${f##*/$id.}"; role="${role%.sig}"
    if ! grep -qw -- "$role" <<<"$APPROVER_ROLES" || [ -z "$(registry_pubkey "$role")" ]; then
      invalid+=("$role(unregistered)"); continue
    fi
    pubf="$(mktemp)"; registry_pubkey "$role" > "$pubf"
    if openssl pkeyutl -verify -pubin -inkey "$pubf" -rawin -in "$REQ_FILE" -sigfile "$f" >/dev/null 2>&1; then
      if [ "$role" = "$requester" ]; then self="$role"; else valid+=("$role"); fi
    else
      invalid+=("$role(bad-signature)")
    fi
    rm -f "$pubf"
  done
  [ "${#invalid[@]}" -eq 0 ] || alert forged_or_invalid_approval request="$id" action="$action" signatures="${invalid[*]}" \
                                       why="signature not made by the registered key for that role, or request changed after signing"
  [ -z "$self" ] || alert self_approval_ignored request="$id" role="$self" why="the requester cannot approve their own request"

  if [ "${#valid[@]}" -lt "$need" ]; then
    alert approval_missing request="$id" action="$action" requested_by="$requester" channel="$(jq -r .channel "$REQ_FILE")" \
          valid_approvals="${valid[*]:-none}" needed="$need"
    log_event "$action" refused request="$id" reason="only ${#valid[@]} of $need required approvals"
    die "REFUSED: $action needs $need approval(s) from registered approvers other than the requester; valid: ${valid[*]:-none}. Nothing was signed."
  fi
  APPROVED_BY="${valid[*]}"
  info "approvals OK for $id: $APPROVED_BY (needed $need; requested by $requester via $(jq -r .channel "$REQ_FILE"))"
}

approval_consume() {   # mark the request as used (in the CA's own volume)
  mkdir -p "$USED_DIR"
  jq -cn --arg ts "$(utc_now)" --arg by "$APPROVED_BY" '{used_at:$ts, approved_by:$by}' > "$USED_DIR/$1"
}

# Read one field of the approved request (call only after approval_gate).
req_field() { jq -r "$1 // empty" "$REQ_FILE"; }
