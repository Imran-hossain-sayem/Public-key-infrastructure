#!/usr/bin/env bash
# =====================================================================
# Phase 7 (R13, D-09): an APPROVER's own tool. Each role has its own container with NO network and its own
# key volume (approver-it1 / approver-it2 / approver-mgr), like a personal PC.
#
#   docker compose run --rm approver-it1 keygen          (once: Ed25519 key, YOUR password; prints the fingerprint)
#   docker compose run --rm approver-it1 list            (open requests)
#   docker compose run --rm approver-it1 approve REQ-... (read it, confirm the call-back, sign with your password)
#
# The key never leaves this container's volume; only the public key and signatures go to the shared
# approvals volume. This tool cannot approve a request that you made yourself, or one that has expired.
# =====================================================================
set -euo pipefail
umask 077
ROLE="${APPROVER_ROLE:?APPROVER_ROLE not set}"
KEYDIR="${APPROVER_DIR:-/approver}"
X="${APPROVALS_DIR:-/approvals}"
say()  { printf '\n==> %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
fp()   { openssl pkey -pubin -in "$1" -outform DER | sha256sum | cut -d' ' -f1; }

cmd="${1:-}"; [ $# -gt 0 ] && shift
case "$cmd" in
  keygen)
    [ -e "$KEYDIR/key.pem" ] && die "$ROLE already has a key. (To replace it, the team must first remove $ROLE from the registry.)"
    mkdir -p "$X/keys"; chmod 755 "$X/keys"           # public keys only (the private key stays in $KEYDIR)
    say "Creating the approval key for $ROLE. OpenSSL asks for YOUR APPROVER PASSWORD twice (at least 12 characters)."
    openssl genpkey -algorithm ed25519 -aes-256-cbc -out "$KEYDIR/key.pem.new" \
      || { rm -f "$KEYDIR/key.pem.new"; die "key generation failed (passwords did not match?). Nothing kept; run keygen again."; }
    say "Exporting the PUBLIC key: enter the same password once more."
    openssl pkey -in "$KEYDIR/key.pem.new" -pubout -out "$X/keys/$ROLE.pub.pem.new" \
      || { rm -f "$KEYDIR/key.pem.new" "$X/keys/$ROLE.pub.pem.new"; die "wrong password; nothing kept. Run keygen again."; }
    mv "$KEYDIR/key.pem.new" "$KEYDIR/key.pem"; chmod 600 "$KEYDIR/key.pem"
    mv "$X/keys/$ROLE.pub.pem.new" "$X/keys/$ROLE.pub.pem"; chmod 644 "$X/keys/$ROLE.pub.pem"
    say "Done. $ROLE public-key SHA-256 (write it down; you read it out at registration):"
    info "$(fp "$X/keys/$ROLE.pub.pem")" ;;

  pubkey)
    [ -s "$X/keys/$ROLE.pub.pem" ] || die "no public key for $ROLE yet; run keygen."
    info "$ROLE public-key SHA-256: $(fp "$X/keys/$ROLE.pub.pem")" ;;

  list)
    now="$(date -u +%s)"; n=0
    for f in "$X"/requests/REQ-*.json; do
      [ -e "$f" ] || continue
      [ "$(jq -r .expires_epoch "$f")" -gt "$now" ] || continue
      id="$(jq -r .id "$f")"; mine=""; [ -e "$X/signatures/$id.$ROLE.sig" ] && mine=" [you approved]"
      jq -r --arg m "$mine" '"  \(.id)  \(.op.action) \(.op.cn)  by \(.requested_by) via \(.channel)\($m)"' "$f"; n=$((n+1))
    done
    [ "$n" -gt 0 ] || info "no open requests." ;;

  approve)
    id="${1:-}"
    [[ "$id" =~ ^REQ-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$ ]] || die "usage: approve REQ-<id> (see: list)"
    f="$X/requests/$id.json"; [ -s "$f" ] || die "no request $id."
    [ -s "$KEYDIR/key.pem" ] || die "$ROLE has no key yet; run keygen first."
    [ "$(jq -r .expires_epoch "$f")" -gt "$(date -u +%s)" ] || die "request $id has EXPIRED. It must be requested again."
    [ "$(jq -r .requested_by "$f")" != "$ROLE" ] || die "you ($ROLE) made this request. Someone else must approve it."
    say "Request $id"
    jq -r '"    ACTION:        \(.op.action | ascii_upcase)\n    certificate:   \(.op.cn)  \(.op.serial // "")\n    profile/days:  \(.op.profile // "-") \(.op.days // "")\n    names (SAN):   \((.op.sans // []) | join(", "))\n    reason:        \(.op.reason // "-")\n    CSR key SHA-256: \(.op.csr_public_key_sha256 // "-")\n    REQUESTED BY:  \(.requested_by)   via \(.channel)\n    why:           \(.why)\n    created:       \(.created)   valid until \(.expires)"' "$f"
    cat <<'EOF'

    Before you approve, check (certificate policy, Phase 7):
      1. CALL BACK the requester on the number in the STAFF DIRECTORY, not a number from the message or call.
      2. A voice, video or e-mail is NOT proof of identity. Urgency or pressure is a warning sign, not a reason.
      3. Is this certificate name / action expected? If anything is odd: do NOT approve; tell the other approvers.
EOF
    printf '\n    Did you complete the call-back and do you approve this exact request? Type YES to sign: '
    read -r ans; ans="$(printf '%s' "$ans" | tr -d '[:space:]' | tr 'a-z' 'A-Z')"
    [ "$ans" = YES ] || die "not approved. Nothing was signed."
    mkdir -p "$X/signatures"; chmod 755 "$X/signatures"
    say "Signing with the $ROLE key: enter YOUR APPROVER PASSWORD."
    ok=no
    for i in 1 2 3; do
      if openssl pkeyutl -sign -inkey "$KEYDIR/key.pem" -rawin -in "$f" -out "$X/signatures/$id.$ROLE.sig.new"; then ok=yes; break; fi
      [ "$i" -lt 3 ] && info "That did not work (usually a mistyped password). Attempt $((i+1)) of 3."
    done
    [ "$ok" = yes ] || { rm -f "$X/signatures/$id.$ROLE.sig.new"; die "3 failed attempts; nothing was signed."; }
    chmod 644 "$X/signatures/$id.$ROLE.sig.new"; mv -f "$X/signatures/$id.$ROLE.sig.new" "$X/signatures/$id.$ROLE.sig"
    say "Approved by $ROLE: $id. (The CA still needs every other required approval.)" ;;

  *) sed -n '2,13p' "$0"; exit 1 ;;
esac
