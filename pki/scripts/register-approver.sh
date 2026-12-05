#!/usr/bin/env bash
# =====================================================================
# Phase 7 (D-28): add or remove approvers in the SIGNED approver registry (run by a STUDENT; ISSUING passphrase).
#
#   docker compose exec issuing-ca bash /pki/scripts/register-approver.sh --add IT-OFFICER-1 --add IT-OFFICER-2 --add LAB-MANAGER
#   docker compose exec issuing-ca bash /pki/scripts/register-approver.sh --remove IT-OFFICER-2
#   docker compose exec issuing-ca bash /pki/scripts/register-approver.sh --reset --add ...   (only if the registry was damaged)
#
# For each --add, the approver's public key (made by `approver-xxx keygen`) is read from the approvals volume and
# its SHA-256 is shown. The APPROVER reads out the fingerprint their keygen printed; you type its last 8
# characters. A key swapped on the way does not match. The new registry is signed with the issuing-CA key,
# so nobody can add an approver without the ISSUING passphrase. Every change is logged and announced.
# =====================================================================
source /pki/scripts/lib.sh
source /pki/scripts/approvals-lib.sh

adds=() removes=() reset=no
while [ $# -gt 0 ]; do
  case "$1" in
    --add)    adds+=("$2"); shift 2 ;;
    --remove) removes+=("$2"); shift 2 ;;
    --reset)  reset=yes; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) die "unknown argument '$1' (see --help)" ;;
  esac
done
[ $(( ${#adds[@]} + ${#removes[@]} )) -gt 0 ] || die "nothing to do: give --add ROLE and/or --remove ROLE."
for r in "${adds[@]}" "${removes[@]}"; do
  grep -qw -- "$r" <<<"$APPROVER_ROLES" || die "unknown role '$r'. Roles: $APPROVER_ROLES (D-26)."
done
ca_key="$ISSUING_DIR/private/issuing-ca.key.pem"
[ -s "$ISSUING_DIR/certs/issuing-ca.cert.pem" ] || die "issuing CA not installed yet."
mkdir -p "$REGISTRY_DIR"; chmod 755 "$REGISTRY_DIR"

current='{"approvers":[]}'
if [ "$reset" = no ] && [ -e "$REGISTRY_DIR/registry.json" ]; then
  if ! registry_ok; then
    alert approver_registry_invalid why="registry signature does not verify at registration"
    die "the current registry has been ALTERED or its signature is missing. Investigate; to rebuild it, rerun with --reset and register every approver again."
  fi
  current="$(cat "$REGISTRY_DIR/registry.json")"
elif [ "$reset" = yes ]; then
  alert approver_registry_reset why="operator rebuilds the approver registry from scratch"
fi

for r in "${removes[@]}"; do
  jq -e --arg r "$r" '.approvers[] | select(.role == $r)' <<<"$current" >/dev/null || die "$r is not registered."
  current="$(jq --arg r "$r" '.approvers |= map(select(.role != $r))' <<<"$current")"
  info "removing $r"
done

for r in "${adds[@]}"; do
  jq -e --arg r "$r" '.approvers[] | select(.role == $r)' <<<"$current" >/dev/null \
    && die "$r is already registered. To change its key, --remove $r first (in the same command: --remove $r --add $r)."
  pub="$APPROVALS_DIR/keys/$r.pub.pem"
  [ -s "$pub" ] || die "no public key for $r in $APPROVALS_DIR/keys/. The approver runs keygen first."
  openssl pkey -pubin -in "$pub" -noout -text 2>/dev/null | grep -q 'ED25519 Public-Key' || die "$pub is not an Ed25519 public key."
  fp="$(ed25519_pub_fp "$pub")"
  printf '\n    %s public-key SHA-256:\n    %s\n' "$r" "$fp"
  printf '    Ask %s to READ OUT the fingerprint their keygen printed (in person or on a known number).\n' "$r"
  printf '    Type its LAST 8 characters: '
  read -r typed; typed="$(printf '%s' "$typed" | tr -d ': ' | tr 'A-F' 'a-f')"
  [ "$typed" = "${fp: -8}" ] || { alert approver_fingerprint_mismatch role="$r" why="typed fingerprint does not match the submitted key"; die "fingerprint does not match: this may not be $r's key. Nothing was registered."; }
  current="$(jq --arg r "$r" --arg k "$(cat "$pub")" --arg fp "$fp" --arg ts "$(utc_now)" \
             '.approvers += [{role:$r, public_key_pem:$k, public_key_sha256:$fp, registered:$ts}]' <<<"$current")"
  info "$r: fingerprint confirmed."
done

need_tty
tmp="$(mktemp -d "$ISSUING_DIR/tmp/reg.XXXXXX")"; trap 'rm -rf "$tmp"' EXIT
jq -S --arg ts "$(utc_now)" '.updated = $ts | .approvers |= sort_by(.role)' <<<"$current" > "$tmp/registry.json"
say "Signing the approver registry with the issuing-CA key. Enter the ISSUING passphrase."
with_retries openssl dgst -sha384 -sign "$ca_key" -out "$tmp/registry.sig" "$tmp/registry.json"
install -m 0644 "$tmp/registry.json" "$REGISTRY_DIR/registry.json.new"
install -m 0644 "$tmp/registry.sig"  "$REGISTRY_DIR/registry.sig.new"
mv -f "$REGISTRY_DIR/registry.json.new" "$REGISTRY_DIR/registry.json"
mv -f "$REGISTRY_DIR/registry.sig.new"  "$REGISTRY_DIR/registry.sig"
registry_ok || die "the new registry does not verify. Investigate."
roles="$(jq -r '[.approvers[].role] | join(" ")' "$REGISTRY_DIR/registry.json")"
log_event approver_registry ok added="${adds[*]:-}" removed="${removes[*]:-}" reset="$reset" approvers="$roles"
notice "approver registry changed: added=[${adds[*]:-}] removed=[${removes[*]:-}] now=[$roles]"
say "Approver registry signed. Registered approvers: ${roles:-none}"
