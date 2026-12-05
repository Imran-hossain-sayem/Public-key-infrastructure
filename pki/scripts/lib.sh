#!/usr/bin/env bash
# Shared helpers for the Dhrubotara lab CA scripts. Sourced, never executed directly.
#
# Safety rules built into every CA script:
#   * umask 077: everything the CA writes is readable by its owner only.
#   * No script accepts, stores, echoes or generates a passphrase. OpenSSL prompts the
#     operator directly on the terminal (decision D-08).
#   * Scripts print only PUBLIC information: subjects, serials, fingerprints, dates.
set -euo pipefail
umask 077

PROFILES=/pki/profiles
ROOT_DIR=/ca/root
ISSUING_DIR=/ca/issuing
TRANSFER_DIR=/ca/transfer
PUBLIC_DIR=/ca/public
SUBJ_PREFIX="/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)"

say()  { printf '\n==> %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

utc_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# SHA-256 fingerprint of a PEM certificate (public), as AA:BB:...
cert_fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }

# SHA-256 of the DER SubjectPublicKeyInfo of a CSR or certificate (public).
csr_pubkey_fp() { openssl req  -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1; }
cert_pubkey_fp() { openssl x509 -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1; }

need_tty() {
  [ -t 0 ] || die "this step prompts for the CA passphrase, so it must run in an interactive terminal (do not use -T)."
}

# Ask the operator to compare a fingerprint against the written ceremony record by typing
# its last 8 hex characters. This is an out-of-band check: it fails if the file was swapped.
confirm_fingerprint() {
  local label="$1" fp="$2" typed want
  want="$(printf '%s' "$fp" | tr -d ':' | tr 'a-f' 'A-F' | tail -c 8)"
  printf '\n    %s SHA-256 fingerprint:\n    %s\n' "$label" "$fp"
  printf '    Compare it with the value in your ceremony record (written down earlier).\n'
  printf '    Type its LAST 8 hex characters to confirm: '
  read -r typed
  typed="$(printf '%s' "$typed" | tr -d ': ' | tr 'a-f' 'A-F')"
  [ "$typed" = "$want" ] || die "fingerprint confirmation did not match. Stop and investigate: the file may not be the one from the ceremony."
  info "fingerprint confirmed."
}

# Run a passphrase-protected OpenSSL step, allowing up to 3 attempts (typos are invisible
# because the terminal does not echo). The passphrase is still typed only into OpenSSL.
with_retries() {
  local i
  for i in 1 2 3; do
    "$@" && return 0
    [ "$i" -lt 3 ] && printf '\n    That did not work (usually a mistyped passphrase). Attempt %d of 3; try again.\n' "$((i+1))"
  done
  die "3 failed attempts. Nothing more was changed; rerun the same command to resume from this step."
}

confirm_yes() {
  local answer
  printf '\n    %s Type YES to continue: ' "$1"
  read -r answer
  answer="$(printf '%s' "$answer" | tr -d '[:space:]' | tr 'a-z' 'A-Z')"
  [ "$answer" = "YES" ] || die "operator did not confirm (you typed something other than YES). Nothing was changed."
}

# Append one event to the issuing CA's event log (JSON Lines, no secrets).
# Usage: log_event <action> <result> [key=value ...]
log_event() {
  local action="$1" result="$2"; shift 2
  local logdir="$ISSUING_DIR/log"
  [ -d "$logdir" ] || return 0
  local args=(--arg ts "$(utc_now)" --arg action "$action" --arg result "$result"
              --arg operator "${CA_OPERATOR:-unrecorded}")
  local fields='{ts:$ts, action:$action, result:$result, operator:$operator}'
  local kv k v
  for kv in "$@"; do
    k="${kv%%=*}"; v="${kv#*=}"
    args+=(--arg "$k" "$v")
    fields="${fields%\}}, $k:\$$k}"
  done
  jq -cn "${args[@]}" "$fields" >> "$logdir/ca-events.jsonl"
}

# Publish a file atomically (write a temp file, then rename), world-readable.
publish_file() {
  local src="$1" dst="$2"
  mkdir -p "$(dirname "$dst")"
  install -m 0644 "$src" "$dst.tmp.$$"
  mv -f "$dst.tmp.$$" "$dst"
}
