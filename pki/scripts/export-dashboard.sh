#!/usr/bin/env bash
# =====================================================================
# Copy PUBLIC CA status to the read-only lab dashboard (volume dashboard-data, mounted at /ca/dashboard).
# Called by monitor.sh every minute. Needs no passphrase.
#
# Copied (explicit list, nothing else):  index.txt (certificate list: serial, subject, status, dates),
#   log/ca-events.jsonl, log/alerts.jsonl, the last 50 lines of log/expiry-monitor.jsonl,
#   the names of used approvals, the current check-expiry.sh report, and every CERTIFICATE the CA has signed
#   (newcerts/*.pem, public) for the X4 issuance auditor.
# NEVER copied: private/ (the issuing-CA key), tmp/, requests/, or any other file.
# The dashboard container never mounts issuing-ca-state, so it cannot reach the key even by mistake.
# =====================================================================
set -uo pipefail
src=/ca/issuing out=/ca/dashboard
[ -d "$out" ] && [ -w "$out" ] || exit 0
[ -s "$src/index.txt" ] || exit 0

put() {  # put <name> : stdin -> $out/<name>, replaced atomically so the dashboard never reads half a file
  local tmp; tmp="$(mktemp "$out/.$1.XXXXXX")" || return 1
  cat > "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$out/$1"
}

put index.txt         < "$src/index.txt"
put ca-events.jsonl   < "$src/log/ca-events.jsonl"   2>/dev/null || put ca-events.jsonl < /dev/null
put alerts.jsonl      < "$src/log/alerts.jsonl"      2>/dev/null || put alerts.jsonl < /dev/null
tail -n 50 "$src/log/expiry-monitor.jsonl" 2>/dev/null | put expiry-monitor.jsonl
ls -1 "$src/approvals-used" 2>/dev/null | grep -E '^REQ-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$' | put approvals-used.txt
bash /pki/scripts/check-expiry.sh --no-log 2>&1 | put expiry-report.txt
# X4: every certificate openssl ca ever signed (public). Copied once; a certificate never changes.
mkdir -p "$out/certs" && chmod 0755 "$out/certs"
for f in "$src"/newcerts/*.pem; do
  [ -e "$f" ] || continue
  b="$(basename "$f")"
  [[ "$b" =~ ^[0-9A-F]+\.pem$ ]] || continue
  [ -e "$out/certs/$b" ] || { t="$(mktemp "$out/certs/.$b.XXXXXX")" && cp "$f" "$t" && chmod 0644 "$t" && mv -f "$t" "$out/certs/$b"; }
done
date -u +%Y-%m-%dT%H:%M:%SZ | put exported_at.txt
exit 0
