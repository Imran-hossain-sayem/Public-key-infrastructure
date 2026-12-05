#!/usr/bin/env bash
# =====================================================================
# Install the lab root CA as the explicit trust anchor on branch-01, branch-02 and tester.
#
#   bash scripts/pki/install-trust-anchor.sh <ROOT-SHA256-FINGERPRINT>
#
# The fingerprint argument comes from the WRITTEN ceremony record, not from the network.
# Each client downloads root-ca.pem from http://ca.dhrubotara.test/ (plain HTTP, so it could be
# tampered with in transit) and keeps it ONLY if its fingerprint matches the recorded one.
# This is out-of-band trust-anchor verification.
#
# Result: /branch/trust/root-ca.pem (branch volumes) and /tester/trust/root-ca.pem (tester volume).
# Nothing is added to any system trust store, and nothing touches the Windows host.
# =====================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

want="$(printf '%s' "${1:-}" | tr -d ': ' | tr 'a-f' 'A-F')"
[[ "$want" =~ ^[0-9A-F]{64}$ ]] || { echo "usage: $0 <root SHA-256 fingerprint from the ceremony record>" >&2; exit 1; }

rc=0
for pair in branch-01:/branch branch-02:/branch tester:/tester; do
  svc="${pair%%:*}" dir="${pair#*:}"
  got="$(docker compose exec -T -e WANT="$want" -e DIR="$dir" "$svc" sh -c '
    set -e; mkdir -p "$DIR/trust"; t="$DIR/trust/root-ca.pem.download"
    curl -fsS --max-time 5 -o "$t" http://ca.dhrubotara.test/certs/root-ca.pem
    fp="$(openssl x509 -in "$t" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d :)"
    if [ "$fp" = "$WANT" ]; then mv -f "$t" "$DIR/trust/root-ca.pem"; chmod 644 "$DIR/trust/root-ca.pem"; echo "MATCH $fp"
    else rm -f "$t"; echo "MISMATCH $fp"; fi')" || got="ERROR"
  case "$got" in
    MATCH*) echo "OK    $svc: trust anchor installed at $dir/trust/root-ca.pem" ;;
    *)      echo "FAIL  $svc: $got (expected $want). Nothing installed." ; rc=1 ;;
  esac
done
exit "$rc"
