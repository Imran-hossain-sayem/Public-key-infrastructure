#!/usr/bin/env bash
# =====================================================================
# Issuing-CA container main process: run check-expiry.sh every CHECK_INTERVAL_SEC (default 3600).
# Findings appear in `docker compose logs issuing-ca` and in /ca/issuing/log/expiry-monitor.jsonl,
# so an expiring certificate or CRL is noticed without anyone remembering to look (R7, TC-12).
# Every minute it also exports PUBLIC status for the read-only lab dashboard (export-dashboard.sh).
# Needs no passphrase. Waits quietly until the issuing CA is installed.
# =====================================================================
set -uo pipefail
interval="${CHECK_INTERVAL_SEC:-3600}"
[[ "$interval" =~ ^[0-9]+$ ]] && [ "$interval" -ge 60 ] || interval=3600
echo "[monitor] expiry checks every ${interval}s; dashboard export every 60s"
last=0
while :; do
  if [ -s /ca/issuing/certs/issuing-ca.cert.pem ]; then
    now="$(date +%s)"
    if [ $(( now - last )) -ge "$interval" ]; then
      last="$now"
      bash /pki/scripts/check-expiry.sh --quiet 2>&1 | sed 's/^/[monitor] /'
      rc="${PIPESTATUS[0]}"
      case "$rc" in
        0) ;;
        1) echo "[monitor] WARNING: something expires soon (see above). Renew it or re-sign the CRL." ;;
        2) echo "[monitor] ALERT: something has EXPIRED or a CRL is STALE (see above). Uploads may already be refused." ;;
        *) echo "[monitor] check-expiry.sh failed (exit $rc)" ;;
      esac
    fi
    # Read-only lab dashboard: copy PUBLIC status only (export-dashboard.sh lists exactly what).
    bash /pki/scripts/export-dashboard.sh >/dev/null 2>&1 || true
  fi
  sleep 60 & wait $!
done
