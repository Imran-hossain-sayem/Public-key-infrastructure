#!/usr/bin/env bash
# =====================================================================
# TC-12 (R7): silent expiry, the 2025 outage. A short-lived certificate must raise a warning by itself.
#
# Setup (once): reserved test identity BR-91 (D-17) with a 3-day certificate:
#   bash scripts/pki/request-client-cert.sh BR-91
#   (student, ISSUING passphrase)
#   docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh --profile branch-client --csr /ca/issuing/requests/BR-91.csr.pem --cn BR-91 --days 3
#
#   EXP-01  on-demand check-expiry.sh: BR-91 WARN (< 30 days), BR-90 TEST, CA certificates OK, exit code 1
#   EXP-02  the warning is written to /ca/issuing/log/expiry-monitor.jsonl (JSON, with hours left)
#   EXP-03  the hourly monitor (issuing-ca main process) raises the same warning in `docker compose logs`
#           on its schedule, without anyone running the checker (same script, 60 s interval, for 75 s)
#   EXP-04  CRL threshold: with --crl-warn-hours 48 the current 48 h issuing CRL is reported WARN
#
# Usage (Git Bash, project root):  bash tests/revocation/test-expiry.sh
# NOTE (Phase 7): issue-cert.sh / revoke-cert.sh now need an approved request (--approval REQ-...);
# the commands above show how this step was run before Phase 7. See docs/approvals.md.
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/EXP-TC12-${TS}.log"
exec > >(tee "$OUT") 2>&1
PASS=0; FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
on()   { local c="$1"; shift; docker compose exec -T "$c" sh -c "$*" 2>&1 | tr -d '\r'; }

echo "Expiry warning test TC-12  run=$TS (UTC)"
echo "------------------------------------------------------------"
on issuing-ca "grep -q 'CN=BR-91' /ca/issuing/index.txt" >/dev/null \
  || { echo "SETUP ERROR: BR-91 has not been issued (see the header of this script)"; exit 2; }

out="$(on issuing-ca "bash /pki/scripts/check-expiry.sh; echo rc=\$?")"
echo "$out" | sed 's/^/      /'
if grep -qE '^WARN +leaf +BR-91 ' <<<"$out" && grep -qE '^TEST +leaf +BR-90 ' <<<"$out" \
   && [ "$(grep -cE '^OK +ca-cert ' <<<"$out")" = 2 ] && grep -q 'rc=1' <<<"$out"; then
  pass "EXP-01 checker: BR-91 $(grep -E '^WARN +leaf +BR-91 ' <<<"$out" | grep -oE '\(\+[0-9]+h\)') -> WARN; BR-90 expired test identity -> TEST; both CA certs OK; exit 1"
else fail "EXP-01 checker output not as expected"; fi

j="$(on issuing-ca "grep '\"name\":\"BR-91\"' /ca/issuing/log/expiry-monitor.jsonl | tail -n1")"
if grep -q '"level":"WARN"' <<<"$j" && grep -q '"hours_left":' <<<"$j"; then pass "EXP-02 warning logged as JSON: $j"
else fail "EXP-02 no JSON warning for BR-91: $j"; fi

echo "      running the monitor loop (the issuing-ca main process script) with a 60 s interval for 75 s"
logs="$(docker compose exec -T -e CHECK_INTERVAL_SEC=60 issuing-ca timeout 75 bash /pki/scripts/monitor.sh 2>&1 | tr -d '\r')"
echo "$logs" | sed 's/^/      /'
if [ "$(grep -c 'SUMMARY' <<<"$logs")" -ge 2 ] && grep -qE '^\[monitor\] WARN +leaf +BR-91 ' <<<"$logs" && grep -q 'WARNING: something expires soon' <<<"$logs"; then
  pass "EXP-03 the monitor raised the BR-91 warning by itself on two scheduled runs (interval 60 s)"
else fail "EXP-03 monitor did not raise the warning on its own"; fi

out="$(on issuing-ca "bash /pki/scripts/check-expiry.sh --quiet --crl-warn-hours 48")"
if grep -qE '^WARN +crl +issuing CRL ' <<<"$out"; then pass "EXP-04 CRL freshness rule works: $(grep -E '^WARN +crl' <<<"$out" | tr -s ' ')"
else fail "EXP-04 CRL warning not raised with --crl-warn-hours 48"; fi

echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
[ "$FAIL" -eq 0 ]
