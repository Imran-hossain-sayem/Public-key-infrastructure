#!/usr/bin/env bash
# =====================================================================
# Extension X4, LIVE demonstration: a "rogue insider" bypasses issue-cert.sh and the two-person approval by
# running raw `openssl ca` on the issuing CA. The independent issuance auditor must raise an ALERT.
#
#   bash tests/x4/test-auditor-live.sh prepare     makes the rogue device's key in the TESTER box (never read)
#                                                  and copies only its CSR to the CA
#   (student, PowerShell, ISSUING passphrase: the rogue insider)
#     docker compose exec issuing-ca openssl ca -config /pki/profiles/issuing-ca.cnf -extensions branch_client_cert -days 825 -subj "/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)/OU=Branch Upload Devices/CN=BR-77" -in /ca/issuing/requests/BR-77.csr.pem -out /ca/issuing/requests/BR-77.rogue.cert.pem
#   bash tests/x4/test-auditor-live.sh check       waits up to 3 minutes for the auditor's alert
#   Afterwards: revoke BR-77 with two approvals (request-approval.sh revoke --cn BR-77 --reason keyCompromise ...).
# Log: evidence/raw/X4-live-<stage>-<UTC>.log
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
stage="${1:-}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p evidence/raw
OUT="evidence/raw/X4-live-${stage:-none}-${TS}.log"
exec > >(tee "$OUT") 2>&1
PASS=0 FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
echo "X4 live insider demonstration  stage=$stage  run=$TS (UTC)"
echo "------------------------------------------------------------"

case "$stage" in
prepare)
  docker compose exec -T tester sh -c 'umask 077; mkdir -p /tmp/rogue && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/rogue/BR-77.key.pem 2>/dev/null && openssl req -new -key /tmp/rogue/BR-77.key.pem -subj "/CN=BR-77" -out /tmp/rogue/BR-77.csr.pem && cat /tmp/rogue/BR-77.csr.pem' \
    | tr -d '\r' | docker compose exec -T issuing-ca sh -c 'umask 022; cat > /ca/issuing/requests/BR-77.csr.pem; openssl req -in /ca/issuing/requests/BR-77.csr.pem -noout -verify -subject 2>&1'
  n="$(docker compose exec -T issuance-auditor sh -c 'cat /audit/alerts.jsonl 2>/dev/null | wc -l' | tr -d '\r ')"
  echo "auditor alerts before the demonstration: ${n:-0}"
  [ "$(docker compose exec -T issuing-ca sh -c 'grep -c CN=BR-77 /ca/issuing/index.txt' | tr -dc 0-9)" = 0 ] \
    && pass "X4-L0 BR-77 does not exist yet; rogue CSR is at /ca/issuing/requests/BR-77.csr.pem (key stays in the tester box)" \
    || fail "X4-L0 BR-77 already in the CA database" ;;
check)
  serial=""
  for _ in $(seq 1 36); do
    serial="$(docker compose exec -T issuing-ca sh -c "awk -F'\t' '\$6 ~ /CN=BR-77\$/ {print \$4}' /ca/issuing/index.txt | tail -n1" | tr -d '\r')"
    [ -n "$serial" ] && docker compose exec -T issuance-auditor sh -c "grep -q '\"serial\":\"$serial\"' /audit/alerts.jsonl" 2>/dev/null && break
    sleep 5
  done
  [ -n "$serial" ] || { fail "X4-L1 no BR-77 certificate in the CA database (was the openssl ca step run?)"; echo "SUMMARY  pass=$PASS  fail=$FAIL"; exit 1; }
  echo "rogue certificate: BR-77 serial $serial"
  docker compose exec -T issuing-ca sh -c "jq -c --arg s $serial 'select(.serial==\$s)' /ca/issuing/log/ca-events.jsonl" | grep -q . \
    && fail "X4-L1 an issue event exists for the rogue certificate (expected none)" \
    || pass "X4-L1 the CA's own log has NO issue event for BR-77: the approval gate was bypassed"
  a="$(docker compose exec -T issuance-auditor sh -c "grep '\"serial\":\"$serial\"' /audit/alerts.jsonl" | tr -d '\r')"
  echo "$a"
  grep -q 'no issue event' <<<"$a" && grep -q 'exceeds the branch-client maximum of 180' <<<"$a" \
    && pass "X4-L2 independent auditor raised out_of_policy_issuance: validity 825 > 180 days and no approval" \
    || fail "X4-L2 auditor alert missing or incomplete: '$a'"
  docker compose logs --no-log-prefix issuance-auditor 2>/dev/null | grep -F "$serial" | grep -q 'ISSUANCE ALERT' \
    && pass "X4-L3 the alert is in the auditor's container log ('docker compose logs issuance-auditor')" || fail "X4-L3 not in container log"
  v="$(docker compose exec -T issuance-auditor bash /opt/auditor/auditor.sh --verify | tr -d '\r')"
  [[ "$v" == OK* ]] && pass "X4-L4 the append-only log's hash chain verifies: $v" || fail "X4-L4 $v" ;;
*) sed -n '2,15p' "$0"; exit 1 ;;
esac
echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
