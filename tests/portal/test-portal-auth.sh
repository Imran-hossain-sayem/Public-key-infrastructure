#!/usr/bin/env bash
# =====================================================================
# TC-28 (Phase 9a, D-36): portal accounts, sign-in and role-based access, with the PKI in the workflow.
#
#   bash tests/portal/test-portal-auth.sh
#
# Client side runs in the tester (branch WAN) over HTTPS (portal_inner.py). Administrator steps use the portal CLI
# (app/admin.py) in portal-app. Throwaway synthetic accounts with random passwords; the passwords are piped
# between containers, never printed, and the accounts are deleted at the end.
#   P-01..P-15  see portal_inner.py
#   P-16  passwords stored only as scrypt hashes; no test password appears in the database or the audit log
#   P-17  the security audit log has the expected events and its hash chain verifies; an edited copy fails
# Log: evidence/raw/TC-28-portal-<UTC>.log
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
TS="$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p evidence/raw
OUT="evidence/raw/TC-28-portal-${TS}.log"
exec > >(tee "$OUT") 2>&1
PASS=0 FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
dc() { docker compose "$@"; }
inner() { local out; out="$(dc exec -T tester python3 /tests/portal/portal_inner.py "$1" 2>&1 | tr -d '\r')"; echo "$out"
          PASS=$((PASS + $(grep -c '^PASS' <<<"$out"))); FAIL=$((FAIL + $(grep -c '^FAIL' <<<"$out")))
          grep -q 'Traceback' <<<"$out" && FAIL=$((FAIL+1)); }
cli() { dc exec -T portal-app python -m app.admin "$@" 2>&1 | tr -d '\r'; }

echo "TC-28 portal accounts and role-based access  run=$TS (UTC)"
echo "portal: $(dc exec -T portal-app wget -qO- http://127.0.0.1:8000/healthz | tr -d '\r')"
echo "------------------------------------------------------------"
a0="$(dc exec -T portal-app sh -c 'f=/var/log/dhrubotara/portal-audit.jsonl; [ -f $f ] && wc -l < $f || echo 0' | tr -dc 0-9)"
st="$(dc exec -T tester python3 /tests/portal/portal_inner.py setup | tr -d '\r')"; echo "$st"
A="$(sed -n 's/.* a=\([^ ]*\).*/\1/p' <<<"$st")"; B="$(sed -n 's/.* b=\([^ ]*\).*/\1/p' <<<"$st")"; DOC="$(sed -n 's/.* doc=\([^ ]*\).*/\1/p' <<<"$st")"
[ -n "$A" ] && [ -n "$DOC" ] || { echo "SETUP ERROR"; exit 2; }
cleanup() { for e in "$A" "$B" "$DOC"; do cli delete-user --email "$e" >/dev/null 2>&1; done; dc exec -T tester rm -rf /tmp/p9 >/dev/null 2>&1; }
trap cleanup EXIT

inner stage1
echo "--- lab staff releases R-0001 to patient A (CLI) ---"
cli grant-report R-0001 --email "$A" | sed 's/^/      /'
inner stage2
echo "--- administrator unlocks B and creates a doctor account (password piped, not shown) ---"
cli unlock --email "$B" | sed 's/^/      /'
dc exec -T tester cat /tmp/p9/doc.pw | dc exec -T portal-app python -m app.admin create-user --role doctor \
  --email "$DOC" --name "Dr. Synthetic Tester" --password-stdin 2>&1 | tr -d '\r' | sed 's/^/      /'
inner stage3

echo "--- stored secrets and the audit log ---"
kinds="$(dc exec -T portal-app python -c "
from app import store; c = store.connect()
print(' '.join(sorted({r[0].split('\$')[0] for r in c.execute('SELECT pw_hash FROM users WHERE email IN (?,?,?)', ('$A','$B','$DOC'))})))" | tr -d '\r')"
hits="$(dc exec -T tester cat /tmp/p9/pwlist | dc exec -T portal-app sh -c 'cat > /tmp/pw; n=$(cat /data/portal.db* /var/log/dhrubotara/portal-audit.jsonl 2>/dev/null | grep -c -F -f /tmp/pw); rm -f /tmp/pw; echo $n' | tr -dc 0-9)"
[ "$kinds" = scrypt ] && [ "${hits:-1}" = 0 ] \
  && pass "P-16 the 3 test accounts' passwords are stored only as scrypt hashes; 0 occurrences of any test password in the database or the audit log" \
  || fail "P-16 hash kinds '$kinds', password occurrences '$hits'"

new="$(dc exec -T portal-app sh -c "tail -n +$((a0+1)) /var/log/dhrubotara/portal-audit.jsonl" | tr -d '\r')"
want="auth.register auth.register.duplicate auth.login.ok auth.login.fail auth.lockout access.denied csrf.rejected report.download report.denied report.verify auth.logout admin.report.grant admin.user.unlock admin.user.create"
missing=""; for e in $want; do grep -q "\"event\":\"$e\"" <<<"$new" || missing="$missing $e"; done
echo "      events in this run: $(grep -o '"event":"[^"]*"' <<<"$new" | sed 's/"event":"//;s/"//' | sort | uniq -c | awk '{printf "%s=%s ", $2, $1}')"
chain="$(cli verify-audit)"; echo "      $chain"
tamper="$(dc exec -T portal-app sh -c "cp /var/log/dhrubotara/portal-audit.jsonl /tmp/a.jsonl && sed -i '1,/auth.login.fail/{s/\"auth.login.fail\"/\"auth.login.ok\"/}' /tmp/a.jsonl && python -c \"from app import store; print(store.verify_audit('/tmp/a.jsonl'))\"; rm -f /tmp/a.jsonl" | tr -d '\r')"
echo "      edited copy (one failed sign-in rewritten as a success): $tamper"
[ -z "$missing" ] && grep -q '^audit chain OK' <<<"$chain" && grep -q '^(False' <<<"$tamper" \
  && pass "P-17 all $(wc -w <<<"$want") expected security events were logged; the hash chain verifies; an edited copy is detected" \
  || fail "P-17 missing events:${missing:- none}; chain: $chain; tamper check: $tamper"

echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
