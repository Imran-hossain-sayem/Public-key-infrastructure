#!/usr/bin/env bash
# =====================================================================
# TC-29 (Phase 9b, D-37): doctor, diagnostic staff and branch portals.
#
#   bash tests/portal/test-portal-roles.sh
#
#   Q-01..Q-13  (R-0003 genuine; Q-08b: R-0002, signed with the key reported compromised in TC-14) staff release desk, patient sharing with a doctor, refusals (tester, roles_inner.py stage1)
#   Q-14..Q-16, Q-20..Q-22  branch portal on a branch PC: device certificate + password, wrong branch, session
#               bound to the device, other roles refused on a branch PC, no client certificate (branch-01/02, tester)
#   Q-17..Q-19  branch credentials on the portal, forged mTLS headers (tester, roles_inner.py portal-branch)
#   Q-24        patients may upload-check only their own reports (D-44; tester, roles_inner.py stage1)
#   Q-23        audit events + hash chain
# Throwaway synthetic accounts with random passwords: piped between containers, never printed, deleted at the end.
# Log: evidence/raw/TC-29-roles-<UTC>.log
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
TS="$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p evidence/raw
OUT="evidence/raw/TC-29-roles-${TS}.log"
exec > >(tee "$OUT") 2>&1
PASS=0 FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
dc() { docker compose "$@"; }
inner() { local out; out="$(dc exec -T tester python3 /tests/portal/roles_inner.py "$1" 2>&1 | tr -d '\r')"; echo "$out"
          PASS=$((PASS + $(grep -c '^PASS' <<<"$out"))); FAIL=$((FAIL + $(grep -c '^FAIL' <<<"$out")))
          grep -q 'Traceback' <<<"$out" && FAIL=$((FAIL+1)); }
cli() { dc exec -T portal-app python -m app.admin "$@" 2>&1 | tr -d '\r'; }
mkuser() {  # mkuser <who> <role> <name> [branch]: password piped from the tester, never shown
  dc exec -T tester sh -c "cat /tmp/p9b/$1.pw; echo" | dc exec -T portal-app python -m app.admin create-user --role "$2" \
    --email "$(email "$1")" --name "$3" ${4:+--branch "$4"} --password-stdin 2>&1 | tr -d '\r' | sed 's/^/      /'; }
email() { sed -n "s/.* $1=\([^ ]*\).*/\1/p" <<<" $ST "; }
# branch PC helpers (run inside branch-01 / branch-02 with that PC's own device certificate)
MT='--cacert /branch/trust/root-ca.pem --cert /branch/tls/client-chain.pem --key /branch/tls/client.key'
give_pw() { dc exec -T tester cat "/tmp/p9b/$1.pw" | dc exec -T "$2" sh -c 'umask 077; cat > /tmp/b9.pw'; }
pc_login() {  # pc_login <container> <who>: prints "HTTP-code redirect" and keeps the cookie jar in /tmp/b9.jar
  give_pw "$2" "$1"
  dc exec -T "$1" sh -c "rm -f /tmp/b9.jar; curl -s $MT -c /tmp/b9.jar -b /tmp/b9.jar -o /tmp/b9.html https://upload.dhrubotara.test/login
    tok=\$(sed -n 's/.*name=\"csrf\" value=\"\([0-9a-f]*\)\".*/\1/p' /tmp/b9.html | head -n1)
    curl -s $MT -c /tmp/b9.jar -b /tmp/b9.jar -o /tmp/b9.html -w '%{http_code} %{redirect_url}' \
      --data-urlencode csrf=\$tok --data-urlencode email=$(email "$2") --data-urlencode password@/tmp/b9.pw \
      https://upload.dhrubotara.test/login; rm -f /tmp/b9.pw" | tr -d '\r'; }
pc_get() { dc exec -T "$1" sh -c "curl -s $MT -c /tmp/b9.jar -b /tmp/b9.jar -o /tmp/b9.html -w '%{http_code} %{redirect_url}' https://upload.dhrubotara.test$2" | tr -d '\r'; }
pc_body() { dc exec -T "$1" cat /tmp/b9.html | tr -d '\r'; }

echo "TC-29 doctor, staff and branch portals  run=$TS (UTC)"
echo "portal: $(dc exec -T portal-app wget -qO- http://127.0.0.1:8000/healthz | tr -d '\r')"
echo "------------------------------------------------------------"
a0="$(dc exec -T portal-app sh -c 'f=/var/log/dhrubotara/portal-audit.jsonl; [ -f $f ] && wc -l < $f || echo 0' | tr -dc 0-9)"
ST="$(dc exec -T tester python3 /tests/portal/roles_inner.py setup | tr -d '\r')"; echo "$ST"
RUN="$(email d1 | sed 's/tc29-d1-\([0-9a-f]*\)@.*/\1/')"
[ -n "$(email b1)" ] || { echo "SETUP ERROR"; exit 2; }
cleanup() { for w in p d1 d2 s b1; do cli delete-user --email "$(email $w)" >/dev/null 2>&1; done
            dc exec -T tester rm -rf /tmp/p9b >/dev/null 2>&1
            for c in branch-01 branch-02; do dc exec -T $c rm -f /tmp/b9.jar /tmp/b9.html /tmp/b9.pw >/dev/null 2>&1; done; }
trap cleanup EXIT

echo "--- administrator creates the staff accounts (CLI; passwords piped, not shown) ---"
mkuser d1 doctor "Dr. Synthetic One $RUN"
mkuser d2 doctor "Dr. Synthetic Two $RUN"
mkuser s lab_staff "Synthetic Lab Staff"
mkuser b1 branch_staff "Synthetic Branch Staff" BR-01
inner stage1

echo "--- branch portal on branch PCs (device certificate + password) ---"
r="$(pc_login branch-01 b1)"; r2="$(pc_get branch-01 /branch)"; body="$(pc_body branch-01)"
serial01="$(dc exec -T branch-01 sh -c 'openssl x509 -in /branch/tls/client-chain.pem -noout -serial' | tr -d '\r' | cut -d= -f2 | sed 's/^0*//')"   # the page prints it without leading zeros
if [[ "$r" == 303*"/branch" ]] && [[ "$r2" == 200* ]] && grep -q "Branch BR-01" <<<"$body" && grep -q "$serial01" <<<"$body"; then
  pass "Q-14 on branch-01 (device certificate BR-01, serial ${serial01:0:12}…) branch staff sign in: branch portal with BR-01 uploads and this PC's certificate"
else fail "Q-14 branch-01 sign-in: login '$r', /branch '$r2'"; fi
dc exec -T branch-01 cat /tmp/b9.jar | dc exec -T branch-02 sh -c 'umask 077; cat > /tmp/b9.jar'
r="$(pc_get branch-02 /branch)"
[[ "$r" == 303*"/login"* ]] && pass "Q-15 the session cookie copied to branch-02 does not work there (bound to branch-01's certificate): $r" \
  || fail "Q-15 copied session on branch-02: $r"
r="$(pc_login branch-02 b1)"; body="$(pc_body branch-02)"
[[ "$r" == 403* ]] && grep -q "another branch" <<<"$body" \
  && pass "Q-16 the BR-01 account with the right password on a BR-02 PC is refused (HTTP ${r%% *})" || fail "Q-16 BR-01 account on branch-02: $r"
inner portal-branch
r="$(pc_login branch-01 p)"; body="$(pc_body branch-01)"
[[ "$r" == 403* ]] && grep -q "Only branch staff" <<<"$body" \
  && pass "Q-20 a patient account cannot sign in on a branch PC (HTTP ${r%% *})" || fail "Q-20 patient on branch PC: $r"
r="$(pc_get branch-01 /register)"
[[ "$r" == 404* ]] && pass "Q-21 only sign-in and the branch page are routed to the portal on the branch host (/register -> ${r%% *})" \
  || fail "Q-21 /register on upload host: $r"
code="$(dc exec -T tester sh -c 'curl -s -o /dev/null -w "%{http_code}" --cacert /tester/trust/root-ca.pem https://upload.dhrubotara.test/login; echo " rc=$?"' | tr -d '\r')"
[[ "$code" != 200* ]] && pass "Q-22 without a device certificate the branch sign-in page is unreachable (tester: $code)" || fail "Q-22 tester got $code"

echo "--- audit log ---"
new="$(dc exec -T portal-app sh -c "tail -n +$((a0+1)) /var/log/dhrubotara/portal-audit.jsonl" | tr -d '\r')"
want="report.check.refused staff.report.release staff.report.release.refused staff.report.remove report.share report.unshare report.denied auth.login.refused auth.session.device_mismatch access.denied csrf.rejected"
missing=""; for e in $want; do grep -q "\"event\":\"$e\"" <<<"$new" || missing="$missing $e"; done
echo "      events in this run: $(grep -o '"event":"[^"]*"' <<<"$new" | sed 's/"event":"//;s/"//' | sort | uniq -c | awk '{printf "%s=%s ", $2, $1}')"
chain="$(cli verify-audit)"; echo "      $chain"
hits="$(dc exec -T tester cat /tmp/p9b/pwlist | dc exec -T portal-app sh -c 'cat > /tmp/pw; n=$(cat /data/portal.db* /var/log/dhrubotara/portal-audit.jsonl | grep -c -F -f /tmp/pw); rm -f /tmp/pw; echo $n' | tr -dc 0-9)"
[ -z "$missing" ] && grep -q '^audit chain OK' <<<"$chain" && [ "${hits:-1}" = 0 ] \
  && pass "Q-23 all $(wc -w <<<"$want") expected events logged (refusals, device mismatch, releases, shares); chain verifies; no password stored or logged" \
  || fail "Q-23 missing:${missing:- none}; chain: $chain; password hits: $hits"

echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
