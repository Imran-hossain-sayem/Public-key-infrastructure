#!/usr/bin/env bash
# =====================================================================
# TC-30 (Phase 9c, D-38): one website with everything inside it: public project pages (About, Branches, Project
# report, Evidence) and the read-only security command center for the security administrator.
#
#   bash tests/portal/test-portal-site.sh
#
#   S-01..S-07  public pages, status bar without the threat level, live report, evidence, path tricks, sign-in needed
#   S-08..S-14  role checks, admin console sections, same numbers as the 6081 dashboard, read-only, audit chain
#   S-15        every console view is in the audit log; no test password stored or logged
# Needs the dashboard profile running (lab-dashboard, lab-probe) for S-11.
# Log: evidence/raw/TC-30-site-<UTC>.log
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
TS="$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p evidence/raw
OUT="evidence/raw/TC-30-site-${TS}.log"
exec > >(tee "$OUT") 2>&1
PASS=0 FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
dc() { docker compose "$@"; }
inner() { local out; out="$(dc exec -T tester python3 /tests/portal/site_inner.py "$@" 2>&1 | tr -d '\r')"; echo "$out"
          PASS=$((PASS + $(grep -c '^PASS' <<<"$out"))); FAIL=$((FAIL + $(grep -c '^FAIL' <<<"$out")))
          grep -q 'Traceback' <<<"$out" && FAIL=$((FAIL+1)); }
cli() { dc exec -T portal-app python -m app.admin "$@" 2>&1 | tr -d '\r'; }
email() { sed -n "s/.* $1=\([^ ]*\).*/\1/p" <<<" $ST "; }
mkuser() { dc exec -T tester sh -c "cat /tmp/p9c/$1.pw; echo" | dc exec -T portal-app python -m app.admin create-user \
             --role "$2" --email "$(email "$1")" --name "$3" --password-stdin 2>&1 | tr -d '\r' | sed 's/^/      /'; }

echo "TC-30 one website: public project pages + security command center  run=$TS (UTC)"
echo "portal: $(dc exec -T portal-app wget -qO- http://127.0.0.1:8000/healthz | tr -d '\r')"
echo "------------------------------------------------------------"
a0="$(dc exec -T portal-app sh -c 'f=/var/log/dhrubotara/portal-audit.jsonl; [ -f $f ] && wc -l < $f || echo 0' | tr -dc 0-9)"
ST="$(dc exec -T tester python3 /tests/portal/site_inner.py setup | tr -d '\r')"; echo "$ST"
[ -n "$(email adm)" ] || { echo "SETUP ERROR"; exit 2; }
cleanup() { for w in adm doc pat; do cli delete-user --email "$(email $w)" >/dev/null 2>&1; done; dc exec -T tester rm -rf /tmp/p9c >/dev/null 2>&1; }
trap cleanup EXIT

inner public
echo "--- administrator creates a security-admin and a doctor account (CLI; passwords piped, not shown) ---"
mkuser adm security_admin "Synthetic Security Admin"
mkuser doc doctor "Dr. Synthetic Viewer"
n="$(curl -s --max-time 10 http://127.0.0.1:6081/ | grep -o '<div class="kl">Certificates issued</div><div class="kv2">[0-9]*' | grep -o '[0-9]*$')"
echo "      127.0.0.1:6081 dashboard: certificates issued = ${n:-unreachable}"
inner admin "${n:-none}"

new="$(dc exec -T portal-app sh -c "tail -n +$((a0+1)) /var/log/dhrubotara/portal-audit.jsonl" | tr -d '\r')"
views="$(grep -c '"event":"admin.view"' <<<"$new")"; denied="$(grep '"event":"access.denied"' <<<"$new" | grep -c '/admin')"
chain="$(cli verify-audit)"; echo "      $chain"
hits="$(dc exec -T tester cat /tmp/p9c/pwlist | dc exec -T portal-app sh -c 'cat > /tmp/pw; n=$(cat /data/portal.db* /var/log/dhrubotara/portal-audit.jsonl | grep -c -F -f /tmp/pw); rm -f /tmp/pw; echo $n' | tr -dc 0-9)"
[ "$views" -ge 6 ] && [ "$denied" -ge 12 ] && grep -q '^audit chain OK' <<<"$chain" && [ "${hits:-1}" = 0 ] \
  && pass "S-15 audit: $views console views and $denied refused console attempts recorded; chain verifies; no password stored or logged" \
  || fail "S-15 views=$views denied=$denied chain='$chain' password hits=$hits"
echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
