#!/usr/bin/env bash
# =====================================================================
# Extension X6: OCSP stapling, measured under different conditions (linked to R7 / D-05).
#
#   bash tests/x6/test-ocsp.sh
#
#   X6-01..04  correctness: direct OCSP queries via http://ocsp.dhrubotara.test/ (portal good, BR-01 good,
#              BR-77 revoked keyCompromise, unknown serial unknown), answers signed by delegated responder OCSP-01
#   C1 normal                         20 handshakes with -status: staple present, "good", time
#   C2 responder unreachable (warm)   responder stopped; nginx keeps stapling its cached answer; a client that
#                                     asks the responder itself gets no answer
#   C3 responder unreachable (cold)   + nginx reloaded (cache lost): handshakes still work, without a staple
#   C4 recovery                       responder back: time until nginx staples again (no operator action)
#   X6-12   a reload during the outage keeps stapling configured (loopback fetch proxy, 05-ocsp-stapling.conf)
# The responder is ALWAYS started again at the end (trap). Measurements run in the tester (branch WAN).
# Log: evidence/raw/X6-ocsp-<UTC>.log
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
TS="$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p evidence/raw
OUT="evidence/raw/X6-ocsp-${TS}.log"
exec > >(tee "$OUT") 2>&1
PASS=0 FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
dc() { docker compose "$@"; }
t() { dc exec -T tester python3 /tests/x6/ocsp_inner.py "$@" 2>&1 | tr -d '\r' | grep '^RESULT' | tail -n1; }
kv() { sed -n "s/.* $1=\([^ ]*\).*/\1/p" <<<"$2"; }
serial_of() { dc exec -T issuing-ca sh -c "awk -F'\t' '\$1==\"$1\" && \$6 ~ /CN=$2\$/ {print \$4}' /ca/issuing/index.txt | tail -n1" | tr -d '\r'; }
errs() { dc exec -T nginx sh -c "grep -ci 'ocsp' /var/log/nginx/error.log" | tr -dc 0-9; }
restore() { dc start ocsp-responder >/dev/null 2>&1; }
feed_age() { dc exec -T issuing-ca sh -c 'echo $(( $(date +%s) - $(date -d "$(cat /ca/dashboard/exported_at.txt | sed "s/T/ /;s/Z//")" +%s) ))' 2>/dev/null | tr -dc 0-9; }
workers() { dc exec -T nginx sh -c "ps -o pid,args | grep '[w]orker process' | awk '{print \$1}'" | tr -d '\r' | sort | paste -sd' '; }
# reload nginx and wait until ONLY new workers run (old workers keep serving, with their cache, until they exit)
reload_and_wait() {
  local old new s e i w0
  old="$(workers)"; w0="$(dc exec -T nginx sh -c "grep -c 'ssl_stapling\" ignored' /var/log/nginx/error.log" | tr -dc 0-9)"
  s=$(date +%s); dc exec -T nginx nginx -s reload >/dev/null 2>&1
  for i in $(seq 1 120); do
    new="$(workers)"
    [ -n "$new" ] && ! grep -qwF -f <(tr ' ' '\n' <<<"$old" | sed '/^$/d') <<<"$(tr ' ' '\n' <<<"$new")" && break
    sleep 1
  done
  e=$(date +%s); RELOAD_SEC=$(( e - s ))
  IGNORED=$(( $(dc exec -T nginx sh -c "grep -c 'ssl_stapling\" ignored' /var/log/nginx/error.log" | tr -dc 0-9) - w0 ))
  echo "      $1 reload: old workers [$old] replaced by [$new] after ${RELOAD_SEC} s; new 'ssl_stapling ignored' warnings: $IGNORED"
  sleep 1
}
trap restore EXIT

echo "X6 OCSP stapling measurements  run=$TS (UTC)"
echo "------------------------------------------------------------"
dc exec -T ocsp-responder wget -qO- http://127.0.0.1:8080/healthz | tr -d '\r' | sed 's/^/responder health: /' \
  || { fail "X6-00 responder not ready (deploy OCSP-01 first: scripts/pki/deploy-ocsp-cert.sh)"; echo "SUMMARY  pass=$PASS  fail=$FAIL"; exit 1; }
reload_and_wait start
r="$(t first-staple 60)"; echo "$r"
[ "$(kv seconds "$r")" != none ] && pass "X6-00 after an nginx reload the first staple appears within $(kv seconds "$r") s (nginx fetches it on the first handshake)" \
  || fail "X6-00 no staple within 60 s: $r"

# ---- correctness ----------------------------------------------------------------------------------
portal="$(serial_of V portal.dhrubotara.test)"; br01="$(serial_of V BR-01)"; br77="$(serial_of R BR-77)"
unknown="$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n' | tr a-f A-F)"
for c in "X6-01:portal:$portal:good" "X6-02:BR-01:$br01:good" "X6-03:BR-77:$br77:revoked" "X6-04:unknown:$unknown:unknown"; do
  IFS=: read -r id name s want <<<"$c"
  r="$(t query "$name" "$s")"; echo "      $r"
  if [ "$(kv status "$r")" = "$want" ] && [ "$(kv verified "$r")" = True ] && grep -q 'OCSP-01' <<<"$r"; then
    pass "$id $name: OCSP answers '$want'$( [ "$want" = revoked ] && echo " ($(kv reason "$r"))"), signed by delegated responder OCSP-01, verified to the lab root"
  else fail "$id $name: wanted '$want': $r"; fi
done

# ---- C1 normal --------------------------------------------------------------------------------------
e0="$(errs)"
c1="$(t staple C1-normal 20)"; echo "$c1"
[ "$(kv handshakes_ok "$c1")" = 20/20 ] && [ "$(kv stapled_good "$c1")" = 20/20 ] \
  && pass "X6-05 C1 normal: 20/20 handshakes carry a stapled 'good' answer; median $(kv median_ms "$c1") ms" || fail "X6-05 C1: $c1"
q1="$(t query portal-normal "$portal")"; echo "      $q1"

# ---- C2 responder unreachable, nginx cache warm -----------------------------------------------------------
echo "--- C2: stopping the OCSP responder (link to the responder lost) ---"
dc stop ocsp-responder >/dev/null 2>&1
c2="$(t staple C2-down-warm 20)"; echo "$c2"
[ "$(kv handshakes_ok "$c2")" = 20/20 ] && [ "$(kv stapled_good "$c2")" = 20/20 ] \
  && pass "X6-06 C2 responder down, nginx cache warm: 20/20 handshakes still carry the cached 'good' staple (valid until $(sed -n "s/.*next_update='\([^']*\)'.*/\1/p" <<<"$c2")); median $(kv median_ms "$c2") ms" \
  || fail "X6-06 C2: $c2"
q2="$(t query portal-down "$portal")"; echo "      $q2"
[ "$(kv status "$q2")" = none ] \
  && pass "X6-07 C2 a client that asks the responder ITSELF gets no answer (failed after $(kv ms "$q2") ms): without stapling it must soft-fail or block" \
  || fail "X6-07 C2 direct query still answered: $q2"

# ---- C3 responder unreachable, nginx reloaded (cold) -------------------------------------------------------
echo "--- C3: nginx reload while the responder is down (cached staple lost) ---"
reload_and_wait C3
c3="$(t staple C3-down-cold 20)"; echo "$c3"
[ "$(kv handshakes_ok "$c3")" = 20/20 ] && [ "$(kv no_staple "$c3")" = 20/20 ] \
  && pass "X6-08 C3 responder down after a reload: 20/20 handshakes still succeed WITHOUT a staple (soft fail for browsers); median $(kv median_ms "$c3") ms" \
  || fail "X6-08 C3: $c3"
C3_RELOAD=$RELOAD_SEC C3_IGNORED=$IGNORED
[ "$C3_IGNORED" -eq 0 ] && [ "$C3_RELOAD" -le 10 ] \
  && pass "X6-12 a reload during the outage keeps stapling configured (0 'ssl_stapling ignored' warnings) and completes in ${C3_RELOAD} s (CRL reloads, D-19, are not delayed)" \
  || fail "X6-12 reload during the outage: ${C3_IGNORED} 'ssl_stapling ignored' warning(s), ${C3_RELOAD} s (stapling would stay off until the next reload)"
e1="$(errs)"; echo "      nginx error-log lines mentioning OCSP during the outage: $(( e1 - e0 ))"
[ "$(( e1 - e0 ))" -gt 0 ] && pass "X6-09 the outage is visible to operators: $(( e1 - e0 )) OCSP error line(s) in the nginx error log" || fail "X6-09 no OCSP error logged"
echo "      (branch uploads do not depend on OCSP: they keep using the CRL and fail closed, D-05)"

# ---- C4 recovery ---------------------------------------------------------------------------------------
echo "--- C4: responder back; no reload: how long until nginx staples again? ---"
dc start ocsp-responder >/dev/null 2>&1
# the responder answers tryLater if the CA's status export is >15 min old (e.g. after the host slept): wait for a fresh one
for i in $(seq 1 90); do age="$(feed_age)"; [ -n "$age" ] && [ "$age" -le 120 ] && break; sleep 1; done
echo "      CA status export age when the responder came back: ${age:-?} s"
r="$(t first-staple 420)"; echo "$r"
[ "$(kv seconds "$r")" != none ] \
  && pass "X6-10 C4 recovery without operator action: staple back after $(kv seconds "$r") s (nginx retries a failed OCSP fetch after about 5 minutes)" \
  || fail "X6-10 C4 no staple within 420 s: $r"
c4="$(t staple C4-recovered 20)"; echo "$c4"
[ "$(kv stapled_good "$c4")" = 20/20 ] && pass "X6-11 C4 recovered: 20/20 stapled 'good'; median $(kv median_ms "$c4") ms" || fail "X6-11 C4: $c4"

echo "------------------------------------------------------------"
echo "MEASUREMENTS (median handshake ms incl. client start | staple):"
for x in "$c1" "$c2" "$c3" "$c4"; do echo "  $(awk '{print $3}' <<<"$x")  median=$(kv median_ms "$x")  stapled_good=$(kv stapled_good "$x")  no_staple=$(kv no_staple "$x")"; done
echo "  reload during the outage (C3): ${C3_RELOAD:-?} s, ${C3_IGNORED:-?} stapling-ignored warnings"
echo "  direct OCSP query: normal $(kv ms "$q1") ms ($(kv status "$q1")); responder down $(kv ms "$q2") ms ($(kv status "$q2"))"
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
