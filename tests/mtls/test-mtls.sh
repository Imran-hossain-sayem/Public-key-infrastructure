#!/usr/bin/env bash
# =====================================================================
# Phase 4: mutual-TLS branch uploads (R6) and the wrong-type server test (R4).
#
#   TC-19  legitimate: BR-01 and BR-02 upload with valid certificates -> stored once, logged with the
#          branch identity from the CERTIFICATE; resending the same upload_id stores nothing new
#   TC-06  missing client certificate            -> refused, reason logged, stored count unchanged
#   TC-07  rogue-CA client certificate (CN BR-01) -> refused, reason logged, count unchanged
#   TC-08  expired client certificate (BR-90, reserved test identity issued already expired)
#                                                 -> refused, reason logged, count unchanged
#   TC-16  wrong type: the nginx SERVER certificate used as a client certificate
#                                                 -> refused (purpose), logged, count unchanged
#   TC-04  wrong type: the BR-01 CLIENT certificate served as a TLS server certificate
#                                                 -> the client refuses it (purpose)
#   MT-01  identity spoofing: BR-01 adds X-Client-DN: CN=BR-02 -> stored as BR-01 (nginx overwrites)
#   MT-02  body claims branch BR-02 under the BR-01 certificate -> 403, count unchanged
#   MT-03  another head-office container calls upload-app directly with forged headers -> 403
#   MT-04  SNI portal + Host upload (try to skip the client-certificate request) -> refused (421)
#
# The stored count is read inside upload-app (/stats is never exposed on the WAN, ISO-09).
# Usage (Git Bash, project root):  bash tests/mtls/test-mtls.sh
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/MTLS-phase4-${TS}.log"
exec > >(tee "$OUT") 2>&1

PASS=0; FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
on()   { local c="$1"; shift; docker compose exec -T "$c" sh -c "$*" 2>&1; }
count() { docker compose exec -T upload-app python3 -c \
  'import json,urllib.request;print(json.load(urllib.request.urlopen("http://127.0.0.1:8000/stats"))["stored_uploads"])' 2>/dev/null | tr -d '\r'; }
last_access() { on nginx "tail -n 1 /var/log/nginx/access.json"; }
# JSON field from one log line (host has no jq; values never contain a double quote)
jfield() { sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" <<<"$1"; }
verify_field() { jfield "$1" client_verify; }
U=https://upload.dhrubotara.test/upload
TT=/tester/trust/root-ca.pem
uuid4() { printf '%04x%04x-%04x-4%03x-%04x-%04x%04x%04x' $RANDOM $RANDOM $RANDOM $((RANDOM % 4096)) $((RANDOM % 16384 + 32768)) $RANDOM $RANDOM $RANDOM; }
body() { printf '{"upload_id":"%s","patient_ref":"SYN-000001","tests":["CBC"],"collected_at":"2026-12-05T00:00:00Z"}' "$(uuid4)"; }

# refused <TC-label> <description> <container> <expected client_verify regex> <curl args...>
# Expects: HTTP 400 from nginx, the access log's client_verify matching the EXPECTED reason, count unchanged.
refused() {
  local id="$1" what="$2" c="$3" want="$4"; shift 4
  local before after code entry reason
  before="$(count)"
  code="$(on "$c" "curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert $TT -H 'Content-Type: application/json' --data-binary '$(body)' $* $U")"
  entry="$(last_access)"; reason="$(verify_field "$entry")"; after="$(count)"
  if [ "$code" = 400 ] && [ "$before" = "$after" ] && grep -qE "^($want)\$" <<<"$reason"; then
    pass "$id $what: HTTP $code, logged client_verify=\"$reason\", stored $before -> $after"
  else fail "$id $what: HTTP '$code', client_verify='$reason', stored $before -> $after"; fi
}

echo "mTLS upload tests  run=${TS} (UTC)"
echo "------------------------------------------------------------"
for c in branch-01 branch-02; do
  on $c "test -s /branch/tls/client-chain.pem && test -s /branch/trust/root-ca.pem" >/dev/null \
    || { echo "SETUP ERROR: $c has no client certificate (run scripts/pki/deploy-client-cert.sh)"; exit 2; }
done

# ---------- TC-19 -----------------------------------------------------
for c in branch-01 branch-02; do
  id=BR-0${c#branch-0}
  before="$(count)"; uid="$(on $c 'cat /proc/sys/kernel/random/uuid')"
  out="$(on $c "branch-upload --upload-id $uid")"; after="$(count)"
  if grep -q '^HTTP 201' <<<"$out" && grep -q "\"branch\":\"$id\"" <<<"$out" && [ "$after" = $((before + 1)) ]; then
    pass "TC-19 $c ($id) upload accepted: HTTP 201, branch from certificate = $id, stored $before -> $after"
  else fail "TC-19 $c upload: $(head -c 300 <<<"$out") stored $before -> $after"; fi
  ev="$(on upload-app "grep '\"upload_id\":\"$uid\"' /var/log/dhrubotara/upload-events.jsonl | grep upload.accepted")"
  if grep -q "\"branch\":\"$id\"" <<<"$ev" && grep -qE '"cert_sha256":"[0-9A-F]{64}"' <<<"$ev"; then
    pass "TC-19 $id acceptance logged with branch, certificate serial and SHA-256: branch=$(jfield "$ev" branch) serial=$(jfield "$ev" cert_serial)"
  else fail "TC-19 $id acceptance log entry missing or incomplete: $ev"; fi
  out="$(on $c "branch-upload --upload-id $uid")"; again="$(count)"
  if grep -q '^HTTP 200' <<<"$out" && grep -q duplicate <<<"$out" && [ "$again" = "$after" ]; then
    pass "TC-19 $id resend of the same upload_id: HTTP 200 duplicate, stored stays $again (stored once)"
  else fail "TC-19 $id resend: $(head -c 200 <<<"$out") stored $after -> $again"; fi
done

# ---------- TC-06 missing ---------------------------------------------
refused TC-06 "no client certificate" tester "NONE" ""

# ---------- TC-07 rogue CA --------------------------------------------
on tester '
  set -e; umask 077; d=/tester/rogue; mkdir -p $d; cd $d
  [ -s rogue-ca.pem ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 30 -keyout rogue-ca.key \
      -subj "/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)/CN=Dhrubotara Lab Root CA R1" \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -out rogue-ca.pem
  [ -s rogue-br01.pem ] || {
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout rogue-br01.key \
      -subj "/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)/OU=Branch Upload Devices/CN=BR-01" -out rogue-br01.csr
    printf "extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\n" > ext-client
    openssl x509 -req -in rogue-br01.csr -CA rogue-ca.pem -CAkey rogue-ca.key -days 30 -extfile ext-client -out rogue-br01.pem; }' >/dev/null 2>&1
refused TC-07 "rogue-CA certificate claiming CN=BR-01" tester "FAILED:(unable to get local issuer certificate|unable to verify the first certificate)" "--cert /tester/rogue/rogue-br01.pem --key /tester/rogue/rogue-br01.key"

# ---------- TC-08 expired ---------------------------------------------
if on tester "test -s /tester/br-90/client-chain.pem" >/dev/null; then
  na="$(on tester "openssl x509 -in /tester/br-90/client.pem -noout -enddate")"
  refused TC-08 "expired lab certificate BR-90 ($na)" tester "FAILED:certificate has expired" "--cert /tester/br-90/client-chain.pem --key /tester/br-90/client.key"
else fail "TC-08 BR-90 test certificate not installed (request-client-cert.sh BR-90, issue with --test-expired, deploy)"; fi

# ---------- TC-16 wrong type (server cert as client cert) -------------
# A throwaway client on wan-net with READ-ONLY access to the nginx-tls volume. The server key never
# leaves its volume and is never printed; the container is removed afterwards.
before="$(count)"
code="$(docker run --rm --network dhrubotara-lab_wan-net --cap-drop ALL --read-only --tmpfs /tmp \
  -v dhrubotara-lab_nginx-tls:/tls:ro -v dhrubotara-lab_tester-state:/tester:ro --entrypoint sh dhrubotara-lab/lab-client:local -c \
  "curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert $TT --cert /tls/server-fullchain.pem --key /tls/server.key -H 'Content-Type: application/json' --data-binary '$(body)' $U" 2>&1)"
entry="$(last_access)"; reason="$(verify_field "$entry")"; after="$(count)"
if [ "$code" = 400 ] && grep -qE '^FAILED:(unsuitable|unsupported) certificate purpose$' <<<"$reason" && [ "$before" = "$after" ]; then
  pass "TC-16 server certificate presented as a client certificate: HTTP 400, logged client_verify=\"$reason\", stored $before -> $after"
else fail "TC-16 server cert as client: HTTP '$code', client_verify='$reason', stored $before -> $after"; fi

# ---------- TC-04 wrong type (client cert as server cert) -------------
docker compose exec -d -T branch-01 sh -c 'cd /branch/tls && exec timeout 20 openssl s_server -quiet -accept 4434 -cert client.pem -cert_chain client-chain.pem -key client.key -www' >/dev/null
sleep 2
o="$(on tester "openssl s_client -connect branch-01:4434 -servername portal.dhrubotara.test -CAfile $TT -verify_return_error </dev/null")"
if grep -qiE '(unsuitable|unsupported) certificate purpose' <<<"$o"; then
  pass "TC-04 BR-01 client certificate served as a TLS server certificate: client refused it ($(grep -m1 -oiE 'verify error:num=[0-9]+:[a-z ]+' <<<"$o"))"
else fail "TC-04 client cert as server: $(grep -m1 -iE 'verify|error' <<<"$o")"; fi
on branch-01 "pkill -f 'openssl s_server' || true" >/dev/null

# ---------- MT-01 header spoofing -------------------------------------
before="$(count)"
out="$(on branch-01 "curl -s -w ' HTTP %{http_code}' --cacert /branch/trust/root-ca.pem --cert /branch/tls/client-chain.pem --key /branch/tls/client.key \
  -H 'X-Client-DN: CN=BR-02,OU=Branch Upload Devices,O=Dhrubotara Diagnostics Ltd (Lab),C=BD' -H 'X-Client-Verify: SUCCESS' \
  -H 'Content-Type: application/json' --data-binary '$(body)' $U")"; after="$(count)"
if grep -q 'HTTP 201' <<<"$out" && grep -q '"branch":"BR-01"' <<<"$out"; then
  pass "MT-01 BR-01 sent forged X-Client-DN CN=BR-02: stored as BR-01 (nginx overwrote the header), stored $before -> $after"
else fail "MT-01 header spoofing: $out"; fi

# ---------- MT-02 body claims another branch --------------------------
before="$(count)"
out="$(on branch-01 "branch-upload --body-branch BR-02")"; after="$(count)"
if grep -q '^HTTP 403' <<<"$out" && [ "$before" = "$after" ]; then
  pass "MT-02 BR-01 certificate with body branch_id BR-02: HTTP 403, stored $before -> $after"
else fail "MT-02 body/certificate mismatch: $(head -c 200 <<<"$out") stored $before -> $after"; fi

# ---------- MT-03 bypass nginx from inside head office ----------------
before="$(count)"
out="$(docker compose exec -T portal-app python3 -c '
import urllib.request, urllib.error, uuid
b=("{\"upload_id\":\"%s\",\"patient_ref\":\"SYN-000002\",\"tests\":[\"CBC\"],\"collected_at\":\"2026-12-05T00:00:00Z\"}" % uuid.uuid4()).encode()
r=urllib.request.Request("http://upload-app:8000/upload", data=b, headers={"Content-Type":"application/json",
  "X-Client-Verify":"SUCCESS","X-Client-DN":"CN=BR-01,OU=Branch Upload Devices,O=Dhrubotara Diagnostics Ltd (Lab),C=BD"})
try: print(urllib.request.urlopen(r, timeout=5).status)
except urllib.error.HTTPError as e: print(e.code)' 2>&1 | tr -d '\r')"; after="$(count)"
if [ "$out" = 403 ] && [ "$before" = "$after" ]; then
  pass "MT-03 portal-app called upload-app directly with forged identity headers: HTTP 403, stored $before -> $after"
else fail "MT-03 direct call to upload-app: '$out' stored $before -> $after"; fi

# ---------- MT-04 SNI / Host confusion --------------------------------
before="$(count)"
code="$(on tester "curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert $TT -H 'Host: upload.dhrubotara.test' -H 'Content-Type: application/json' --data-binary '$(body)' https://portal.dhrubotara.test/upload")"
after="$(count)"
if [ "$code" = 421 ] && [ "$before" = "$after" ]; then
  pass "MT-04 TLS to portal (no client cert requested) with Host: upload: HTTP 421 Misdirected Request, stored $before -> $after"
else fail "MT-04 SNI/Host confusion: HTTP '$code', stored $before -> $after"; fi

echo "------------------------------------------------------------"
echo "nginx error log, client-certificate lines (last 4):"
on nginx "grep -i 'client SSL certificate\|client sent no required' /var/log/nginx/error.log | tail -n 4" | sed 's/^/      /'
echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
[ "$FAIL" -eq 0 ]
