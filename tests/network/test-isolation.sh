#!/usr/bin/env bash
# =====================================================================
# TC-24: Lab isolation (Phase 1 gate; demo step 1)
#
# Proves that lab containers can talk ONLY as designed:
#   ISO-01  core services running; offline root CA NOT running
#   ISO-02  no container publishes a host port
#   ISO-02f OCSP responder (X6): head-office only, own delegated key only, reachable from the WAN only via nginx
#   ISO-02g portal-app (Phase 9c): no key or CA-state volume, only its own data writable
#   ISO-03  no lab container has a default route (no egress path)
#   ISO-04  root CA container has only the loopback interface
#   ISO-05  branch/tester resolve the .test names and reach nginx
#   ISO-06  unknown host name (wrong.dhrubotara.test) is refused by nginx
#   ISO-07  branch/tester cannot resolve head-office internal containers
#   ISO-08  branch cannot reach head-office containers even by IP
#   ISO-09  internal-only /stats endpoint is not exposed on the WAN
#   ISO-10  head-office containers reach each other (nginx -> apps)
#   ISO-11  embedded DNS does not resolve external names (informational)
#
# Safety: no public system is contacted. ISO-11 only *asks Docker's embedded
# resolver* about example.com, an IANA-reserved documentation name (RFC 2606).
#
# Usage (Git Bash or Linux/macOS, from the project root):
#   bash tests/network/test-isolation.sh
# Output is also saved to evidence/raw/ (git-ignored) for review before use as evidence.
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

PROJECT=dhrubotara-lab
TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/TC-24-isolation-${TS}.log"
exec > >(tee "$OUT") 2>&1

PASS=0; FAIL=0; WARN=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
warn() { echo "WARN  $1"; WARN=$((WARN+1)); }
ex()   { docker compose exec -T "$@"; }

echo "TC-24 lab isolation test  run=${TS} (UTC)"
docker version --format 'docker client={{.Client.Version}} server={{.Server.Version}}'
echo "------------------------------------------------------------"

CORE="issuing-ca portal-app upload-app nginx branch-01 branch-02 tester"

# ISO-01 -------------------------------------------------------------
running="$(docker compose ps --status running --format '{{.Service}}')"
for s in $CORE; do
  grep -qx "$s" <<<"$running" && pass "ISO-01 $s is running" || fail "ISO-01 $s is NOT running"
done
grep -qx root-ca <<<"$running" && fail "ISO-01 root-ca is running (must be OFF)" || pass "ISO-01 root-ca is not running (offline)"

# ISO-02 -------------------------------------------------------------
# The only allowed exceptions are the D-11 (b) viewer relay (profile "browser"), the read-only dashboard relay
# (profile "dashboard") and the D-39 website relay (profile "chrome", TLS pass-through to nginx), each on loopback only.
published="$(docker ps --filter "label=com.docker.compose.project=${PROJECT}" --format '{{.Names}} {{.Ports}}' | grep -- '->' || true)"
relay_ok='^(dhrubotara-lab-viewer-relay-1 127\.0\.0\.1:6080->6080/tcp|dhrubotara-lab-dashboard-relay-1 127\.0\.0\.1:6081->6081/tcp|dhrubotara-lab-site-relay-1 127\.0\.0\.1:80->8080/tcp, 127\.0\.0\.1:443->8443/tcp)$'
others="$(grep -Ev "$relay_ok" <<<"$published" || true)"
if [ -z "$published" ]; then pass "ISO-02 no host ports published"
elif [ -z "$others" ]; then pass "ISO-02 only the loopback relays are published: $(paste -sd ' ' <<<"$published")"
else fail "ISO-02 published ports found: $others"; fi
if docker compose --profile browser ps --status running --format '{{.Service}}' | grep -qx doctor-browser; then
  routes="$(ex doctor-browser ip route 2>/dev/null)"
  grep -q '^default' <<<"$routes" && fail "ISO-02b doctor-browser has a default route"     || pass "ISO-02b doctor-browser (D-11) has no default route"
  code="$(ex tester curl -s -o /dev/null -w '%{http_code}' --max-time 4 http://doctor-browser:6080/vnc.html 2>/dev/null || true)"
  [ "$code" = "000" ] && pass "ISO-02c the doctor's screen viewer is not reachable from the WAN (tester: no connection)"     || fail "ISO-02c tester reached doctor-browser:6080 (HTTP $code)"
fi
if docker compose --profile dashboard ps --status running --format '{{.Service}}' | grep -qx lab-dashboard; then
  routes="$(docker compose --profile dashboard exec -T lab-dashboard ip route 2>/dev/null | tr -d '\r')"
  grep -q '^default' <<<"$routes" && fail "ISO-02d lab-dashboard has a default route" || pass "ISO-02d lab-dashboard has no default route"
  code="$(ex tester curl -s -o /dev/null -w '%{http_code}' --max-time 4 http://lab-dashboard:8080/ 2>/dev/null || true)"
  [ "$code" = "000" ] && pass "ISO-02d the dashboard is not reachable from the WAN (tester: no connection)" || fail "ISO-02d tester reached lab-dashboard:8080 (HTTP $code)"
  mounts="$(docker inspect -f '{{range .Mounts}}{{.Name}}{{.Source}}:{{.RW}} {{end}}' dhrubotara-lab-lab-dashboard-1 2>/dev/null)"
  if grep -Eq 'issuing-ca-state|root-ca-state|nginx-tls|pdf-signing-keys|tsa-state|approver-|branch-0' <<<"$mounts"; then fail "ISO-02d dashboard mounts a key volume: $mounts"
  elif grep -q ':true' <<<"$mounts"; then fail "ISO-02d dashboard has a writable mount: $mounts"
  else pass "ISO-02d dashboard mounts only public data, all read-only (no CA state, no key volume)"; fi
fi
if docker compose --profile dashboard ps --status running --format '{{.Service}}' | grep -qx lab-probe; then
  routes="$(docker compose --profile dashboard exec -T lab-probe ip route 2>/dev/null | tr -d '\r')"
  grep -q '^default' <<<"$routes" && fail "ISO-02e lab-probe has a default route" || pass "ISO-02e lab-probe has no default route"
  nets="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' dhrubotara-lab-lab-probe-1 2>/dev/null | xargs)"
  [ "$nets" = "dhrubotara-lab_wan-net" ] && pass "ISO-02e lab-probe is only on the branch WAN (like a branch PC)" || fail "ISO-02e lab-probe networks: $nets"
  mounts="$(docker inspect -f '{{range .Mounts}}{{.Name}}{{.Source}}:{{.RW}} {{end}}' dhrubotara-lab-lab-probe-1 2>/dev/null)"
  writable="$(tr ' ' '\n' <<<"$mounts" | grep ':true$' | grep -v 'probe-state' || true)"
  if grep -Eq 'issuing-ca-state|root-ca-state|nginx-tls|pdf-signing-keys|tsa-state|approver-|branch-0' <<<"$mounts"; then fail "ISO-02e lab-probe mounts a key volume: $mounts"
  elif [ -n "$writable" ]; then fail "ISO-02e lab-probe has a writable mount besides probe-state: $writable"
  else pass "ISO-02e lab-probe holds no key or client certificate; writes only its own probe-state"; fi
fi
# ISO-02f (X6, D-35): OCSP responder on the head-office network only; WAN clients reach it ONLY through nginx
if docker compose ps --status running --format '{{.Service}}' | grep -qx ocsp-responder; then
  routes="$(ex ocsp-responder ip route 2>/dev/null | tr -d '\r')"
  grep -q '^default' <<<"$routes" && fail "ISO-02f ocsp-responder has a default route" || pass "ISO-02f ocsp-responder has no default route"
  nets="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$(docker compose ps -q ocsp-responder)" 2>/dev/null | xargs)"
  [ "$nets" = "${PROJECT}_ho-net" ] && pass "ISO-02f ocsp-responder is only on the head-office network" || fail "ISO-02f ocsp-responder networks: $nets"
  mounts="$(docker inspect -f '{{range .Mounts}}{{.Name}}:{{.RW}} {{end}}' "$(docker compose ps -q ocsp-responder)" 2>/dev/null)"
  writable="$(tr ' ' '\n' <<<"$mounts" | grep ':true$' | grep -v 'ocsp-state' || true)"
  if grep -Eq 'issuing-ca-state|root-ca-state|nginx-tls|pdf-signing-keys|tsa-state|approver-|branch-0' <<<"$mounts"; then fail "ISO-02f ocsp-responder mounts a CA or other key volume: $mounts"
  elif [ -n "$writable" ]; then fail "ISO-02f ocsp-responder has a writable mount besides ocsp-state: $writable"
  else pass "ISO-02f ocsp-responder holds only its own delegated key (ocsp-state); CA status feed read-only; no CA key"; fi
  ex tester getent hosts ocsp-responder >/dev/null 2>&1 && fail "ISO-02f tester CAN resolve 'ocsp-responder'" || pass "ISO-02f tester cannot resolve 'ocsp-responder'"
  ip="$(docker inspect -f "{{(index .NetworkSettings.Networks \"${PROJECT}_ho-net\").IPAddress}}" "$(docker compose ps -q ocsp-responder)" 2>/dev/null)"
  if ex tester curl -s -o /dev/null --connect-timeout 3 --max-time 4 "http://${ip}:8080/healthz"; then fail "ISO-02f tester reached ocsp-responder at $ip"
  else pass "ISO-02f tester cannot reach ocsp-responder by IP ($ip); only http://ocsp.dhrubotara.test/ via nginx"; fi
  code="$(ex tester curl -s -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 4 http://ocsp.dhrubotara.test:8081/ 2>/dev/null)"
  [ "$code" = "000" ] && pass "ISO-02f nginx's loopback OCSP fetch proxy (127.0.0.1:8081) is not reachable from the WAN" || fail "ISO-02f tester reached nginx :8081 (HTTP $code)"
fi

# ISO-02g (Phase 9c, D-38): the WAN-facing portal mounts no key or CA-state volume; it writes only its own data
mounts="$(docker inspect -f '{{range .Mounts}}{{if .Name}}{{.Name}}{{else}}{{.Destination}}{{end}}:{{.RW}} {{end}}' "$(docker compose ps -q portal-app)" 2>/dev/null)"
writable="$(tr ' ' '\n' <<<"$mounts" | grep ':true$' | grep -vE 'portal-data|app-logs' || true)"
if grep -Eq 'issuing-ca-state|root-ca-state|nginx-tls|pdf-signing-keys|tsa-state|approver-|branch-0|ocsp-state' <<<"$mounts"; then
  fail "ISO-02g portal-app mounts a key or CA-state volume: $mounts"
elif [ -n "$writable" ]; then fail "ISO-02g portal-app has a writable mount besides portal-data and app-logs: $writable"
else pass "ISO-02g portal-app: no key or CA-state volume; command-center data read-only; writes only portal-data and app-logs"; fi

# ISO-03 -------------------------------------------------------------
for s in $CORE; do
  routes="$(ex "$s" ip route 2>/dev/null)"
  if grep -q '^default' <<<"$routes"; then fail "ISO-03 $s has a default route: $(grep '^default' <<<"$routes")"
  else pass "ISO-03 $s has no default route"; fi
done

# ISO-04 -------------------------------------------------------------
links="$(docker compose run --rm --no-deps -T root-ca ip -o link 2>/dev/null | awk -F': ' '{print $2}' | tr '\n' ' ')"
if [ "$(echo $links)" = "lo" ]; then pass "ISO-04 root-ca interfaces: lo only"
else fail "ISO-04 root-ca interfaces: '${links}'"; fi

# ISO-05 -------------------------------------------------------------
# Since Phase 3 the sites are HTTPS-only; clients use the lab trust anchor installed in their volume.
for c in branch-01 branch-02 tester; do
  ta=/branch/trust/root-ca.pem; [ "$c" = tester ] && ta=/tester/trust/root-ca.pem
  for h in portal doctor; do
    code="$(ex "$c" curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert "$ta" "https://${h}.dhrubotara.test/healthz")"
    [ "$code" = "200" ] && pass "ISO-05 $c -> ${h}.dhrubotara.test via nginx (HTTPS $code)" \
                        || fail "ISO-05 $c -> ${h}.dhrubotara.test returned '$code'"
  done
  # Since Phase 4 upload.dhrubotara.test requires a client certificate (mTLS): branches use their
  # device certificate (expect 200); the tester has none (expect 400 from nginx, never 200).
  if [ "$c" = tester ]; then
    code="$(ex "$c" curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert "$ta" "https://upload.dhrubotara.test/healthz")"
    [ "$code" = "400" ] && pass "ISO-05 $c -> upload.dhrubotara.test reached nginx; no client certificate, refused (HTTPS $code)" \
                        || fail "ISO-05 $c -> upload.dhrubotara.test without client certificate returned '$code' (expected 400)"
  else
    code="$(ex "$c" curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert "$ta" --cert /branch/tls/client-chain.pem --key /branch/tls/client.key "https://upload.dhrubotara.test/healthz")"
    [ "$code" = "200" ] && pass "ISO-05 $c -> upload.dhrubotara.test via nginx with its device certificate (HTTPS $code)" \
                        || fail "ISO-05 $c -> upload.dhrubotara.test with device certificate returned '$code'"
  fi
done
code="$(ex tester curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://ca.dhrubotara.test/)"
[ "$code" = "200" ] && pass "ISO-05 tester -> ca.dhrubotara.test publication point (HTTP $code)" \
                    || fail "ISO-05 tester -> ca.dhrubotara.test returned '$code'"

# ISO-06 -------------------------------------------------------------
code="$(ex tester curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://wrong.dhrubotara.test/)"
[ "$code" = "421" ] && pass "ISO-06 wrong.dhrubotara.test refused (HTTP 421)" \
                    || fail "ISO-06 wrong.dhrubotara.test returned '$code' (expected 421)"

# ISO-07 -------------------------------------------------------------
for c in branch-01 tester; do
  for target in portal-app upload-app issuing-ca root-ca; do
    if ex "$c" getent hosts "$target" >/dev/null 2>&1; then fail "ISO-07 $c CAN resolve internal name '$target'"
    else pass "ISO-07 $c cannot resolve internal name '$target'"; fi
  done
done

# ISO-08 -------------------------------------------------------------
for target in portal-app upload-app issuing-ca; do
  ip="$(docker inspect -f "{{(index .NetworkSettings.Networks \"${PROJECT}_ho-net\").IPAddress}}" "$(docker compose ps -q "$target")" 2>/dev/null)"
  if [ -z "$ip" ]; then fail "ISO-08 could not find ho-net IP of $target"; continue; fi
  if ex branch-01 curl -s -o /dev/null --connect-timeout 3 --max-time 4 "http://${ip}:8000/healthz"; then
    fail "ISO-08 branch-01 reached $target at $ip"
  else pass "ISO-08 branch-01 cannot reach $target by IP ($ip)"; fi
done

# ISO-09 -------------------------------------------------------------
code="$(ex branch-01 curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert /branch/trust/root-ca.pem --cert /branch/tls/client-chain.pem --key /branch/tls/client.key https://upload.dhrubotara.test/stats)"
[ "$code" = "404" ] && pass "ISO-09 /stats not exposed on WAN (HTTP 404)" || fail "ISO-09 /stats from WAN returned '$code'"

# ISO-10 -------------------------------------------------------------
for target in portal-app upload-app; do
  if ex nginx wget -qO- --timeout=3 "http://${target}:8000/healthz" >/dev/null 2>&1; then pass "ISO-10 nginx -> $target (ho-net)"
  else fail "ISO-10 nginx cannot reach $target"; fi
done

# ISO-11 (informational) ---------------------------------------------
if ex branch-01 dig +short +time=2 +tries=1 example.com A 2>/dev/null | grep -qE '^[0-9]+\.'; then
  warn "ISO-11 embedded DNS forwarded an external query (no egress route exists, see ISO-03; recorded as a residual risk: DNS-based exfiltration)"
else
  pass "ISO-11 external name not resolvable from branch-01"
fi

echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL  warn=$WARN   log=$OUT"
[ "$FAIL" -eq 0 ]
