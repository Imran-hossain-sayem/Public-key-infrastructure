#!/usr/bin/env bash
# =====================================================================
# Phase 3 TLS tests (R5, R4). All traffic stays inside the lab: clients are branch-01 and tester,
# the only target is the lab nginx (and, for TC-02, a rogue server the tester starts itself).
#
#   TC-01  valid chain accepted (branch-01 + tester, lab root only; leaf + issuing CA served)
#   TC-02  server certificate from an untrusted "rogue" CA rejected (impersonation attempt)
#   TC-03  hostname mismatch rejected by the client; unknown SNI refused by the server
#   TC-09  TLS 1.0 and TLS 1.1 refused by the server (client really offers them: SECLEVEL=0)
#   TC-10  weak TLS 1.2 suites (CBC, SHA-1 MAC, static RSA) refused; strong suite accepted
#   TC-17  HTTP -> HTTPS 301 redirect and HSTS header on every HTTPS host
#   TC-18  nmap ssl-enum-ciphers scan (TCP connect, --unprivileged: containers drop all capabilities):
#          only TLS 1.2/1.3, nothing below grade A
#   X3-01  (informational) negotiated TLS 1.3 key-exchange group, e.g. X25519MLKEM768
#
# Usage (Git Bash, project root):  bash tests/tls/test-tls.sh
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/TLS-phase3-${TS}.log"
exec > >(tee "$OUT") 2>&1

PASS=0; FAIL=0; INFO=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
info() { echo "INFO  $1"; INFO=$((INFO+1)); }
on()   { local c="$1"; shift; docker compose exec -T "$c" sh -c "$*" 2>&1; }
HOSTS="portal doctor upload"
TB=/branch/trust/root-ca.pem     # trust anchors installed by scripts/pki/install-trust-anchor.sh
TT=/tester/trust/root-ca.pem
# s_client against nginx with SNI = $1, extra args after
sc() { local c="$1" sni="$2"; shift 2
  on "$c" "openssl s_client -connect $sni:443 -servername $sni $* </dev/null"; }

echo "TLS tests  run=${TS} (UTC)"
on tester "openssl version"
echo "------------------------------------------------------------"

# ---------- TC-01 -----------------------------------------------------
for c in branch-01 tester; do
  ta=$TB; [ $c = tester ] && ta=$TT
  for h in $HOSTS; do
    n="$h.dhrubotara.test"
    o="$(sc $c $n -CAfile $ta -verify_return_error -verify_hostname $n -showcerts)"
    certs="$(grep -c 'BEGIN CERTIFICATE' <<<"$o")"
    if grep -q 'Verify return code: 0 (ok)' <<<"$o" && [ "$certs" = 2 ]; then
      pass "TC-01 $c -> $n: chain verified to lab root, hostname OK, server sent $certs certs (leaf + issuing)"
    else fail "TC-01 $c -> $n: $(grep -m1 -E 'Verify return code|error' <<<"$o") certs=$certs"; fi
  done
  code="$(on $c "curl -s -o /dev/null -w '%{http_code}' --cacert $ta https://portal.dhrubotara.test/healthz")"
  [ "$code" = 200 ] && pass "TC-01 $c curl https://portal.dhrubotara.test/healthz with lab root only: HTTP 200" \
                    || fail "TC-01 $c curl portal: '$code'"
done
code="$(on tester "curl -s -o /dev/null -w '%{http_code}' https://portal.dhrubotara.test/healthz; echo \" rc=\$?\"")"
grep -q 'rc=60' <<<"$code" && pass "TC-01b tester curl WITHOUT the lab root: refused (curl 60, untrusted issuer). Lab root is not in any system store" \
                           || fail "TC-01b system trust store accepted the lab cert: '$code'"

# ---------- TC-02 -----------------------------------------------------
on tester '
  set -e; umask 077; d=/tester/rogue; mkdir -p $d; cd $d
  [ -s rogue-ca.pem ] || {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 30 -keyout rogue-ca.key \
      -subj "/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)/CN=Dhrubotara Lab Root CA R1" \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -out rogue-ca.pem
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout rogue-srv.key \
      -subj "/CN=portal.dhrubotara.test" -out rogue-srv.csr
    printf "subjectAltName=DNS:portal.dhrubotara.test\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n" > ext
    openssl x509 -req -in rogue-srv.csr -CA rogue-ca.pem -CAkey rogue-ca.key -days 30 -extfile ext -out rogue-srv.pem
  } >/dev/null 2>&1' >/dev/null
docker compose exec -d -T tester sh -c 'cd /tester/rogue && exec openssl s_server -quiet -accept 4433 -cert rogue-srv.pem -key rogue-srv.key -www' >/dev/null
sleep 2
o="$(on branch-01 "openssl s_client -connect tester:4433 -servername portal.dhrubotara.test -CAfile $TB -verify_return_error -verify_hostname portal.dhrubotara.test </dev/null")"
grep -qE 'unable to get local issuer certificate|certificate signature failure|unable to get issuer' <<<"$o" \
  && pass "TC-02 branch-01 -> rogue server claiming portal.dhrubotara.test (rogue CA with the SAME name as the lab root): rejected ($(grep -m1 -oE 'unable to get local issuer certificate|certificate signature failure' <<<"$o"))" \
  || fail "TC-02 rogue server: $(grep -m1 -E 'Verify return code' <<<"$o")"
code="$(on branch-01 "curl -s -o /dev/null --cacert $TB --connect-to portal.dhrubotara.test:443:tester:4433 https://portal.dhrubotara.test/; echo rc=\$?")"
grep -q 'rc=60' <<<"$code" && pass "TC-02 curl through the rogue server (DNS-hijack simulation): refused, curl 60" || fail "TC-02 curl: '$code'"
on tester 'pkill -f "openssl s_server" || true' >/dev/null

# ---------- TC-03 -----------------------------------------------------
o="$(on tester "openssl s_client -connect wrong.dhrubotara.test:443 -servername portal.dhrubotara.test -CAfile $TT -verify_return_error -verify_hostname wrong.dhrubotara.test </dev/null")"
grep -q 'hostname mismatch' <<<"$o" && pass "TC-03a client rejects certificate for the wrong name (verify error: hostname mismatch)" \
                                   || fail "TC-03a: $(grep -m1 -E 'Verify return code|error' <<<"$o")"
o="$(sc tester wrong.dhrubotara.test -CAfile $TT)"
grep -qE 'unrecognized name|alert number 112' <<<"$o" && ! grep -q 'BEGIN CERTIFICATE\|Server certificate' <<<"$o" \
  && pass "TC-03b server refuses unknown SNI wrong.dhrubotara.test (alert unrecognized_name; no certificate sent)" \
  || fail "TC-03b: $(grep -m1 -iE 'alert|error|Server certificate' <<<"$o")"
code="$(on tester "curl -s -o /dev/null --cacert $TT https://wrong.dhrubotara.test/; echo rc=\$?")"
grep -qvE 'rc=0$' <<<"$code" && pass "TC-03c curl https://wrong.dhrubotara.test/ fails ($code)" || fail "TC-03c curl succeeded"

# ---------- TC-09 -----------------------------------------------------
for v in tls1 tls1_1; do
  o="$(sc tester portal.dhrubotara.test -$v -cipher 'DEFAULT:@SECLEVEL=0')"
  if grep -qiE 'alert protocol version|unsupported protocol|wrong version number|no protocols available|tlsv1 alert' <<<"$o" && ! grep -q 'BEGIN CERTIFICATE\|Server certificate' <<<"$o"; then
    pass "TC-09 client offering ONLY ${v/_/.} (SECLEVEL=0) refused: $(grep -m1 -oiE 'alert protocol version|unsupported protocol|wrong version number|no protocols available|tlsv1 alert [a-z ]+' <<<"$o")"
  else fail "TC-09 ${v}: $(grep -m1 -E 'Protocol|Cipher is|error' <<<"$o")"; fi
done

# ---------- TC-10 -----------------------------------------------------
for c in ECDHE-ECDSA-AES128-SHA ECDHE-ECDSA-AES256-SHA384 ECDHE-ECDSA-AES128-SHA256 AES128-GCM-SHA256 AES256-SHA; do
  o="$(sc tester portal.dhrubotara.test -tls1_2 -cipher "$c:@SECLEVEL=0")"
  if grep -qE 'Cipher is \(NONE\)|handshake failure|no shared cipher|alert number 40' <<<"$o" && ! grep -qE "Cipher is $c\$" <<<"$o"; then
    pass "TC-10 TLS 1.2 weak suite $c refused (handshake failure)"
  else fail "TC-10 $c: $(grep -m1 -E 'Cipher is|error' <<<"$o")"; fi
done
o="$(sc tester portal.dhrubotara.test -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -CAfile $TT)"
grep -q 'Cipher is ECDHE-ECDSA-AES128-GCM-SHA256' <<<"$o" && pass "TC-10 control: strong TLS 1.2 suite ECDHE-ECDSA-AES128-GCM-SHA256 accepted" \
                                                      || fail "TC-10 control: $(grep -m1 'Cipher is' <<<"$o")"
o="$(sc tester portal.dhrubotara.test -CAfile $TT)"
grep -q 'New, TLSv1.3' <<<"$o" && pass "TC-10 control: default client negotiates TLS 1.3 ($(grep -m1 -oE 'Cipher is [A-Z0-9_-]+' <<<"$o"))" \
                               || fail "TC-10 TLS 1.3 not negotiated: $(grep -m1 -E 'New,' <<<"$o")"

# ---------- X3-01 (informational) ------------------------------------
g="$(grep -m1 -E 'Negotiated TLS1.3 group|Server Temp Key' <<<"$o")"
info "X3-01 key exchange as negotiated by OpenSSL 3.5 client: ${g:-not shown}"

# ---------- TC-17 -----------------------------------------------------
for h in $HOSTS; do
  n="$h.dhrubotara.test"
  r="$(on tester "curl -s -o /dev/null -w '%{http_code} %{redirect_url}' http://$n/some/path?q=1")"
  [ "$r" = "301 https://$n/some/path?q=1" ] && pass "TC-17 http://$n -> 301 $r" || fail "TC-17 redirect $n: '$r'"
  hs="$(on tester "curl -s -D - -o /dev/null --cacert $TT https://$n/healthz" | tr -d '\r')"
  grep -qi '^strict-transport-security: max-age=31536000$' <<<"$hs" && grep -qi '^x-content-type-options: nosniff' <<<"$hs" \
    && pass "TC-17 https://$n sends HSTS max-age=31536000 + nosniff" || fail "TC-17 headers $n: $(grep -i strict <<<"$hs")"
done
code="$(on tester "curl -s -o /dev/null -w '%{http_code}' http://ca.dhrubotara.test/crl/issuing-ca.crl")"
[ "$code" = 200 ] && pass "TC-17 control: CRL still served over plain HTTP at ca.dhrubotara.test (HTTP 200, by design)" || fail "TC-17 CRL over HTTP: '$code'"

# ---------- TC-18 -----------------------------------------------------
for h in $HOSTS; do
  n="$h.dhrubotara.test"
  s="$(on tester "nmap --unprivileged -sT -Pn -n --script ssl-enum-ciphers -p 443 $n")"
  echo "$s" | sed -n '/ssl-enum-ciphers/,/least strength/p' | sed 's/^/      /'
  protos="$(grep -oE 'TLSv1\.[0-3]|SSLv[23]' <<<"$s" | sort -u | tr '\n' ' ')"
  least="$(grep -oE 'least strength: [A-F]' <<<"$s" | awk '{print $3}')"
  if [ "$protos" = "TLSv1.2 TLSv1.3 " ] && [ "$least" = A ]; then
    pass "TC-18 nmap $n: protocols { $protos} only; least strength $least"
  else fail "TC-18 nmap $n: protocols='$protos' least='$least'"; fi
done

# ---------- access log (evidence for R5 / X3) -------------------------
echo "------------------------------------------------------------"
echo "nginx access log (last 3 TLS entries):"
on nginx 'grep "\"tls\":\"TLS" /var/log/nginx/access.json | tail -n 3' | sed 's/^/      /'

echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL  info=$INFO   log=$OUT"
[ "$FAIL" -eq 0 ]
