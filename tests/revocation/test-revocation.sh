#!/usr/bin/env bash
# =====================================================================
# Phase 5: revocation and CRL failure behaviour on the LIVE lab (R7, R6). Run in stages, because the
# revocation and the short test CRL need a STUDENT with the ISSUING passphrase between them.
#
#   bash tests/revocation/test-revocation.sh before        REV-01..05  BR-02 accepted; CRL fresh; watcher up;
#                                                                     ssl_crl active; NO session resumption
#   (student)  docker compose exec issuing-ca bash /pki/scripts/revoke-cert.sh --cn BR-02 --reason keyCompromise
#   bash tests/revocation/test-revocation.sh revoked       TC-11       BR-02 refused "certificate revoked", count
#                                                                     unchanged; propagation time measured; BR-01 OK
#   bash tests/revocation/test-revocation.sh unavailable   TC-21a      broken CRL bundle published -> nginx keeps the
#                                                                     last good CRL (no reload); restored by publish.sh
#   (student)  docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh --test-valid-minutes 3
#   bash tests/revocation/test-revocation.sh stale         TC-21b      waits for nextUpdate; BR-01 refused "CRL has
#                                                                     expired" (fail closed, D-05); checker says STALE
#   (student)  docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh
#   bash tests/revocation/test-revocation.sh recovered     TC-21c      BR-01 accepted again; BR-02 (old cert) still refused
#
# Each stage writes evidence/raw/REV-<stage>-<time>.log. Nothing here needs or sees a passphrase or key.
# NOTE (Phase 7): issue-cert.sh / revoke-cert.sh now need an approved request (--approval REQ-...);
# the commands above show how this step was run before Phase 7. See docs/approvals.md.
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

stage="${1:-}"
case "$stage" in before|revoked|unavailable|stale|recovered) ;; *) sed -n '2,22p' "$0"; exit 1 ;; esac

TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/REV-${stage}-${TS}.log"
exec > >(tee "$OUT") 2>&1

PASS=0; FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
on()   { local c="$1"; shift; docker compose exec -T "$c" sh -c "$*" 2>&1 | tr -d '\r'; }
count() { docker compose exec -T upload-app python3 -c \
  'import json,urllib.request;print(json.load(urllib.request.urlopen("http://127.0.0.1:8000/stats"))["stored_uploads"])' 2>/dev/null | tr -d '\r'; }
last_access() { on nginx "tail -n 1 /var/log/nginx/access.json"; }
jfield() { sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" <<<"$1"; }
epoch() { date -u -d "$1" +%s; }

# upload_ok <branch container>  -> PASS if HTTP 201 and count +1
upload_ok() {
  local c="$1" id="BR-0${1#branch-0}" b a out
  b="$(count)"; out="$(on "$c" "branch-upload")"; a="$(count)"
  if grep -q '^HTTP 201' <<<"$out" && [ "$a" = $((b + 1)) ]; then
    pass "$2 $c ($id) upload accepted: HTTP 201, stored $b -> $a"
  else fail "$2 $c upload: $(head -c 300 <<<"$out") stored $b -> $a"; fi
}
# upload_refused <label> <container> <expected client_verify regex>
upload_refused() {
  local label="$1" c="$2" want="$3" b a out reason
  b="$(count)"; out="$(on "$c" "branch-upload")"; a="$(count)"
  reason="$(jfield "$(last_access)" client_verify)"
  if grep -q '^HTTP 400' <<<"$out" && [ "$a" = "$b" ] && grep -qE "^($want)\$" <<<"$reason"; then
    pass "$label $c refused: HTTP 400, logged client_verify=\"$reason\", stored $b -> $a"
  else fail "$label $c: $(head -c 200 <<<"$out") client_verify='$reason' stored $b -> $a"; fi
}
issuing_crl() { on issuing-ca "openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout $*"; }

echo "Revocation tests  stage=$stage  run=$TS (UTC)"
echo "------------------------------------------------------------"
echo "published issuing CRL: $(issuing_crl -crlnumber -lastupdate -nextupdate | tr '\n' ' ')"
br02_serial="$(on issuing-ca "awk -F'\t' '\$6 ~ /CN=BR-02\$/ {s=\$4} END{print s}' /ca/issuing/index.txt")"
br02_dev_serial="$(on branch-02 "openssl x509 -in /branch/tls/client.pem -noout -serial 2>/dev/null | cut -d= -f2")"
echo "BR-02 certificate on the device: ${br02_dev_serial:-none}"

case "$stage" in
# ---------------------------------------------------------------------
before)
  upload_ok branch-02 REV-01
  upload_ok branch-01 REV-01
  nu="$(issuing_crl -nextupdate | cut -d= -f2)"
  if [ "$(epoch "$nu")" -gt "$(date -u +%s)" ]; then pass "REV-02 issuing CRL is fresh (nextUpdate $nu)"
  else fail "REV-02 issuing CRL is stale (nextUpdate $nu): run gen-crl.sh first"; fi
  if on nginx "ps" | grep -q 'crl-watch.sh' && on nginx "tail -n 5 /var/log/nginx/crl-reload.jsonl" | grep -q '"result":"started"\|"result":"reloaded"'; then
    pass "REV-03 CRL watcher running in the nginx container (log: /var/log/nginx/crl-reload.jsonl)"
  else fail "REV-03 CRL watcher not running"; fi
  if on nginx "nginx -T 2>/dev/null" | grep -qE '^\s*ssl_crl\s+/srv/pki-public/crl/crl-bundle.pem;'; then
    pass "REV-04 nginx upload vhost has ssl_crl = published root + issuing CRL bundle"
  else fail "REV-04 ssl_crl not configured"; fi
  # REV-05: can a client resume an earlier session? A resumed session skips the client-certificate
  # check, so a revoked branch could keep using a session made before the revocation. Per protocol:
  # the server must issue no TLS 1.2 session ID and no TLS 1.3 ticket, and a resume attempt must give "New".
  o="$(docker compose exec -T branch-02 sh -s 2>&1 <<'PROBE' | tr -d '\r'
cd /branch/tls
c="-connect upload.dhrubotara.test:443 -servername upload.dhrubotara.test -CAfile /branch/trust/root-ca.pem -cert client-chain.pem -key client.key"
for v in tls1_2 tls1_3; do
  rm -f /tmp/s.pem
  first="$(openssl s_client -$v $c -sess_out /tmp/s.pem </dev/null 2>&1)"
  sid="$(printf '%s
' "$first" | sed -n 's/^ *Session-ID: *//p' | head -n1)"
  if [ -s /tmp/s.pem ]; then
    again="$(openssl s_client -$v $c -sess_in /tmp/s.pem </dev/null 2>&1 | grep -m1 -E '^(New|Reused),')"
  else again="no session saved"; fi
  echo "$v: first=$(printf '%s
' "$first" | grep -m1 -E '^(New|Reused),' | cut -d, -f1) session_id='${sid}' resume_attempt=${again%%,*}"
done
rm -f /tmp/s.pem
PROBE
)"
  echo "$o" | sed 's/^/      /'
  if grep -q "tls1_2: first=New session_id='' " <<<"$o" && grep -q 'tls1_3: first=New' <<<"$o"      && grep -c 'resume_attempt=\(New\|no session saved\)' <<<"$o" | grep -qx 2 && ! grep -q Reused <<<"$o"; then
    pass "REV-05 no session resumption (TLS 1.2: empty session ID; TLS 1.3: no ticket): every connection runs the full certificate + CRL check"
  else fail "REV-05 session resumption possible: $o"; fi
  ;;
# ---------------------------------------------------------------------
revoked)
  crl_text="$(issuing_crl -text)"
  if [ -n "$br02_dev_serial" ] && grep -q "Serial Number: $br02_dev_serial" <<<"$crl_text"; then
    pass "TC-11 BR-02 serial $br02_dev_serial is on the published issuing CRL ($(grep -A6 "Serial Number: $br02_dev_serial" <<<"$crl_text" | grep -m1 -oE 'Key Compromise|Superseded|Affiliation Changed|Cessation Of Operation|Unspecified'))"
  else fail "TC-11 BR-02 device certificate ${br02_dev_serial:-?} not on the published CRL (did the student run revoke-cert.sh?)"; fi
  # propagation: CA event "crl_published" (time the CRL was signed+published) -> watcher "reloaded" with that CRL number
  num="$(issuing_crl -crlnumber | cut -d= -f2)"
  pub_ts="$(on issuing-ca "jq -r 'select(.action==\"crl_published\" and .crl_number==\"$num\") | .ts' /ca/issuing/log/ca-events.jsonl | tail -n1")"
  rel_ts="$(on nginx "grep '\"result\":\"reloaded\"' /var/log/nginx/crl-reload.jsonl | grep 'Issuing CA 1 #$num ' | head -n1" | sed -n 's/.*"time":"\([^"]*\)".*/\1/p')"
  if [ -n "$pub_ts" ] && [ -n "$rel_ts" ]; then
    gap=$(( $(epoch "$rel_ts") - $(epoch "$pub_ts") ))
    if [ "$gap" -le 60 ]; then pass "TC-11 propagation: CRL $num published $pub_ts, nginx reloaded it $rel_ts: ${gap}s (target <= 60 s)"
    else fail "TC-11 propagation ${gap}s exceeds the 60 s target"; fi
  else fail "TC-11 propagation: publish time '$pub_ts' / nginx reload time '$rel_ts' not found for CRL $num"; fi
  upload_refused TC-11 branch-02 "FAILED:certificate revoked"
  upload_ok branch-01 TC-11-control
  ;;
# ---------------------------------------------------------------------
unavailable)
  before_lines="$(on nginx "wc -l < /var/log/nginx/crl-reload.jsonl")"
  on issuing-ca "cp /ca/public/crl/crl-bundle.pem /tmp/bundle.keep && printf 'not a CRL\n' > /ca/public/crl/crl-bundle.pem.tmp && mv /ca/public/crl/crl-bundle.pem.tmp /ca/public/crl/crl-bundle.pem" >/dev/null
  echo "      published bundle replaced with garbage; waiting 25 s for the watcher"
  sleep 25
  new="$(on nginx "tail -n +$((before_lines + 1)) /var/log/nginx/crl-reload.jsonl")"
  echo "$new" | sed 's/^/      /'
  if grep -q '"result":"refused"' <<<"$new" && ! grep -q '"result":"reloaded"' <<<"$new"; then
    pass "TC-21a broken CRL bundle: nginx -t rejected it, nginx NOT reloaded (keeps the last good CRL, logged)"
  else fail "TC-21a watcher did not refuse the broken bundle"; fi
  upload_ok branch-01 TC-21a
  upload_refused TC-21a branch-02 "FAILED:certificate revoked"
  echo "      restoring the published files with publish.sh (rebuilt from the CA's own copies)"
  on issuing-ca "bash /pki/scripts/publish.sh >/dev/null && rm -f /tmp/bundle.keep && openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout -crlnumber" | sed 's/^/      /'
  sleep 15
  if on nginx "tail -n 1 /var/log/nginx/crl-reload.jsonl" | grep -q '"result":"reloaded"'; then
    pass "TC-21a restored: publish.sh rebuilt the bundle and the watcher reloaded nginx"
  else fail "TC-21a restore: no reload logged"; fi
  ;;
# ---------------------------------------------------------------------
stale)
  nu="$(issuing_crl -nextupdate | cut -d= -f2)"
  span=$(( $(epoch "$nu") - $(epoch "$(issuing_crl -lastupdate | cut -d= -f2)") ))
  [ "$span" -le 1800 ] || { echo "SETUP: the published CRL is not a short test CRL (validity ${span}s). Run gen-crl.sh --test-valid-minutes 3 first."; exit 2; }
  wait_s=$(( $(epoch "$nu") - $(date -u +%s) ))
  if [ "$wait_s" -gt 0 ]; then
    upload_ok branch-01 TC-21b-while-fresh
    echo "      waiting ${wait_s}s + 5s until the CRL's nextUpdate ($nu) has passed"; sleep $(( wait_s + 5 ))
  fi
  upload_refused TC-21b branch-01 "FAILED:CRL has expired"
  out="$(on issuing-ca "bash /pki/scripts/check-expiry.sh --quiet; echo rc=\$?")"
  echo "$out" | sed 's/^/      /'
  if grep -qE '^STALE +crl +issuing CRL' <<<"$out" && grep -q 'rc=2' <<<"$out"; then
    pass "TC-21b expiry checker reports the issuing CRL STALE (exit 2)"
  else fail "TC-21b checker did not report STALE"; fi
  ;;
# ---------------------------------------------------------------------
recovered)
  nu="$(issuing_crl -nextupdate | cut -d= -f2)"
  if [ "$(( $(epoch "$nu") - $(date -u +%s) ))" -gt 86400 ]; then pass "TC-21c normal 48 h CRL published again (nextUpdate $nu)"
  else fail "TC-21c published CRL is not a fresh 48 h CRL (nextUpdate $nu)"; fi
  sleep 12
  upload_ok branch-01 TC-21c
  if [ -n "$br02_dev_serial" ] && [ "$br02_dev_serial" = "$br02_serial" ] \
     && on issuing-ca "awk -F'\t' '\$4==\"$br02_serial\" {print \$1}' /ca/issuing/index.txt" | grep -qx V; then
    upload_ok branch-02 TC-21c-rekeyed
  else
    upload_refused TC-21c branch-02 "FAILED:certificate revoked"
  fi
  ;;
esac

echo "------------------------------------------------------------"
echo "CRL watcher log (last 3):"; on nginx "tail -n 3 /var/log/nginx/crl-reload.jsonl" | sed 's/^/      /'
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
[ "$FAIL" -eq 0 ]
