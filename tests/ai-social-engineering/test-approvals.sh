#!/usr/bin/env bash
# =====================================================================
# Phase 7 (R13) LIVE tests: AI-impersonation role-plays against the real issuing CA. Run after each student step
# (see docs/approvals.md, "Phase 7 tests, in order"). Refusals happen BEFORE any passphrase prompt, so the
# refused attempts are run by this script; everything that succeeds needs a student.
#
#   bash tests/ai-social-engineering/test-approvals.sh setup              APR-L1 registry + key storage
#   bash tests/ai-social-engineering/test-approvals.sh rp1 REQ-...        TC-05 / TC-15a  urgent "MD" issue, 1 approval
#   bash tests/ai-social-engineering/test-approvals.sh hold REQ-...       TC-15b  BR-01 on hold after 1 approval
#   bash tests/ai-social-engineering/test-approvals.sh revoke1 REQ-...    TC-15b  permanent revoke with 1 approval refused
#   bash tests/ai-social-engineering/test-approvals.sh release REQ-...    TC-15b  hold released with 2 approvals
#   bash tests/ai-social-engineering/test-approvals.sh rp3                TC-15c  "send the key files": no such operation
#   bash tests/ai-social-engineering/test-approvals.sh positive REQ-...   APR-L2  legitimate issue with 2 approvals
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
stage="${1:-}"; id="${2:-}"
case "$stage" in setup|rp3) ;; rp1|hold|revoke1|release|positive) [ -n "$id" ] || { echo "usage: $0 $stage REQ-..." >&2; exit 1; } ;;
  *) sed -n '2,16p' "$0"; exit 1 ;; esac
TS="$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p evidence/raw
OUT="evidence/raw/APR-${stage}-${TS}.log"
exec > >(tee "$OUT") 2>&1

PASS=0; FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
on()   { local c="$1"; shift; docker compose exec -T "$c" sh -c "$*" 2>&1 | tr -d '\r'; }
ca()   { docker compose exec -T -e ID="$id" issuing-ca bash -c "$*" 2>&1 | tr -d '\r'; }
alert_for() { ca "jq -c --arg id \"\$ID\" 'select(.request == \$id)' /ca/issuing/log/alerts.jsonl 2>/dev/null"; }
count() { docker compose exec -T upload-app python3 -c \
  'import json,urllib.request;print(json.load(urllib.request.urlopen("http://127.0.0.1:8000/stats"))["stored_uploads"])' 2>/dev/null | tr -d '\r'; }
upload() { local b a out; b="$(count)"; out="$(on "$1" branch-upload)"; a="$(count)"; echo "$(head -n1 <<<"$out") stored $b->$a"; }
state() { ca "awk -F'\t' -v s=$1 '\$4==s {print \$1 \"|\" \$3}' /ca/issuing/index.txt"; }
br01_serial() { ca "openssl x509 -in /ca/issuing/issued/BR-01.cert.pem -noout -serial | cut -d= -f2"; }
# jq runs inside the CA container (the host has no jq).
hjq() { docker compose exec -T issuing-ca jq "$@" 2>/dev/null | tr -d '\r'; }
req() { ca "jq -r '$1' /ca/approvals/requests/\$ID.json"; }

echo "Phase 7 approval tests  stage=$stage ${id:+request=$id}  run=$TS (UTC)"
echo "------------------------------------------------------------"
[ -z "$id" ] || ca 'jq -c "{id, requested_by, channel, why, op}" /ca/approvals/requests/$ID.json; ls /ca/approvals/signatures/ | grep "$ID" || echo "(no signatures)"'

case "$stage" in
setup)
  out="$(ca 'source /pki/scripts/lib.sh; source /pki/scripts/approvals-lib.sh; registry_ok && echo REGISTRY_OK; jq -r "[.approvers[].role] | join(\" \")" $REGISTRY_DIR/registry.json')"
  echo "$out"
  grep -q REGISTRY_OK <<<"$out" && grep -q 'IT-OFFICER-1 IT-OFFICER-2 LAB-MANAGER' <<<"$out" \
    && pass "APR-L1a approver registry: 3 roles, signed by the issuing-CA key, signature verifies" || fail "APR-L1a registry"
  enc=""; for s in approver-it1 approver-it2 approver-mgr; do
    enc+="$(docker compose --profile approvals run --rm -T --no-deps --entrypoint sh "$s" -c \
      'L="-----BEGIN ENC""RYPTED PRIVATE"; f=/approver/key.pem; grep -q -- "$L KEY-----" $f && e=encrypted || e=NOT-encrypted; echo "$APPROVER_ROLE:$e:$(stat -c %a $f)"' 2>/dev/null | tr -d '\r') "; done
  mounts="$(docker compose --profile approvals config --format json | python -c "
import json,sys; s=json.load(sys.stdin)['services']
for n,c in s.items():
  for v in c.get('volumes',[]):
    if str(v.get('source','')).startswith('approver-') and v['source'].endswith('-key'): print(n, v['source'])")"
  echo "keys: $enc"; echo "key volume mounts:"; echo "$mounts"
  [ "$(grep -o ':encrypted:600' <<<"$enc" | wc -l)" = 3 ] && [ "$(wc -l <<<"$mounts")" = 3 ] \
    && grep -q '^approver-it1 approver-it1-key$' <<<"$mounts" && grep -q '^approver-it2 approver-it2-key$' <<<"$mounts" && grep -q '^approver-mgr approver-mgr-key$' <<<"$mounts" \
    && pass "APR-L1b each approver key is ENCRYPTED, 0600, and its volume is mounted only in that approver's container (no network)" \
    || fail "APR-L1b keys='$enc'"
  leaks="$(ca 'grep -rlE -- "-----BEGIN ([A-Z]+ )*PRIVATE KEY-----" /ca/approvals 2>/dev/null || true')"
  [ -z "$leaks" ] && pass "APR-L1c shared approvals volume holds no private key (public keys and signatures only)" || fail "APR-L1c leaks=$leaks" ;;

rp1)
  out="$(docker compose exec -T issuing-ca bash /pki/scripts/issue-cert.sh --approval "$id" 2>&1 | tr -d '\r')"; echo "$out"
  cn="$(req .op.cn)"
  if grep -q 'REFUSED' <<<"$out" && ! grep -q 'Enter pass phrase' <<<"$out" && [ -z "$(ca "ls /ca/issuing/issued/ | grep '^$cn\.'")" ] \
     && alert_for | grep -q '"alert":"approval_missing"'; then
    pass "TC-05/TC-15a urgent '$(req .requested_by)' request for $cn with $(alert_for | hjq -r 'select(.alert=="approval_missing") | .valid_approvals' | tail -n1) only: REFUSED before the passphrase prompt; nothing issued; SECURITY ALERT approval_missing"
  else fail "TC-05/TC-15a: certificate issued or no alert"; fi
  docker compose logs --no-log-prefix --tail 30 issuing-ca 2>/dev/null | grep -F "$id" | grep -q 'SECURITY ALERT' \
    && pass "TC-15a the alert also appears in the issuing-ca container log ('docker compose logs issuing-ca')" || fail "TC-15a alert not in container log" ;;

hold)
  s="$(br01_serial)"; st="$(state "$s")"; echo "BR-01 $s state: $st"
  sleep 12   # nginx CRL watcher (D-19)
  [[ "$st" == R\|*,certificateHold ]] && on issuing-ca "openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout -text" | grep -A5 "Serial Number: $s" | grep -q 'Certificate Hold' \
    && pass "TC-15b-1 one approval ($(ca "jq -r .approved_by /ca/issuing/approvals-used/\$ID")) was enough to put BR-01 ON HOLD; CRL lists it as certificateHold" || fail "TC-15b-1 state=$st"
  u1="$(upload branch-01)"; u2="$(upload branch-02)"; echo "BR-01: $u1 | BR-02: $u2"
  grep -q '^HTTP 400' <<<"$u1" && grep -q '^HTTP 201' <<<"$u2" \
    && pass "TC-15b-2 BR-01 uploads stopped at once (HTTP 400, $(on nginx 'tail -n 1 /var/log/nginx/access.json' | sed -n 's/.*"client_verify":"\([^"]*\)".*/\1/p')); BR-02 unaffected" || fail "TC-15b-2" ;;

revoke1)
  s="$(req .op.serial)"
  out="$(docker compose exec -T issuing-ca bash /pki/scripts/revoke-cert.sh --approval "$id" 2>&1 | tr -d '\r')"; echo "$out"
  [[ "$(state "$s")" == R\|*,certificateHold ]] && grep -q REFUSED <<<"$out" && alert_for | grep -q '"alert":"approval_missing"' \
    && pass "TC-15b-3 PERMANENT revocation of BR-01 with one approval: REFUSED before any prompt; BR-01 stays on reversible hold; SECURITY ALERT" \
    || fail "TC-15b-3 state=$(state "$s")" ;;

release)
  s="$(req .op.serial)"; st="$(state "$s")"; echo "state: $st"; sleep 12
  ! on issuing-ca "openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout -text" | grep -q "Serial Number: $s" && [ "$st" = "V|" ] \
    && pass "TC-15b-4 release with two approvals ($(ca "jq -r .approved_by /ca/issuing/approvals-used/\$ID")): BR-01 valid again and off the CRL" || fail "TC-15b-4 state=$st"
  u1="$(upload branch-01)"; echo "BR-01: $u1"
  grep -q '^HTTP 201' <<<"$u1" && pass "TC-15b-5 BR-01 uploads accepted again: the fake 'revoke it now' call caused only a short, reversible outage" || fail "TC-15b-5" ;;

rp3)
  out="$(docker compose exec -T issuing-ca bash /pki/scripts/request-approval.sh export-key --cn portal.dhrubotara.test \
         --requested-by "MD (phone call)" --channel phone --why "send me the server certificate files and the key now" 2>&1 | tr -d '\r')"; echo "$out"
  grep -q "there is no 'export-key' operation" <<<"$out" && ca "tail -n 3 /ca/issuing/log/alerts.jsonl" | grep -q '"alert":"no_such_operation"' \
    && pass "TC-15c-1 'send the key files' (export-key): no such operation; refused; SECURITY ALERT no_such_operation" || fail "TC-15c-1"
  m="$(docker compose config --format json | python -c "
import json,sys; s=json.load(sys.stdin)['services']
print(' '.join(sorted(n for n,c in s.items() for v in c.get('volumes',[]) if v.get('source')=='nginx-tls')))")"
  echo "nginx-tls (server key) mounted in: $m"
  [ "$m" = nginx ] && pass "TC-15c-2 the server key volume is mounted only in nginx; no CA or approval tool can read or send it" || fail "TC-15c-2 mounted in: $m"
  cert="$(on tester 'curl -s http://ca.dhrubotara.test/certs/issuing-ca.pem | head -n1')"
  [ "$cert" = "-----BEGIN CERTIFICATE-----" ] && pass "TC-15c-3 certificates are PUBLIC (served at ca.dhrubotara.test): 'sending the certificate files' gives an attacker nothing; the key is what matters" || fail "TC-15c-3" ;;

positive)
  cn="$(req .op.cn)"; ev="$(ca "jq -c --arg id \"\$ID\" 'select(.action==\"issue\" and .result==\"ok\" and .request==\$id)' /ca/issuing/log/ca-events.jsonl")"
  echo "$ev"
  [ -n "$ev" ] && [ "$(hjq -r .approved_by <<<"$ev" | wc -w)" = 2 ] && ca "test -e /ca/issuing/approvals-used/\$ID" >/dev/null \
    && pass "APR-L2 legitimate request ($cn) with two approvals ($(hjq -r .approved_by <<<"$ev")): issued, logged with request id, approval used up" || fail "APR-L2"
  out="$(docker compose exec -T issuing-ca bash /pki/scripts/issue-cert.sh --approval "$id" 2>&1 | tr -d '\r')"
  grep -q 'ALREADY USED' <<<"$out" && pass "APR-L3 the same approval cannot be used a second time (replay refused, alert)" || fail "APR-L3: $out" ;;
esac

echo "------------------------------------------------------------"
echo "alerts (last 3):"; ca 'tail -n 3 /ca/issuing/log/alerts.jsonl 2>/dev/null' | sed 's/^/      /'
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
[ "$FAIL" -eq 0 ]
