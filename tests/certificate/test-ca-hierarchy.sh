#!/usr/bin/env bash
# =====================================================================
# TC-25: real CA hierarchy and publication point (R4, R7 groundwork). Run AFTER the ceremony
# and after scripts/pki/install-trust-anchor.sh. Public material only.
#
#   HIE-01  root certificate: self-signed, CA, P-384, ecdsa-with-SHA384, keyCertSign+cRLSign, 1826 days
#   HIE-02  issuing CA: chains to root, pathlen:0, critical name constraints, CDP + AIA, P-384, 730 days
#   HIE-03  root CRL and issuing CRL verify and are current (nextUpdate in the future)
#   HIE-04  tester downloads certs + CRLs from http://ca.dhrubotara.test/; bytes match the CA volume
#   HIE-05  branch-01, branch-02, tester trust anchors match the published root
#   HIE-06  issuing-CA event log is valid JSON Lines and records install + CRL publication
#
# Usage (Git Bash, project root):  bash tests/certificate/test-ca-hierarchy.sh
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/TC-25-ca-hierarchy-${TS}.log"
exec > >(tee "$OUT") 2>&1

PASS=0; FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
ica() { docker compose exec -T issuing-ca sh -c "$*"; }
PUB=/ca/public

echo "TC-25 CA hierarchy  run=${TS} (UTC)"
echo "------------------------------------------------------------"
ica "openssl x509 -in $PUB/certs/root-ca.pem -noout -subject -fingerprint -sha256 -enddate; openssl x509 -in $PUB/certs/issuing-ca.pem -noout -subject -fingerprint -sha256 -enddate" | sed 's/^/      /'

days_of='a=$(date -d "$(openssl x509 -in $1 -noout -startdate | cut -d= -f2)" +%s); b=$(date -d "$(openssl x509 -in $1 -noout -enddate | cut -d= -f2)" +%s); echo $(( (b-a)/86400 ))'

# HIE-01
r="$(ica "t=\$(openssl x509 -in $PUB/certs/root-ca.pem -noout -text)
  openssl verify -CAfile $PUB/certs/root-ca.pem $PUB/certs/root-ca.pem >/dev/null 2>&1 && echo selfsigned
  echo \"\$t\" | grep -q 'CA:TRUE' && echo ca
  echo \"\$t\" | grep -q secp384r1 && echo p384
  echo \"\$t\" | grep -q ecdsa-with-SHA384 && echo sha384
  echo \"\$t\" | grep -q 'Certificate Sign, CRL Sign' && echo ku
  set -- $PUB/certs/root-ca.pem; $days_of" | tr '\n' ' ')"
[ "$r" = "selfsigned ca p384 sha384 ku 1826 " ] && pass "HIE-01 root: $r" || fail "HIE-01 root: '$r'"

# HIE-02
r="$(ica "t=\$(openssl x509 -in $PUB/certs/issuing-ca.pem -noout -text)
  openssl verify -CAfile $PUB/certs/root-ca.pem $PUB/certs/issuing-ca.pem >/dev/null 2>&1 && echo chains
  echo \"\$t\" | grep -q 'CA:TRUE, pathlen:0' && echo pathlen0
  echo \"\$t\" | grep -q 'Name Constraints: critical' && echo nc
  echo \"\$t\" | grep -q 'ca.dhrubotara.test/crl/root-ca.crl' && echo cdp
  echo \"\$t\" | grep -q 'ca.dhrubotara.test/certs/root-ca.crt' && echo aia
  echo \"\$t\" | grep -q secp384r1 && echo p384
  set -- $PUB/certs/issuing-ca.pem; $days_of" | tr '\n' ' ')"
[ "$r" = "chains pathlen0 nc cdp aia p384 730 " ] && pass "HIE-02 issuing CA: $r" || fail "HIE-02 issuing CA: '$r'"

# HIE-03
r="$(ica "now=\$(date +%s)
  for c in root-ca issuing-ca; do
    f=$PUB/crl/\$c.crl.pem
    v=\$(openssl crl -in \$f -CAfile $PUB/certs/ca-chain.pem -noout 2>&1 | grep -c 'verify OK')
    n=\$(date -d \"\$(openssl crl -in \$f -noout -nextupdate | cut -d= -f2)\" +%s)
    [ \"\$v\" = 1 ] && [ \"\$n\" -gt \"\$now\" ] && echo \"\$c:ok(\$(( (n-now)/3600 ))h)\" || echo \"\$c:BAD\"
  done" | tr '\n' ' ')"
grep -q BAD <<<"$r" || [ -z "$r" ] && fail "HIE-03 CRLs: '$r'" || pass "HIE-03 CRLs verify and are current, hours left: $r"

# HIE-04
bad=""
for p in certs/root-ca.crt certs/issuing-ca.crt certs/ca-chain.pem crl/root-ca.crl crl/issuing-ca.crl; do
  a="$(ica "sha256sum $PUB/$p | cut -d' ' -f1")"
  b="$(docker compose exec -T tester sh -c "curl -fsS --max-time 5 http://ca.dhrubotara.test/$p | sha256sum | cut -d' ' -f1")"
  [ -n "$a" ] && [ "$a" = "$b" ] || bad+="$p "
done
[ -z "$bad" ] && pass "HIE-04 tester fetched 5 objects from http://ca.dhrubotara.test/; all match the CA volume" || fail "HIE-04 mismatch: $bad"

# HIE-05
want="$(ica "openssl x509 -in $PUB/certs/root-ca.pem -noout -fingerprint -sha256")"
bad=""
for pair in branch-01:/branch branch-02:/branch tester:/tester; do
  got="$(docker compose exec -T "${pair%%:*}" sh -c "openssl x509 -in ${pair#*:}/trust/root-ca.pem -noout -fingerprint -sha256 2>/dev/null")"
  [ "$got" = "$want" ] || bad+="${pair%%:*} "
done
[ -z "$bad" ] && pass "HIE-05 trust anchor on branch-01, branch-02, tester == published root" || fail "HIE-05 missing/mismatched trust anchor: $bad"

# HIE-06
r="$(ica "jq -e . /ca/issuing/log/ca-events.jsonl >/dev/null && jq -r .action /ca/issuing/log/ca-events.jsonl | sort -u | tr '\n' ' '")"
grep -q issuing_ca_installed <<<"$r" && grep -q crl_published <<<"$r" \
  && pass "HIE-06 event log valid; actions recorded: $r" || fail "HIE-06 event log: '$r'"

echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
[ "$FAIL" -eq 0 ]
