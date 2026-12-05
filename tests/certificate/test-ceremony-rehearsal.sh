#!/usr/bin/env bash
# =====================================================================
# Ceremony rehearsal (Phase 2, BEFORE the real key ceremony)
#
# Runs the REAL ceremony scripts (pki/scripts/*.sh) end to end, in the real order,
# so that a script bug is found here and not halfway through the students' ceremony.
#
# How it avoids passphrases entirely: a shim placed first on PATH removes the
# `-aes-256-cbc` flag from `openssl genpkey`, so the THROWAWAY rehearsal keys are created
# unencrypted and OpenSSL never asks for a passphrase. Nobody types or chooses one.
# Everything else (prompts, fingerprint confirmation, y/n signing questions) is real,
# driven through a pseudo-terminal (`script`).
#
# Safety: disposable container, --network none, read-only root filesystem, NO Docker
# volumes; all CA material lives on a tmpfs and disappears when the container exits.
#
#   REH-01..12  ceremony steps and refusal paths
#   REH-13..15  Phase 5: revoke-cert.sh, gen-crl.sh --test-valid-minutes, check-expiry.sh
#
# Usage (Git Bash, project root):  bash tests/certificate/test-ceremony-rehearsal.sh
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

HOSTDIR="$(pwd -W 2>/dev/null || pwd)"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/REH-ceremony-rehearsal-${TS}.log"

docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --tmpfs /ca:rw,mode=700 --tmpfs /tmp:rw,exec \
  --mount "type=bind,source=${HOSTDIR}/pki/profiles,target=/pki/profiles,readonly" \
  --mount "type=bind,source=${HOSTDIR}/pki/scripts,target=/pki/scripts,readonly" \
  dhrubotara-lab/pki-tools:local bash -s <<'INNER' > "$OUT" 2>&1
set -uo pipefail
PASS=0; FAIL=0
pass() { echo "RESULT PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "RESULT FAIL  $1"; FAIL=$((FAIL+1)); }
echo "Ceremony rehearsal  $(date -u +%Y-%m-%dT%H:%M:%SZ)  $(openssl version)  net: $(ls /sys/class/net | tr '\n' ' ')"

# --- rehearsal-only shim: no key encryption, therefore no passphrase prompts --------
mkdir -p /tmp/shim /tmp/w
cat > /tmp/shim/openssl <<'S'
#!/bin/bash
a=(); for x in "$@"; do [ "$x" = "-aes-256-cbc" ] || a+=("$x"); done
exec /usr/bin/openssl "${a[@]}"
S
chmod 755 /tmp/shim/openssl
export PATH="/tmp/shim:$PATH" CA_OPERATOR="rehearsal"

# step <name> <typed input> <script and args...>  -> runs it on a pseudo-terminal
step() { local n="$1" in="$2"; shift 2
  echo; echo "######## $n: $*"
  printf '%b' "$in" | script -qefc "$*" /dev/null; }
fp8() { printf '%s' "$1" | tr -d ':' | tr 'a-f' 'A-F' | tail -c 8; }
pubfp() { openssl req -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1; }
S=/pki/scripts

# REH-01 root init
step REH-01 'yes\n' bash $S/root-init.sh   # lowercase on purpose: confirm_yes is case-insensitive
[ -s /ca/root/certs/root-ca.cert.pem ] && [ -s /ca/transfer/from-root/root-ca.cert.pem ] && [ -s /ca/transfer/from-root/root-ca.crl.pem ] \
  && [ "$(stat -c %a /ca/root/private)" = 700 ] && [ "$(stat -c %a /ca/root/private/root-ca.key.pem)" = 400 ] \
  && pass "REH-01 root-init: root cert + CRL created, private/ 700, key 400, public copies in transfer" || fail "REH-01 root-init"

# REH-02 root-init refuses to overwrite
step REH-02 'YES\n' bash $S/root-init.sh && fail "REH-02 root-init ran twice" || pass "REH-02 root-init refuses to overwrite an existing root"

# REH-02b resume: key exists but the certificate step never completed (e.g. mistyped passphrase)
keyhash="$(sha256sum /ca/root/private/root-ca.key.pem | cut -d' ' -f1)"
rm -f /ca/root/certs/root-ca.cert.pem
step REH-02b 'yes\n' bash $S/root-init.sh
[ -s /ca/root/certs/root-ca.cert.pem ] && [ "$(sha256sum /ca/root/private/root-ca.key.pem | cut -d' ' -f1)" = "$keyhash" ] \
  && cmp -s /ca/root/certs/root-ca.cert.pem /ca/transfer/from-root/root-ca.cert.pem \
  && pass "REH-02b root-init resumes after an interrupted run: same key kept, certificate created" || fail "REH-02b resume"

# REH-03 issuing init
step REH-03 'YES\n' bash $S/issuing-init.sh
[ -s /ca/transfer/to-root/issuing-ca.csr.pem ] && [ "$(stat -c %a /ca/issuing/private/issuing-ca.key.pem)" = 400 ] \
  && pass "REH-03 issuing-init: key 400, CSR in transfer" || fail "REH-03 issuing-init"

# REH-04 root refuses to sign when the typed fingerprint is wrong
step REH-04 '00000000\n' bash $S/root-sign-issuing.sh && fail "REH-04 signed despite wrong fingerprint" \
  || { [ ! -e /ca/root/certs/issuing-ca.cert.pem ] && pass "REH-04 wrong CSR fingerprint typed: root refuses, nothing signed" || fail "REH-04 cert exists"; }

# REH-05 root signs with the correct fingerprint
step REH-05 "$(fp8 "$(pubfp /ca/transfer/to-root/issuing-ca.csr.pem)")\ny\ny\n" bash $S/root-sign-issuing.sh
[ -s /ca/transfer/from-root/issuing-ca.cert.pem ] && pass "REH-05 root-sign-issuing: issuing-CA cert signed and placed in transfer" || fail "REH-05 root-sign-issuing"

# REH-06 install refuses a wrong root fingerprint
step REH-06 '00000000\n' bash $S/issuing-install.sh && fail "REH-06 installed despite wrong root fingerprint" \
  || { [ ! -e /ca/issuing/certs/issuing-ca.cert.pem ] && pass "REH-06 wrong ROOT fingerprint typed: install refused" || fail "REH-06 installed"; }

# REH-07 install with the correct root fingerprint
rootfp="$(openssl x509 -in /ca/transfer/from-root/root-ca.cert.pem -noout -fingerprint -sha256 | cut -d= -f2)"
step REH-07 "$(fp8 "$rootfp")\n" bash $S/issuing-install.sh
[ -s /ca/public/certs/root-ca.crt ] && [ -s /ca/public/certs/ca-chain.pem ] && [ -s /ca/public/crl/root-ca.crl ] \
  && pass "REH-07 issuing-install: chain installed and published" || fail "REH-07 issuing-install"

# REH-08 first issuing CRL
step REH-08 '' bash $S/gen-crl.sh
[ -s /ca/public/crl/issuing-ca.crl ] && [ "$(grep -c 'BEGIN X509 CRL' /ca/public/crl/crl-bundle.pem)" = 2 ] \
  && pass "REH-08 gen-crl: issuing CRL published; bundle has root + issuing CRL" || fail "REH-08 gen-crl"

# Phase 7: from here on every issue/revoke goes through the approval gate (D-09). Two THROWAWAY approver keys
# (unencrypted, rehearsal only) are registered, and approve2 makes a request and signs it with both.
# The approval workflow itself is tested in tests/ai-social-engineering/test-approvals-rehearsal.sh.
mkdir -p /ca/approvals/keys /ca/approvals/signatures /tmp/apr
for r in IT-OFFICER-1 IT-OFFICER-2; do
  /usr/bin/openssl genpkey -algorithm ed25519 -out /tmp/apr/$r.key
  /usr/bin/openssl pkey -in /tmp/apr/$r.key -pubout -out /ca/approvals/keys/$r.pub.pem; done
a8() { /usr/bin/openssl pkey -pubin -in /ca/approvals/keys/$1.pub.pem -outform DER | sha256sum | cut -c57-64; }
step REH-APR "$(a8 IT-OFFICER-1)\n$(a8 IT-OFFICER-2)\n" bash $S/register-approver.sh --add IT-OFFICER-1 --add IT-OFFICER-2
approve2() {   # approve2 <name> <request-approval.sh args...>  -> sets APPROVAL (empty if the request was refused)
  local n="$1" out; shift
  out="$(step "$n-request" '' bash $S/request-approval.sh "$@" --requested-by rehearsal --channel in-person --why rehearsal)"
  echo "$out"; APPROVAL="$(grep -o 'REQ-[0-9]\{8\}T[0-9]\{6\}Z-[0-9a-f]\{6\}' <<<"$out" | tail -n1)"
  [ -n "$APPROVAL" ] || return 0
  for r in IT-OFFICER-1 IT-OFFICER-2; do
    /usr/bin/openssl pkeyutl -sign -inkey /tmp/apr/$r.key -rawin -in /ca/approvals/requests/$APPROVAL.json \
      -out /ca/approvals/signatures/$APPROVAL.$r.sig; done; }

# REH-09 issue a server and a branch certificate (keys made in a "requester" dir, like nginx/branch would)
cd /tmp/w
/usr/bin/openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out srv.key 2>/dev/null
/usr/bin/openssl req -new -key srv.key -subj "/CN=x" -out /ca/issuing/requests/portal.csr.pem
/usr/bin/openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out br.key 2>/dev/null
/usr/bin/openssl req -new -key br.key -subj "/CN=x" -out /ca/issuing/requests/br-01.csr.pem
approve2 REH-09a issue --profile server --csr /ca/issuing/requests/portal.csr.pem \
  --cn portal.dhrubotara.test --san portal.dhrubotara.test --san doctor.dhrubotara.test
step REH-09a 'y\ny\n' bash $S/issue-cert.sh --approval "$APPROVAL"
approve2 REH-09b issue --profile branch-client --csr /ca/issuing/requests/br-01.csr.pem --cn BR-01
step REH-09b 'y\ny\n' bash $S/issue-cert.sh --approval "$APPROVAL"
chain=/ca/issuing/certs/ca-chain.pem
/usr/bin/openssl verify -CAfile $chain -purpose sslserver -verify_hostname doctor.dhrubotara.test /ca/issuing/issued/portal.dhrubotara.test.cert.pem >/dev/null 2>&1 \
  && /usr/bin/openssl verify -CAfile $chain -purpose sslclient /ca/issuing/issued/BR-01.cert.pem >/dev/null 2>&1 \
  && pass "REH-09 issue-cert: server (portal+doctor) and BR-01 client issued and verify" || fail "REH-09 issue-cert"

# REH-09c --test-expired: allowed only for reserved test identities BR-90..BR-99; result is expired
/usr/bin/openssl req -new -key br.key -subj "/CN=x" -out /ca/issuing/requests/br-90.csr.pem
approve2 REH-09c issue --profile branch-client --csr /ca/issuing/requests/br-90.csr.pem --cn BR-90 --test-expired
step REH-09c 'y\ny\n' bash $S/issue-cert.sh --approval "$APPROVAL"
e90="$(/usr/bin/openssl verify -CAfile $chain -purpose sslclient /ca/issuing/issued/BR-90.cert.pem 2>&1)"
grep -q 'certificate has expired' <<<"$e90" \
  && /usr/bin/openssl verify -no_check_time -CAfile $chain -purpose sslclient /ca/issuing/issued/BR-90.cert.pem >/dev/null 2>&1 \
  && jq -e 'select(.action=="issue" and .result=="ok" and .cn=="BR-90" and .test_expired=="yes")' /ca/issuing/log/ca-events.jsonl >/dev/null \
  && pass "REH-09c --test-expired BR-90: issued already expired, valid in every other respect, logged test_expired=yes" || fail "REH-09c test-expired: $e90"
approve2 REH-09d issue --profile branch-client --csr /ca/issuing/requests/br-01.csr.pem --cn BR-02 --test-expired
step REH-09d 'y\ny\n' bash $S/issue-cert.sh --approval "$APPROVAL" \
  && fail "REH-09d --test-expired accepted for a real branch id" \
  || { [ ! -e /ca/issuing/issued/BR-02.cert.pem ] && pass "REH-09d --test-expired refused for real branch id BR-02 (even when approved); nothing issued" || fail "REH-09d BR-02 issued"; }

# REH-10 out-of-policy request: refused when it is requested (never reaches approvers or the CA key), logged
approve2 REH-10 issue --profile server --csr /ca/issuing/requests/portal.csr.pem --cn wrong.dhrubotara.test --san wrong.dhrubotara.test
[ -z "$APPROVAL" ] && [ ! -e /ca/issuing/issued/wrong.dhrubotara.test.cert.pem ] \
  && jq -e 'select(.action=="approval_request" and .result=="refused" and .cn=="wrong.dhrubotara.test")' /ca/issuing/log/ca-events.jsonl >/dev/null \
  && pass "REH-10 out-of-policy SAN refused at request time (before approval and signing); refusal logged" || fail "REH-10"

# REH-11 root CRL ceremony + import on publish
before="$(/usr/bin/openssl crl -in /ca/public/crl/root-ca.crl.pem -noout -crlnumber)"
step REH-11a '' bash $S/root-gen-crl.sh
step REH-11b '' bash $S/publish.sh
after="$(/usr/bin/openssl crl -in /ca/public/crl/root-ca.crl.pem -noout -crlnumber)"
[ "$before" != "$after" ] && pass "REH-11 new root CRL carried by transfer volume and published ($before -> $after)" || fail "REH-11 root CRL not imported"

# ---------------- Phase 5: revocation, short test CRL, expiry checker ----------------
# REH-13 revoke-cert.sh: operator does not type YES -> nothing revoked
br01="$(/usr/bin/openssl x509 -in /ca/issuing/issued/BR-01.cert.pem -noout -serial | cut -d= -f2)"
approve2 REH-13 revoke --cn BR-01 --reason keyCompromise
step REH-13a 'no\n' bash $S/revoke-cert.sh --approval "$APPROVAL"
[ "$(awk -F'\t' -v s="$br01" '$4==s {print $1}' /ca/issuing/index.txt)" = V ] \
  && pass "REH-13a revoke without YES: nothing revoked (BR-01 still V)" || fail "REH-13a revoked without confirmation"
# REH-13b revoke BR-01 by name: DB shows R with the reason, new CRL lists it, published bundle carries it
crlbefore="$(/usr/bin/openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout -crlnumber)"
step REH-13b 'YES\n' bash $S/revoke-cert.sh --approval "$APPROVAL"   # same approval: 13a used nothing
crltext="$(/usr/bin/openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout -text)"
[ "$(awk -F'\t' -v s="$br01" '$4==s {print $1}' /ca/issuing/index.txt)" = R ] \
  && grep -q "Serial Number: $br01" <<<"$crltext" && grep -q 'Key Compromise' <<<"$crltext" \
  && [ "$crlbefore" != "$(/usr/bin/openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout -crlnumber)" ] \
  && awk '/BEGIN X509 CRL/{n++} n==2' /ca/public/crl/crl-bundle.pem | cmp -s - /ca/public/crl/issuing-ca.crl.pem \
  && jq -e "select(.action==\"revoke\" and .result==\"ok\" and .serial==\"$br01\" and .reason==\"keyCompromise\")" /ca/issuing/log/ca-events.jsonl >/dev/null \
  && pass "REH-13b revoke BR-01 (keyCompromise): DB=R, new CRL lists serial with reason, bundle published, logged" \
  || fail "REH-13b revoke"
# REH-13c verifying BR-01 against chain + CRLs now fails with 'certificate revoked'
v="$(/usr/bin/openssl verify -crl_check_all -CAfile /ca/public/certs/ca-chain.pem -CRLfile /ca/public/crl/crl-bundle.pem -purpose sslclient /ca/issuing/issued/BR-01.cert.pem 2>&1)"
grep -q 'certificate revoked' <<<"$v" && pass "REH-13c OpenSSL CRL check on revoked BR-01: 'certificate revoked'" || fail "REH-13c: $v"
# REH-13d refusals: revoke again, unknown serial, CA certificate cannot be revoked here; refusals logged
approve2 REH-13d1 revoke --serial "$br01" --reason superseded
step REH-13d1 'YES\n' bash $S/revoke-cert.sh --approval "$APPROVAL" && r1=bad || r1=ok
approve2 REH-13d2 revoke --serial 00DEADBEEF --reason superseded
step REH-13d2 'YES\n' bash $S/revoke-cert.sh --approval "$APPROVAL" && r2=bad || r2=ok
approve2 REH-13d3 revoke --cn BR-01 --reason badReason
step REH-13d3 'YES\n' bash $S/revoke-cert.sh --approval "$APPROVAL" && r3=bad || r3=ok
[ "$r1$r2$r3" = okokok ] && [ "$(jq -r 'select(.action=="revoke" and .result=="refused") | .reason' /ca/issuing/log/ca-events.jsonl | wc -l)" -ge 2 ] \
  && pass "REH-13d refused: already revoked, not issued by this CA, invalid reason; refusals logged" || fail "REH-13d r1=$r1 r2=$r2 r3=$r3"

# REH-14 gen-crl.sh --test-valid-minutes: refused outside 2..30, otherwise a CRL that is stale in N minutes
step REH-14a 'YES\n' bash $S/gen-crl.sh --test-valid-minutes 600 && t1=bad || t1=ok
step REH-14b 'YES\n' bash $S/gen-crl.sh --test-valid-minutes 2
nu="$(date -u -d "$(/usr/bin/openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout -nextupdate | cut -d= -f2)" +%s)"
lu="$(date -u -d "$(/usr/bin/openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout -lastupdate | cut -d= -f2)" +%s)"
[ "$t1" = ok ] && [ $((nu - lu)) -eq 120 ] \
  && jq -e 'select(.action=="crl_published" and .test_short_crl=="yes")' /ca/issuing/log/ca-events.jsonl >/dev/null \
  && pass "REH-14 short test CRL: 600 min refused; 2 min CRL has nextUpdate-lastUpdate=$((nu - lu))s; logged test_short_crl=yes" \
  || fail "REH-14 short CRL t1=$t1 span=$((nu - lu))"

# REH-15 check-expiry.sh: short-lived BR-91 -> WARN; expired BR-90 -> TEST; CRL < 1 h -> WARN; exit 1; JSON logged
/usr/bin/openssl req -new -key br.key -subj "/CN=x" -out /ca/issuing/requests/br-91.csr.pem
approve2 REH-15a issue --profile branch-client --csr /ca/issuing/requests/br-91.csr.pem --cn BR-91 --days 3
step REH-15a 'y\ny\n' bash $S/issue-cert.sh --approval "$APPROVAL"
out="$(bash $S/check-expiry.sh)"; rc=$?
echo "$out"
grep -qE '^WARN +leaf +BR-91 ' <<<"$out" && grep -qE '^TEST +leaf +BR-90 ' <<<"$out" && grep -qE '^WARN +crl +issuing CRL ' <<<"$out" \
  && grep -qE '^OK +leaf +portal\.dhrubotara\.test ' <<<"$out" && ! grep -qE '^[A-Z]+ +leaf +BR-01 ' <<<"$out" && [ "$rc" = 1 ] \
  && jq -e 'select(.event=="expiry.check" and .level=="WARN" and .name=="BR-91")' /ca/issuing/log/expiry-monitor.jsonl >/dev/null \
  && pass "REH-15 check-expiry: BR-91 (3 d) WARN, BR-90 TEST, short CRL WARN, portal OK, revoked BR-01 skipped, exit 1, logged" \
  || fail "REH-15 check-expiry rc=$rc"
# REH-15b once the 2-minute CRL is past nextUpdate the checker reports STALE and exits 2
sleep $(( nu - $(date -u +%s) + 2 ))
out="$(bash $S/check-expiry.sh --quiet)"; rc=$?
echo "$out"
grep -qE '^STALE +crl +issuing CRL ' <<<"$out" && [ "$rc" = 2 ] \
  && pass "REH-15b stale issuing CRL reported STALE, exit 2" || fail "REH-15b rc=$rc"

# REH-12 hygiene: no private key in transfer/public, permissions, event log
echo; echo "######## REH-12 hygiene"
leaks="$(grep -rlE -- '-----BEGIN ([A-Z]+ )*PRIVATE KEY-----' /ca/transfer /ca/public 2>/dev/null || true)"
badperm="$(find /ca/public -type f ! -perm 644; find /ca/public -type d ! -perm 755)"
jq -e . /ca/issuing/log/ca-events.jsonl >/dev/null 2>&1; logok=$?
echo "event log actions: $(jq -r '.action+":"+.result' /ca/issuing/log/ca-events.jsonl | tr '\n' ' ')"
[ -z "$leaks" ] && [ -z "$badperm" ] && [ $logok -eq 0 ] \
  && pass "REH-12 no private key in transfer/public; public files 644/dirs 755; event log is valid JSON Lines" \
  || fail "REH-12 hygiene leaks='$leaks' badperm='$badperm' logok=$logok"

echo; echo "SUMMARY  pass=$PASS  fail=$FAIL"
[ "$FAIL" -eq 0 ]
INNER
rc=$?
grep -E '^(RESULT|SUMMARY|event log)' "$OUT" | sed 's/^RESULT //'
echo "full transcript: $OUT"
exit "$rc"
