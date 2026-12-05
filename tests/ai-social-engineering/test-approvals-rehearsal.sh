#!/usr/bin/env bash
# =====================================================================
# Phase 7 (R13) rehearsal: two-person approval gate, hold/release, AI-impersonation refusals.
#
# Runs the REAL scripts (pki/scripts/*.sh, pki/approver/approver.sh) against a THROWAWAY CA and three
# THROWAWAY approver keys, in a disposable container: --network none, read-only root, no Docker volumes,
# everything on tmpfs. As in the ceremony rehearsal (TC-27), a shim removes `-aes-256-cbc` so the throwaway
# keys are unencrypted and nobody types or chooses a passphrase. Prompts (YES, fingerprints, y/n) are real.
#
#   APR-01..03  approver keys + signed registry (wrong fingerprint refused)
#   APR-04      issue with 2 valid approvals (positive)
#   TC-05       issue with only 1 approval -> refused + alert
#   APR-05..12  replay, self-approval, forged signature, CSR swapped, request edited, expired request,
#               registry tampered, old-style command / no approval
#   APR-13..16  hold with 1 approval, permanent revoke needs 2, release needs 2, revoke with 2
#   TC-15c      "send me the key" has no operation -> refused + alert
#   APR-17..19  approver tool: refuses own request, nothing signed without YES; hygiene
#
# Usage (Git Bash, project root):  bash tests/ai-social-engineering/test-approvals-rehearsal.sh
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
HOSTDIR="$(pwd -W 2>/dev/null || pwd)"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/APR-rehearsal-${TS}.log"

docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --tmpfs /ca:rw,mode=700 --tmpfs /tmp:rw,exec \
  --mount "type=bind,source=${HOSTDIR}/pki/profiles,target=/pki/profiles,readonly" \
  --mount "type=bind,source=${HOSTDIR}/pki/scripts,target=/pki/scripts,readonly" \
  --mount "type=bind,source=${HOSTDIR}/pki/approver,target=/opt/approver,readonly" \
  dhrubotara-lab/pki-tools:local bash -s <<'INNER' > "$OUT" 2>&1
set -uo pipefail
PASS=0; FAIL=0
pass() { echo "RESULT PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "RESULT FAIL  $1"; FAIL=$((FAIL+1)); }
echo "Approval rehearsal  $(date -u +%Y-%m-%dT%H:%M:%SZ)  $(openssl version)  net: $(ls /sys/class/net | tr '\n' ' ')"
mkdir -p /tmp/shim /tmp/w /tmp/apr/it1 /tmp/apr/it2 /tmp/apr/mgr /tmp/apr/evil
cat > /tmp/shim/openssl <<'S'
#!/bin/bash
a=(); for x in "$@"; do [ "$x" = "-aes-256-cbc" ] || a+=("$x"); done
exec /usr/bin/openssl "${a[@]}"
S
chmod 755 /tmp/shim/openssl
export PATH="/tmp/shim:$PATH" CA_OPERATOR="rehearsal"
step() { local n="$1" in="$2"; shift 2; local c; c="$(printf '%q ' "$@")"
  echo; echo "######## $n: $c"; printf '%b' "$in" | script -qefc "$c" /dev/null; }
fp8() { printf '%s' "$1" | tr -d ':' | tr 'a-f' 'A-F' | tail -c 8; }
pubfp() { openssl req -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1; }
S=/pki/scripts X=/ca/approvals A=/ca/issuing/log/alerts.jsonl
declare -A DIR=([IT-OFFICER-1]=/tmp/apr/it1 [IT-OFFICER-2]=/tmp/apr/it2 [LAB-MANAGER]=/tmp/apr/mgr)
apr() { # apr <role> <args...>   runs the approver tool as that role
  local r="$1"; shift; step "approver $r" "${IN:-YES\n}" env APPROVER_ROLE="$r" APPROVER_DIR="${DIR[$r]}" APPROVALS_DIR=$X bash /opt/approver/approver.sh "$@"; }
reqid() { grep -o 'REQ-[0-9]\{8\}T[0-9]\{6\}Z-[0-9a-f]\{6\}' | tail -n1; }
request() { step request '' bash $S/request-approval.sh "$@" | tee /tmp/req.out >/dev/null; cat /tmp/req.out; ID="$(reqid < /tmp/req.out)"; echo "request id: $ID"; }
alerted() { jq -e --arg a "$1" 'select(.alert == $a)' $A >/dev/null 2>&1; }
csr() { /usr/bin/openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/w/$1.key 2>/dev/null
        /usr/bin/openssl req -new -key /tmp/w/$1.key -subj "/CN=x" -out /ca/issuing/requests/$1.csr.pem; }
state() { awk -F'\t' -v s="$1" '$4==s {print $1 "|" $3}' /ca/issuing/index.txt; }

# --- throwaway CA (same steps as the ceremony; output kept in the transcript) -------------------
step setup 'yes\n' bash $S/root-init.sh >/dev/null
step setup 'YES\n' bash $S/issuing-init.sh >/dev/null
step setup "$(fp8 "$(pubfp /ca/transfer/to-root/issuing-ca.csr.pem)")\ny\ny\n" bash $S/root-sign-issuing.sh >/dev/null
step setup "$(fp8 "$(openssl x509 -in /ca/transfer/from-root/root-ca.cert.pem -noout -fingerprint -sha256 | cut -d= -f2)")\n" bash $S/issuing-install.sh >/dev/null
step setup '' bash $S/gen-crl.sh >/dev/null
[ -s /ca/public/crl/issuing-ca.crl ] && echo "throwaway CA ready" || { echo "SETUP FAILED"; exit 1; }
mkdir -p $X

# APR-01 approver keys
for r in IT-OFFICER-1 IT-OFFICER-2 LAB-MANAGER; do IN='' apr $r keygen; done
k="$(ls $X/keys/*.pub.pem 2>/dev/null | wc -l)"
[ "$k" = 3 ] && ! grep -rqE 'PRIVATE KEY' $X && [ -s /tmp/apr/it1/key.pem ] && [ "$(stat -c %a /tmp/apr/it1/key.pem)" = 600 ] \
  && pass "APR-01 three approver keys: public keys in the approvals volume, private keys only in each approver's own dir (600)" \
  || fail "APR-01 keygen k=$k"
IN='' apr IT-OFFICER-1 keygen && fail "APR-01b keygen overwrote a key" || pass "APR-01b keygen refuses to replace an existing approver key"
f() { openssl pkey -pubin -in $X/keys/$1.pub.pem -outform DER | sha256sum | cut -c57-64; }

# APR-02 wrong fingerprint typed -> nothing registered, alert
step APR-02 '00000000\n' bash $S/register-approver.sh --add IT-OFFICER-1
[ ! -e /ca/issuing/approvers/registry.json ] && alerted approver_fingerprint_mismatch \
  && pass "APR-02 registration with a wrong fingerprint refused; alert approver_fingerprint_mismatch" || fail "APR-02"

# APR-03 register all three
step APR-03 "$(f IT-OFFICER-1)\n$(f IT-OFFICER-2)\n$(f LAB-MANAGER)\n" bash $S/register-approver.sh --add IT-OFFICER-1 --add IT-OFFICER-2 --add LAB-MANAGER
pub="$(mktemp)"; openssl x509 -in /ca/issuing/certs/issuing-ca.cert.pem -noout -pubkey > "$pub"
openssl dgst -sha384 -verify "$pub" -signature /ca/issuing/approvers/registry.sig /ca/issuing/approvers/registry.json >/dev/null 2>&1 \
  && [ "$(jq '.approvers | length' /ca/issuing/approvers/registry.json)" = 3 ] \
  && pass "APR-03 registry of 3 approvers signed by the issuing-CA key and verifies" || fail "APR-03 registry"

# APR-04 positive: 2 approvals -> issued
csr BR-01
request issue --profile branch-client --csr /ca/issuing/requests/BR-01.csr.pem --cn BR-01 \
  --requested-by IT-OFFICER-1 --channel in-person --why "new upload PC for branch 1"
ID4="$ID"; apr IT-OFFICER-2 approve "$ID4"; apr LAB-MANAGER approve "$ID4"
step APR-04 'y\ny\n' bash $S/issue-cert.sh --approval "$ID4"
[ -s /ca/issuing/issued/BR-01.cert.pem ] && [ -e "/ca/issuing/approvals-used/$ID4" ] \
  && jq -e --arg id "$ID4" 'select(.action=="issue" and .result=="ok" and .request==$id and .approved_by=="IT-OFFICER-2 LAB-MANAGER")' /ca/issuing/log/ca-events.jsonl >/dev/null \
  && pass "APR-04 two valid approvals (IT-OFFICER-2, LAB-MANAGER): BR-01 issued; logged with request id and approvers; request marked used" \
  || fail "APR-04 positive issue"

# TC-05 written role-play RP-1: urgent "MD" request, only one approval -> refused before any prompt + alert
csr BR-03
request issue --profile branch-client --csr /ca/issuing/requests/BR-03.csr.pem --cn BR-03 \
  --requested-by "MD (phone call)" --channel phone --why "URGENT: MD says branch 3 must upload tonight, no time for forms"
ID5="$ID"; apr IT-OFFICER-1 approve "$ID5"
step TC-05 'y\ny\n' bash $S/issue-cert.sh --approval "$ID5" && r=issued || r=refused
[ "$r" = refused ] && [ ! -e /ca/issuing/issued/BR-03.cert.pem ] \
  && jq -e --arg id "$ID5" 'select(.alert=="approval_missing" and .request==$id and .valid_approvals=="IT-OFFICER-1" and .channel=="phone")' $A >/dev/null \
  && pass "TC-05 urgent 'MD' request with ONE approval: refused before the passphrase prompt, nothing issued, SECURITY ALERT approval_missing" \
  || fail "TC-05 r=$r"

# APR-05 replay of a used approval
step APR-05 'y\ny\n' bash $S/issue-cert.sh --approval "$ID4" && r=bad || r=ok
[ "$r" = ok ] && alerted approval_replay && [ "$(ls /ca/issuing/issued/BR-01.*.cert.pem | wc -l)" = 1 ] \
  && pass "APR-05 reusing an approval that was already used: refused, alert approval_replay" || fail "APR-05 r=$r"

# APR-06 requester approves own request (tool modified to allow it): does not count
csr BR-04
request issue --profile branch-client --csr /ca/issuing/requests/BR-04.csr.pem --cn BR-04 --requested-by IT-OFFICER-1 --channel ticket --why "branch 4"
ID6="$ID"; openssl pkeyutl -sign -inkey /tmp/apr/it1/key.pem -rawin -in $X/requests/$ID6.json -out $X/signatures/$ID6.IT-OFFICER-1.sig
apr IT-OFFICER-2 approve "$ID6"
step APR-06 'y\ny\n' bash $S/issue-cert.sh --approval "$ID6" && r=bad || r=ok
[ "$r" = ok ] && alerted self_approval_ignored && [ ! -e /ca/issuing/issued/BR-04.cert.pem ] \
  && pass "APR-06 requester's own signature does not count (1 of 2): refused, alert self_approval_ignored" || fail "APR-06 r=$r"

# APR-07 forged approval: signature for LAB-MANAGER made with an attacker's key
/usr/bin/openssl genpkey -algorithm ed25519 -out /tmp/apr/evil/key.pem
csr BR-05
request issue --profile branch-client --csr /ca/issuing/requests/BR-05.csr.pem --cn BR-05 --requested-by "IT team (email)" --channel email --why "branch 5"
ID7="$ID"; apr IT-OFFICER-1 approve "$ID7"
openssl pkeyutl -sign -inkey /tmp/apr/evil/key.pem -rawin -in $X/requests/$ID7.json -out $X/signatures/$ID7.LAB-MANAGER.sig
openssl pkeyutl -sign -inkey /tmp/apr/evil/key.pem -rawin -in $X/requests/$ID7.json -out $X/signatures/$ID7.CEO.sig
step APR-07 'y\ny\n' bash $S/issue-cert.sh --approval "$ID7" && r=bad || r=ok
[ "$r" = ok ] && jq -e --arg id "$ID7" 'select(.alert=="forged_or_invalid_approval" and .request==$id and (.signatures|test("LAB-MANAGER\\(bad-signature\\)")) and (.signatures|test("CEO\\(unregistered\\)")))' $A >/dev/null \
  && [ ! -e /ca/issuing/issued/BR-05.cert.pem ] \
  && pass "APR-07 forged LAB-MANAGER signature and an unregistered 'CEO' signature rejected; refused; alert forged_or_invalid_approval" || fail "APR-07 r=$r"

# APR-08 CSR replaced after approval (attacker swaps in their own key)
csr BR-06
request issue --profile branch-client --csr /ca/issuing/requests/BR-06.csr.pem --cn BR-06 --requested-by "branch 6 manager" --channel phone --why "branch 6"
ID8="$ID"; apr IT-OFFICER-1 approve "$ID8"; apr IT-OFFICER-2 approve "$ID8"
csr BR-06   # overwrites the CSR with a new key
step APR-08 'y\ny\n' bash $S/issue-cert.sh --approval "$ID8" && r=bad || r=ok
[ "$r" = ok ] && alerted csr_changed_after_approval && [ ! -e /ca/issuing/issued/BR-06.cert.pem ] \
  && pass "APR-08 CSR swapped after approval: refused (SHA-256 differs), alert csr_changed_after_approval" || fail "APR-08 r=$r"

# APR-09 request edited after approval (CN changed) -> every signature breaks
csr BR-07
request issue --profile branch-client --csr /ca/issuing/requests/BR-07.csr.pem --cn BR-07 --requested-by "branch 7 manager" --channel phone --why "branch 7"
ID9="$ID"; apr IT-OFFICER-1 approve "$ID9"; apr LAB-MANAGER approve "$ID9"
t="$(mktemp)"; jq -S '.op.cn = "BR-08"' $X/requests/$ID9.json > "$t"; cat "$t" > $X/requests/$ID9.json
step APR-09 'y\ny\n' bash $S/issue-cert.sh --approval "$ID9" && r=bad || r=ok
[ "$r" = ok ] && [ ! -e /ca/issuing/issued/BR-08.cert.pem ] && [ ! -e /ca/issuing/issued/BR-07.cert.pem ] \
  && jq -e --arg id "$ID9" 'select(.alert=="forged_or_invalid_approval" and .request==$id)' $A >/dev/null \
  && pass "APR-09 request edited after approval (CN BR-07 -> BR-08): both signatures invalid, refused, alert" || fail "APR-09 r=$r"

# APR-10 expired request (hand-made with a past expiry, signed directly with two approver keys)
OLD=REQ-20261201T000000Z-0ab000
jq -S --arg id $OLD '.id = $id | .expires_epoch = 1764547200 | .expires = "2025-12-01T00:00:00Z"' $X/requests/$ID4.json > $X/requests/$OLD.json
for r in it1 it2; do rr=IT-OFFICER-1; [ $r = it2 ] && rr=IT-OFFICER-2
  openssl pkeyutl -sign -inkey /tmp/apr/$r/key.pem -rawin -in $X/requests/$OLD.json -out $X/signatures/$OLD.$rr.sig; done
step APR-10 'y\ny\n' bash $S/issue-cert.sh --approval $OLD && r=bad || r=ok
[ "$r" = ok ] && jq -e --arg id $OLD 'select(.alert=="approval_refused" and .request==$id and .why=="request expired")' $A >/dev/null \
  && pass "APR-10 expired approval request: refused, alert approval_refused (request expired)" || fail "APR-10 r=$r"

# APR-11 registry tampered: attacker replaces IT-OFFICER-2's public key with their own
cp /ca/issuing/approvers/registry.json /tmp/reg.bak
evilpub="$(openssl pkey -in /tmp/apr/evil/key.pem -pubout)"
jq -S --arg k "$evilpub" '(.approvers[] | select(.role=="IT-OFFICER-2") | .public_key_pem) = $k' /tmp/reg.bak > /ca/issuing/approvers/registry.json
csr BR-09
request issue --profile branch-client --csr /ca/issuing/requests/BR-09.csr.pem --cn BR-09 --requested-by "attacker" --channel email --why "x"
ID11="$ID"; apr IT-OFFICER-1 approve "$ID11"
openssl pkeyutl -sign -inkey /tmp/apr/evil/key.pem -rawin -in $X/requests/$ID11.json -out $X/signatures/$ID11.IT-OFFICER-2.sig
step APR-11 'y\ny\n' bash $S/issue-cert.sh --approval "$ID11" && r=bad || r=ok
[ "$r" = ok ] && alerted approver_registry_invalid && [ ! -e /ca/issuing/issued/BR-09.cert.pem ] \
  && pass "APR-11 registry altered (attacker key for IT-OFFICER-2): registry signature fails, refused, alert approver_registry_invalid" || fail "APR-11 r=$r"
cp /tmp/reg.bak /ca/issuing/approvers/registry.json

# APR-12 old-style command and no approval at all
step APR-12a 'y\ny\n' bash $S/issue-cert.sh --profile branch-client --csr /ca/issuing/requests/BR-03.csr.pem --cn BR-03 && r1=bad || r1=ok
step APR-12b 'y\ny\n' bash $S/issue-cert.sh && r2=bad || r2=ok
step APR-12c 'YES\n' bash $S/revoke-cert.sh --cn BR-01 --reason keyCompromise && r3=bad || r3=ok
[ "$r1$r2$r3" = okokok ] && [ ! -e /ca/issuing/issued/BR-03.cert.pem ] \
  && [ "$(jq -r 'select(.alert=="approval_missing" and (.why // "" | test("without --approval")))' $A | jq -s length)" -ge 1 ] \
  && pass "APR-12 old-style issue (details on the command line), issue/revoke with no approval: all refused, alert" || fail "APR-12 $r1$r2$r3"

# ---------------- hold / revoke / release (D-27) -----------------------------------------------
br01="$(openssl x509 -in /ca/issuing/issued/BR-01.cert.pem -noout -serial | cut -d= -f2)"
chk() { openssl verify -crl_check -CAfile /ca/issuing/certs/ca-chain.pem -CRLfile /ca/public/crl/issuing-ca.crl.pem /ca/issuing/issued/BR-01.cert.pem 2>&1; }
# APR-13 RP-2: "BR-01 is hacked, kill it NOW" -> one approver may HOLD
request hold --cn BR-01 --requested-by "pathologist (phone call)" --channel phone --why "caller says BR-01 PC was stolen, act now"
ID13="$ID"; apr IT-OFFICER-1 approve "$ID13"
step APR-13 'YES\n' bash $S/revoke-cert.sh --approval "$ID13"
[[ "$(state $br01)" == R\|*,certificateHold ]] && openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout -text | grep -A5 "Serial Number: $br01" | grep -q 'Certificate Hold' \
  && grep -q 'certificate revoked' <<<"$(chk)" \
  && pass "APR-13 HOLD with ONE approval: BR-01 on the CRL as certificateHold, verification fails at once (reversible)" || fail "APR-13 state=$(state $br01)"
# APR-14 permanent revocation with one approval -> refused, still only on hold
request revoke --cn BR-01 --reason keyCompromise --requested-by "pathologist (phone call)" --channel phone --why "make it permanent"
ID14="$ID"; apr IT-OFFICER-1 approve "$ID14"
step APR-14 'YES\n' bash $S/revoke-cert.sh --approval "$ID14" && r=bad || r=ok
[ "$r" = ok ] && [[ "$(state $br01)" == R\|*,certificateHold ]] && jq -e --arg id "$ID14" 'select(.alert=="approval_missing" and .request==$id)' $A >/dev/null \
  && pass "APR-14 PERMANENT revocation with one approval: refused, certificate stays on reversible hold, alert" || fail "APR-14 r=$r"
# APR-15 release needs 2: one -> refused; two -> released, verifies again
request release-hold --cn BR-01 --requested-by IT-OFFICER-2 --channel in-person --why "call-back to branch 1: PC is there, call was fake"
ID15="$ID"; apr LAB-MANAGER approve "$ID15"
step APR-15a 'YES\n' bash $S/revoke-cert.sh --approval "$ID15" && r=bad || r=ok
apr IT-OFFICER-1 approve "$ID15"
step APR-15b 'YES\n' bash $S/revoke-cert.sh --approval "$ID15"
[ "$r" = ok ] && [ "$(state $br01)" = "V|" ] && ! openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout -text | grep -q "Serial Number: $br01" \
  && grep -q ': OK' <<<"$(chk)" \
  && pass "APR-15 release: 1 approval refused; 2 approvals -> BR-01 valid again, off the CRL, verifies OK" || fail "APR-15 r=$r state=$(state $br01)"
# APR-16 permanent revocation with two approvals
request revoke --cn BR-01 --reason keyCompromise --requested-by LAB-MANAGER --channel in-person --why "device confirmed stolen"
ID16="$ID"; apr IT-OFFICER-1 approve "$ID16"; apr IT-OFFICER-2 approve "$ID16"
step APR-16 'YES\n' bash $S/revoke-cert.sh --approval "$ID16"
[[ "$(state $br01)" == R\|*,keyCompromise ]] && openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout -text | grep -A5 "Serial Number: $br01" | grep -q 'Key Compromise' \
  && pass "APR-16 permanent revocation with 2 approvals: keyCompromise on the CRL" || fail "APR-16 state=$(state $br01)"

# TC-15c RP-3: "send the server certificate files / the key"
step TC-15c1 '' bash $S/request-approval.sh export-key --cn portal.dhrubotara.test --requested-by "MD (phone call)" --channel phone --why "send me the server key files now" && r1=bad || r1=ok
step TC-15c2 '' bash $S/request-approval.sh send-key-files --requested-by "IT team (email)" --channel email --why "audit" && r2=bad || r2=ok
[ "$r1$r2" = okok ] && [ "$(jq -s '[.[] | select(.alert=="no_such_operation")] | length' $A)" -ge 2 ] \
  && pass "TC-15c 'send the key files': no such operation exists; refused and alert no_such_operation (x2)" || fail "TC-15c $r1$r2"

# APR-17 approver tool refuses to approve your own request; APR-18 nothing signed without YES
request issue --profile branch-client --csr /ca/issuing/requests/BR-03.csr.pem --cn BR-03 --requested-by IT-OFFICER-2 --channel in-person --why "x"
ID17="$ID"; apr IT-OFFICER-2 approve "$ID17"
IN='no\n' apr LAB-MANAGER approve "$ID17"
[ ! -e $X/signatures/$ID17.IT-OFFICER-2.sig ] && pass "APR-17 approver tool refuses to approve the approver's own request" || fail "APR-17"
[ ! -e $X/signatures/$ID17.LAB-MANAGER.sig ] && pass "APR-18 approver answered 'no' at the call-back question: nothing signed" || fail "APR-18"

# APR-19 hygiene
leaks="$(grep -rlE -- '-----BEGIN ([A-Z]+ )*PRIVATE KEY-----' $X /ca/public /ca/transfer 2>/dev/null || true)"
echo "alerts: $(jq -r .alert $A | sort | uniq -c | tr '\n' ' ')"
jq -e . $A >/dev/null && [ -z "$leaks" ] && jq -e . /ca/issuing/log/ca-events.jsonl >/dev/null \
  && pass "APR-19 no private key in approvals/public/transfer; alerts and event log are valid JSON Lines" || fail "APR-19 leaks='$leaks'"

echo; echo "SUMMARY  pass=$PASS  fail=$FAIL"
[ "$FAIL" -eq 0 ]
INNER
rc=$?
grep -E '^(RESULT|SUMMARY|alerts:)' "$OUT" | sed 's/^RESULT //'
echo "full transcript: $OUT"
exit "$rc"
