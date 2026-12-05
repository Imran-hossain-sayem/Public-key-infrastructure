#!/usr/bin/env bash
# Runs INSIDE a disposable pki-tools container (no network, tmpfs). Throwaway CA keys live in /tmp and vanish.
# Exercises the REAL auditor (/opt/auditor/auditor.sh) against made-up certificates. See test-auditor-rehearsal.sh.
set -uo pipefail
W=/tmp/x4; rm -rf "$W"; mkdir -p "$W"/{ca,feed/certs,pub,audit}; cd "$W/ca"
PASS=0 FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
q() { "$@" >/dev/null 2>&1; }

# --- throwaway two-tier CA (P-384), like the lab's ----------------------------------------------
q openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout root.key -out root.pem -days 30 \
  -subj "/C=BD/O=Rehearsal/CN=Rehearsal Root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
q openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout iss.key -out iss.csr -subj "/C=BD/O=Rehearsal/CN=Rehearsal Issuing"
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > iss.ext
q openssl x509 -req -in iss.csr -CA root.pem -CAkey root.key -CAcreateserial -out iss.pem -days 30 -extfile iss.ext
cat iss.pem root.pem > "$W/pub/ca-chain.pem"
q openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout rogue.key -out rogue.pem -days 30 -subj "/CN=Rogue CA" \
  -addext "basicConstraints=critical,CA:TRUE"

# leaf <name> <cn> <eku> <days> [extra ext lines] [ca: iss|rogue]
leaf() {
  local name="$1" cn="$2" eku="$3" days="$4" extra="${5:-}" ca="${6:-iss}" bc="critical,CA:FALSE"
  [ "$extra" = CA_TRUE ] && { bc="critical,CA:TRUE"; extra=""; }
  q openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$name.key" -out "$name.csr" -subj "/C=BD/O=Rehearsal/CN=$cn"
  printf 'basicConstraints=%s\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n%s\n' "$bc" "$eku" "$extra" > "$name.ext"
  q openssl x509 -req -in "$name.csr" -CA "$ca.pem" -CAkey "$ca.key" -set_serial "0x$(openssl rand -hex 16 | tr a-f A-F)" -out "$name.pem" -days "$days" -extfile "$name.ext"
  local s; s="$(openssl x509 -in "$name.pem" -noout -serial | cut -d= -f2)"
  cp "$name.pem" "$W/feed/certs/$s.pem"; echo "$s"
}
event() {  # event <serial> <cn> <ts> [request] [approved_by]
  jq -cn --arg s "$1" --arg cn "$2" --arg ts "$3" --arg r "${4:-}" --arg by "${5:-}" \
    '{ts:$ts, action:"issue", result:"ok", serial:$s, cn:$cn} + (if $r=="" then {} else {request:$r, approved_by:$by} end)' >> "$W/feed/ca-events.jsonl"
}
GATE="2026-12-05T09:30:00Z"
export FEED="$W/feed" PUB="$W/pub" AUDIT="$W/audit" PROFILES=/pki/profiles GATE_SINCE="$GATE"
A=/opt/auditor/auditor.sh
alerts_for() { jq -c --arg s "$1" 'select(.serial==$s)' "$W/audit/alerts.jsonl" 2>/dev/null; }
verdict() { jq -r --arg s "$1" 'select(.serial==$s) | .verdict' "$W/audit/issuance-log.jsonl"; }

# --- legitimate certificates: no alert ------------------------------------------------------------
s1="$(leaf br05 BR-05 clientAuth 180)";           event "$s1" BR-05 2026-12-05T08:00:00Z
s2="$(leaf br06 BR-06 clientAuth 180)";           event "$s2" BR-06 2026-12-05T10:00:00Z REQ-20261205T100000Z-aaaaaa "IT-OFFICER-2 LAB-MANAGER"
s3="$(leaf web portal.dhrubotara.test serverAuth 90 'subjectAltName=DNS:portal.dhrubotara.test,DNS:doctor.dhrubotara.test')"
event "$s3" portal.dhrubotara.test 2026-12-05T10:05:00Z REQ-20261205T100500Z-bbbbbb "IT-OFFICER-1 LAB-MANAGER"
bash "$A" --once >/dev/null; rc=$?
[ "$rc" = 0 ] && [ "$(verdict "$s1")" = ok ] && [ "$(verdict "$s2")" = ok ] && [ "$(verdict "$s3")" = ok ] \
  && pass "X4-01 legitimate certificates (before the gate; after the gate with two approvers; server with allowed names): logged, no alert" \
  || fail "X4-01 rc=$rc verdicts $(verdict "$s1")/$(verdict "$s2")/$(verdict "$s3"); $(cat "$W/audit/alerts.jsonl" 2>/dev/null)"

# --- attacks / mistakes: each must raise an alert with the right reason -----------------------------
check() {  # check <id> <serial> <reason regex> <text>
  local a; a="$(alerts_for "$2")"
  if [ -n "$a" ] && grep -Eq "$3" <<<"$a" && [ "$(verdict "$2")" = ALERT ]; then pass "$1 $4"
  else fail "$1 $4: alert='$a'"; fi
}
s4="$(leaf adm admin.dhrubotara.test serverAuth 825 'subjectAltName=DNS:admin.dhrubotara.test')"
s5="$(leaf br07 BR-07 clientAuth 180)"
s6="$(leaf br08 BR-08 clientAuth 180)";           event "$s6" BR-08 2026-12-05T11:00:00Z
s7="$(leaf br09 BR-09 clientAuth 180 CA_TRUE)"; event "$s7" BR-09 2026-12-05T08:10:00Z
s8="$(leaf rg  BR-10 clientAuth 180 '' rogue)";   event "$s8" BR-10 2026-12-05T08:20:00Z
s9="$(leaf br11 BR-11 clientAuth 180)";           event "$s9" BR-11 2026-12-05T11:10:00Z REQ-20261205T111000Z-cccccc "IT-OFFICER-1"
s10="$(leaf multi BR-12 'clientAuth,serverAuth' 180)"; event "$s10" BR-12 2026-12-05T08:30:00Z
out="$(bash "$A" --once)"; rc=$?
echo "$out" | grep 'ISSUANCE ALERT' | sed 's/^/      /'
[ "$rc" = 1 ] && pass "X4-02 auditor exits 1 and prints '!!! ISSUANCE ALERT' when it finds violations" || fail "X4-02 rc=$rc"
check X4-03 "$s4" "not in allowed-server-names.*825 days exceeds|825 days exceeds|allowed-server-names" \
  "insider signs admin.dhrubotara.test (not on the allow-list, 825 days, no approval): ALERT"
grep -q 'validity 825 days exceeds the server maximum of 90' <<<"$(alerts_for "$s4")" && grep -q 'no issue event' <<<"$(alerts_for "$s4")" \
  && pass "X4-04 the same alert lists ALL reasons: validity > 90 days and no issue event / approval" || fail "X4-04 reasons: $(alerts_for "$s4")"
check X4-05 "$s5" "no issue event in the CA log" "policy-compliant BR-07 signed with raw openssl (bypassing issue-cert.sh): ALERT, no approval"
check X4-06 "$s6" "after the approval gate .* without an approval request" "BR-08 issued after the gate without a request: ALERT"
check X4-07 "$s7" "CA:FALSE" "leaf certificate with CA:TRUE: ALERT"
check X4-08 "$s8" "not signed by the lab issuing CA chain" "certificate from a rogue CA: ALERT"
check X4-09 "$s9" "fewer than two approvers" "issue event with only one approver: ALERT"
check X4-10 "$s10" "not exactly one known profile purpose" "two extended key usages (client + server): ALERT"

n="$(wc -l < "$W/audit/alerts.jsonl")"; bash "$A" --once >/dev/null; rc=$?
[ "$rc" = 0 ] && [ "$(wc -l < "$W/audit/alerts.jsonl")" = "$n" ] && [ "$(wc -l < "$W/audit/issuance-log.jsonl")" = 10 ] \
  && pass "X4-11 a second pass adds nothing: each certificate is logged once, alerts are not repeated" || fail "X4-11 rc=$rc"
v="$(bash "$A" --verify)"; [[ "$v" == "OK 10 "* ]] && pass "X4-12 hash chain verifies: $v" || fail "X4-12 $v"

# --- tampering with the append-only log ----------------------------------------------------------
cp "$W/audit/issuance-log.jsonl" "$W/log.bak"
# hide the first ALERT entry by changing its verdict to ok
ln="$(grep -n '"verdict":"ALERT"' "$W/audit/issuance-log.jsonl" | head -n1 | cut -d: -f1)"
sed -i "${ln}s/\"verdict\":\"ALERT\"/\"verdict\":\"ok\"/" "$W/audit/issuance-log.jsonl"
bash "$A" --once >/dev/null; rc=$?
[ "$rc" = 1 ] && tail -n1 "$W/audit/alerts.jsonl" | grep -q "chain_broken.*line $ln.*edited" \
  && pass "X4-13 an insider edits line $ln (ALERT -> ok) to hide a certificate: chain_broken ALERT" || fail "X4-13 rc=$rc $(tail -n1 "$W/audit/alerts.jsonl")"
cp "$W/log.bak" "$W/audit/issuance-log.jsonl"; sed -i '$d' "$W/audit/issuance-log.jsonl"
bash "$A" --once >/dev/null; rc=$?
[ "$rc" = 1 ] && tail -n1 "$W/audit/alerts.jsonl" | grep -q 'chain_broken.*truncated' \
  && pass "X4-14 an insider deletes the newest entry (truncation): chain_broken ALERT (last known head missing)" || fail "X4-14 rc=$rc $(tail -n1 "$W/audit/alerts.jsonl")"
cp "$W/log.bak" "$W/audit/issuance-log.jsonl"; bash "$A" --once >/dev/null
[[ "$(bash "$A" --verify)" == OK* ]] && pass "X4-15 restored log verifies again" || fail "X4-15"

echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL"
[ "$FAIL" = 0 ]
