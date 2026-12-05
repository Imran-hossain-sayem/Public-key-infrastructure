#!/usr/bin/env bash
# =====================================================================
# Extension X4: independent issuance auditor with an append-only, hash-chained log.
#
# Runs in its own container (issuance-auditor): NO network, read-only except its own volume.
# Every 30 s it looks at every certificate the issuing CA has ever signed (openssl ca writes each one to
# newcerts/; the CA exports them, public, to the dashboard-data volume every minute) and:
#   1. appends each NEW certificate to /audit/issuance-log.jsonl, chained: hash = SHA-256(prev_hash | entry)
#   2. re-checks it against the certificate policy ON ITS OWN (not trusting the CA's scripts):
#      issuer signature, CA:FALSE, exactly one EKU -> profile, naming rule, server-name allow-list,
#      maximum validity, ECDSA P-256/P-384, and a matching APPROVED issue event in the CA log
#      (two approvers for anything issued after the approval gate went live, Phase 7)
#   3. raises "!!! ISSUANCE ALERT" (container log + /audit/alerts.jsonl) on any violation
#   4. re-verifies the whole hash chain every run; an edited or truncated log raises chain_broken
# It never needs or sees a private key or passphrase.
#
#   auditor.sh            loop forever (container main process)
#   auditor.sh --once     one pass, exit 0 = no new alert, 1 = new alert(s)   (tests)
#   auditor.sh --verify   only re-verify the chain and print the head hash
# Paths (overridable for the rehearsal): FEED=/feed (export), PUB=/pub (ca-chain.pem), AUDIT=/audit,
#   PROFILES=/pki/profiles, GATE_SINCE (UTC ISO time; default: first approver_registry event in the CA log)
# =====================================================================
set -uo pipefail
FEED="${FEED:-/feed}" PUB="${PUB:-/pub}" AUDIT="${AUDIT:-/audit}" PROFILES="${PROFILES:-/pki/profiles}"
INTERVAL="${AUDIT_INTERVAL_SEC:-30}"
LOG="$AUDIT/issuance-log.jsonl" ALERTS="$AUDIT/alerts.jsonl" STATE="$AUDIT/state"
mkdir -p "$STATE"
TAB=$'\t'

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
sha() { sha256sum | cut -d' ' -f1; }
new_alerts=0

alert() {  # alert <kind> <serial> <cn> <reasons>
  local line
  line="$(jq -cn --arg ts "$(now)" --arg kind "$1" --arg serial "$2" --arg cn "$3" --arg reasons "$4" \
    '{ts:$ts, source:"issuance-auditor", alert:$kind, serial:$serial, cn:$cn, reasons:$reasons}')"
  echo "$line" >> "$ALERTS"
  echo "!!! ISSUANCE ALERT: $1  serial=$2 cn=$3  ($4)"
  new_alerts=$((new_alerts+1))
}

# ---- hash chain ---------------------------------------------------------------------------------
head_hash() { [ -s "$LOG" ] && tail -n1 "$LOG" | jq -r .hash || printf '%064d' 0; }

verify_chain() {  # prints "OK <n> <head>" or "BROKEN at line <n>: <why>"
  local prev n=0 line want got body
  prev="$(printf '%064d' 0)"
  [ -s "$LOG" ] || { echo "OK 0 $prev"; return 0; }
  while IFS= read -r line; do
    n=$((n+1))
    [ "$(jq -r .prev <<<"$line" 2>/dev/null)" = "$prev" ] || { echo "BROKEN at line $n: prev does not match the line before"; return 1; }
    [ "$(jq -r .seq <<<"$line")" = "$n" ] || { echo "BROKEN at line $n: sequence number"; return 1; }
    body="$(jq -cS 'del(.hash)' <<<"$line")"; want="$(jq -r .hash <<<"$line")"
    got="$(printf '%s|%s' "$prev" "$body" | sha)"
    [ "$got" = "$want" ] || { echo "BROKEN at line $n: hash does not match (entry was edited)"; return 1; }
    prev="$want"
  done < "$LOG"
  # Truncation: the head we saw last time must still be in the log.
  if [ -s "$STATE/last-head" ] && ! grep -qF "\"hash\":\"$(cat "$STATE/last-head")\"" "$LOG"; then
    echo "BROKEN: the last known head $(cut -c1-16 "$STATE/last-head")... is missing (log truncated or replaced)"; return 1
  fi
  echo "OK $n $prev"
}

append() {  # append <json object without seq/prev/hash>
  local prev seq body hash
  prev="$(head_hash)"; seq=$(( $( [ -s "$LOG" ] && wc -l < "$LOG" || echo 0) + 1 ))
  body="$(jq -cS --argjson seq "$seq" --arg prev "$prev" '. + {seq:$seq, prev:$prev}' <<<"$1")"
  hash="$(printf '%s|%s' "$prev" "$body" | sha)"
  jq -cS --arg h "$hash" '. + {hash:$h}' <<<"$body" >> "$LOG"
  echo "$hash" > "$STATE/last-head"
  echo "[auditor] logged #$seq $(jq -r '.cn + " " + .serial' <<<"$body")  verdict=$(jq -r .verdict <<<"$body")  head=${hash:0:16}"
}

# ---- policy (mirrors pki/scripts/policy-check.sh and pki/profiles/issuing-ca.cnf; checked on the CERTIFICATE) --
check_cert() {  # check_cert <pem>  -> sets PROFILE CN SERIAL NB NA DAYS REASONS
  local pem="$1" txt eku sans s
  REASONS=()
  txt="$(openssl x509 -in "$pem" -noout -text 2>/dev/null)" || { REASONS+=("not a certificate"); return; }
  SERIAL="$(openssl x509 -in "$pem" -noout -serial | cut -d= -f2)"
  CN="$(openssl x509 -in "$pem" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= *//p')"
  NB="$(openssl x509 -in "$pem" -noout -startdate | cut -d= -f2)"; NA="$(openssl x509 -in "$pem" -noout -enddate | cut -d= -f2)"
  DAYS=$(( ( $(date -u -d "$NA" +%s) - $(date -u -d "$NB" +%s) ) / 86400 ))

  openssl verify -CAfile "$PUB/ca-chain.pem" -no_check_time "$pem" >/dev/null 2>&1 \
    || REASONS+=("not signed by the lab issuing CA chain")
  grep -A1 'X509v3 Basic Constraints: critical' <<<"$txt" | grep -q 'CA:FALSE' || REASONS+=("not a critical CA:FALSE leaf")
  grep -q 'Public Key Algorithm: id-ecPublicKey' <<<"$txt" && grep -Eq 'NIST CURVE: P-(256|384)' <<<"$txt" \
    || REASONS+=("key is not ECDSA P-256/P-384")

  eku="$(grep -A1 'X509v3 Extended Key Usage' <<<"$txt" | tail -n1 | sed 's/^ *//')"
  case "$eku" in
    "TLS Web Server Authentication") PROFILE=server;        max=90;  re='^[a-z0-9]([a-z0-9-]*[a-z0-9])?\.dhrubotara\.test$' ;;
    "TLS Web Client Authentication") PROFILE=branch-client; max=180; re='^BR-[0-9]{2}(-D[0-9]{2})?$' ;;
    "1.3.6.1.5.5.7.3.36"|"Document Signing") PROFILE=doc-signing; max=365; re='^PATH-[0-9]{2}$' ;;
    "Time Stamping")                 PROFILE=tsa;           max=365; re='^TSA-[0-9]{2}$' ;;
    "OCSP Signing")                  PROFILE=ocsp;          max=90;  re='^OCSP-[0-9]{2}$' ;;
    *) PROFILE=unknown; max=0; re='^$'; REASONS+=("extended key usage '${eku:-none}' is not exactly one known profile purpose") ;;
  esac
  [[ "$CN" =~ $re ]] || REASONS+=("name '$CN' breaks the $PROFILE naming rule")
  [ "$DAYS" -le $(( max + 1 )) ] || REASONS+=("validity $DAYS days exceeds the $PROFILE maximum of $max")

  sans="$(grep -A1 'X509v3 Subject Alternative Name' <<<"$txt" | tail -n1 | grep -o 'DNS:[^, ]*' | cut -d: -f2)"
  if [ "$PROFILE" = server ]; then
    [ -n "$sans" ] || REASONS+=("server certificate without host names")
    for s in $sans; do
      grep -v '^#' "$PROFILES/allowed-server-names.txt" | sed '/^$/d' | grep -qxF -- "$s" \
        || REASONS+=("host name '$s' is not in allowed-server-names.txt")
    done
  elif [ -n "$sans" ]; then REASONS+=("profile $PROFILE must not carry host names ($sans)")
  fi
}

# Matching APPROVED issue event in the CA log (exported). Sets APPROVAL text; adds a reason if missing.
check_approval() {
  local ev req by issued_at
  ev="$(jq -c --arg s "$SERIAL" 'select(.action=="issue" and .result=="ok" and .serial==$s)' "$FEED/ca-events.jsonl" 2>/dev/null | tail -n1)"
  if [ -z "$ev" ]; then APPROVAL="none"; REASONS+=("no issue event in the CA log: signed outside issue-cert.sh (no approval)"); return; fi
  req="$(jq -r '.request // empty' <<<"$ev")"; by="$(jq -r '.approved_by // empty' <<<"$ev")"
  issued_at="$(jq -r .ts <<<"$ev")"
  if [ -n "$req" ]; then
    APPROVAL="$req by $by"
    [ "$(wc -w <<<"$by")" -ge 2 ] || REASONS+=("issue event $req has fewer than two approvers")
  elif [ -n "$GATE" ] && [[ "$issued_at" > "$GATE" ]]; then
    APPROVAL="none"; REASONS+=("issued $issued_at, after the approval gate ($GATE), without an approval request")
  else
    APPROVAL="before the approval gate (Phase 7)"
  fi
}

run_once() {
  local v pem seen n=0
  v="$(verify_chain)"
  if [[ "$v" == BROKEN* ]]; then
    if [ "$(cat "$STATE/chain-alerted" 2>/dev/null)" != "$v" ]; then alert chain_broken "-" "-" "$v"; echo "$v" > "$STATE/chain-alerted"; fi
    return
  fi
  rm -f "$STATE/chain-alerted"
  GATE="${GATE_SINCE:-$(jq -r 'select(.action=="approver_registry") | .ts' "$FEED/ca-events.jsonl" 2>/dev/null | head -n1)}"
  seen="$(jq -r .serial "$LOG" 2>/dev/null)"
  for pem in "$FEED"/certs/*.pem; do
    [ -e "$pem" ] || continue
    s="$(openssl x509 -in "$pem" -noout -serial 2>/dev/null | cut -d= -f2)"
    [ -n "$s" ] && grep -qx "$s" <<<"$seen" && continue
    check_cert "$pem"; check_approval
    local verdict=ok reasons=""
    if [ "${#REASONS[@]}" -gt 0 ]; then verdict=ALERT; reasons="$(printf '%s; ' "${REASONS[@]}")"; reasons="${reasons%; }"; fi
    append "$(jq -cn --arg ts "$(now)" --arg serial "$SERIAL" --arg cn "$CN" --arg profile "$PROFILE" \
      --arg nb "$NB" --arg na "$NA" --argjson days "$DAYS" --arg approval "$APPROVAL" --arg verdict "$verdict" \
      --arg reasons "$reasons" --arg sha "$(openssl x509 -in "$pem" -outform DER | sha)" \
      '{first_seen:$ts, serial:$serial, cn:$cn, profile:$profile, not_before:$nb, not_after:$na, days:$days,
        cert_sha256:$sha, approval:$approval, verdict:$verdict, reasons:$reasons}')"
    [ "$verdict" = ALERT ] && alert out_of_policy_issuance "$SERIAL" "$CN" "$reasons"
    n=$((n+1))
  done
}

case "${1:-}" in
  --verify) verify_chain; exit $? ;;
  --once)   run_once; exit $(( new_alerts > 0 )) ;;
  "")       echo "[auditor] issuance auditor started: every ${INTERVAL}s; log $LOG; no network, no keys"
            while :; do run_once; sleep "$INTERVAL" & wait $!; done ;;
  *)        sed -n '2,24p' "$0"; exit 2 ;;
esac
