#!/usr/bin/env bash
# =====================================================================
# Expiry and CRL-freshness checker (R7; answers the "silent expiry" outage of 2025, TC-12)
#
#   docker compose exec issuing-ca bash /pki/scripts/check-expiry.sh [options]
#
# Runs every hour by itself inside the issuing-ca container (pki/scripts/monitor.sh), and on demand.
# Needs NO passphrase and reads only public data: the CA database (index.txt), CA certificates and CRLs.
#
# What it checks and when it warns (defaults; change with the options):
#   leaf certificates still valid in the CA database   WARN when < 30 days left   (--warn-days N)
#   root and issuing CA certificates                   WARN when < 180 days left  (--ca-warn-days N)
#   issuing CRL nextUpdate (48 h CRL, D-14)            WARN when < 12 hours left  (--crl-warn-hours N)
#   root CRL nextUpdate (180 d CRL, D-13)              WARN when < 30 days left   (--root-crl-warn-days N)
# Past the date: EXPIRED (certificate) or STALE (CRL: uploads are already being refused, D-05).
# Reserved test identities BR-90..BR-99 (D-17) that have expired are reported as TEST, not EXPIRED.
# Revoked certificates are skipped.
#
# Output: one line per item, a summary, and one JSON line per finding + one summary line in
# /ca/issuing/log/expiry-monitor.jsonl.  Exit code: 0 all OK, 1 at least one WARN, 2 EXPIRED or STALE.
# =====================================================================
source /pki/scripts/lib.sh

warn_days=30 ca_warn_days=180 crl_warn_hours=12 root_crl_warn_days=30 quiet=no LOG_ON=yes
while [ $# -gt 0 ]; do
  case "$1" in
    --warn-days)          warn_days="$2"; shift 2 ;;
    --ca-warn-days)       ca_warn_days="$2"; shift 2 ;;
    --crl-warn-hours)     crl_warn_hours="$2"; shift 2 ;;
    --root-crl-warn-days) root_crl_warn_days="$2"; shift 2 ;;
    --quiet)              quiet=yes; shift ;;       # print only non-OK lines and the summary (monitor.sh)
    --no-log)             LOG_ON=no; shift ;;       # report only, write nothing (dashboard export, every minute)
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
    *) die "unknown argument '$1' (see --help)" ;;
  esac
done
for v in "$warn_days" "$ca_warn_days" "$crl_warn_hours" "$root_crl_warn_days"; do
  [[ "$v" =~ ^[0-9]+$ ]] || die "thresholds must be whole numbers."
done
[ -s "$ISSUING_DIR/certs/issuing-ca.cert.pem" ] || die "issuing CA not installed yet."

LOG="$ISSUING_DIR/log/expiry-monitor.jsonl"
now="$(date -u +%s)"
run_ts="$(utc_now)"
n_ok=0 n_warn=0 n_bad=0 n_test=0
worst=0

# report <level> <kind> <name> <serial> <not_after_epoch> <threshold text>
report() {
  local level="$1" kind="$2" name="$3" serial="$4" end="$5" thr="$6" left hours when
  left=$(( end - now )); hours=$(( left / 3600 ))
  when="$(date -u -d "@$end" +%Y-%m-%dT%H:%M:%SZ)"
  case "$level" in
    OK)   n_ok=$((n_ok+1)) ;;
    TEST) n_test=$((n_test+1)) ;;
    WARN) n_warn=$((n_warn+1)); if [ "$worst" -lt 1 ]; then worst=1; fi ;;
    *)    n_bad=$((n_bad+1)); worst=2 ;;
  esac
  if [ "$quiet" = no ] || [ "$level" = WARN ] || [ "$level" = EXPIRED ] || [ "$level" = STALE ]; then
    printf '%-7s %-12s %-28s %-42s %s (%+dh)  [%s]\n' "$level" "$kind" "$name" "${serial:--}" "$when" "$hours" "$thr"
  fi
  if [ "$level" != OK ] && [ "$LOG_ON" = yes ]; then
    jq -cn --arg ts "$run_ts" --arg level "$level" --arg kind "$kind" --arg name "$name" --arg serial "$serial" \
      --arg not_after "$when" --argjson hours_left "$hours" --arg threshold "$thr" \
      '{ts:$ts, event:"expiry.check", level:$level, kind:$kind, name:$name, serial:$serial,
        not_after:$not_after, hours_left:$hours_left, threshold:$threshold}' >> "$LOG"
  fi
}

# classify <kind> <name> <serial> <end_epoch> <warn_seconds> <threshold text> [expired-word]
classify() {
  local kind="$1" name="$2" serial="$3" end="$4" warn_s="$5" thr="$6" bad="${7:-EXPIRED}"
  if [ "$end" -le "$now" ]; then
    if [ "$kind" = leaf ] && [[ "$name" =~ ^BR-9[0-9]$ ]]; then report TEST "$kind" "$name" "$serial" "$end" "reserved test identity (D-17)"
    else report "$bad" "$kind" "$name" "$serial" "$end" "$thr"; fi
  elif [ $(( end - now )) -lt "$warn_s" ]; then report WARN "$kind" "$name" "$serial" "$end" "$thr"
  else report OK "$kind" "$name" "$serial" "$end" "$thr"; fi
}

cert_end() { date -u -d "$(openssl x509 -in "$1" -noout -enddate | cut -d= -f2)" +%s; }
crl_end()  { date -u -d "$(openssl crl  -in "$1" -noout -nextupdate | cut -d= -f2)" +%s; }
# index.txt time YYMMDDHHMMSSZ -> epoch
idx_end()  { local t="$1"; date -u -d "20${t:0:2}-${t:2:2}-${t:4:2} ${t:6:2}:${t:8:2}:${t:10:2}" +%s; }

[ "$quiet" = yes ] || printf '%-7s %-12s %-28s %-42s %s\n' LEVEL KIND NAME SERIAL "NOT AFTER / NEXT UPDATE (hours left)  [rule]"

# ---- CA certificates ---------------------------------------------------
for f in "$ISSUING_DIR/certs/root-ca.cert.pem" "$ISSUING_DIR/certs/issuing-ca.cert.pem"; do
  [ -s "$f" ] || continue
  name="$(openssl x509 -in "$f" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= *//p')"
  serial="$(openssl x509 -in "$f" -noout -serial | cut -d= -f2)"
  classify ca-cert "$name" "$serial" "$(cert_end "$f")" $(( ca_warn_days * 86400 )) "warn < ${ca_warn_days} d"
done

# ---- CRLs ----------------------------------------------------------------
[ -s "$ISSUING_DIR/crl/issuing-ca.crl.pem" ] \
  && classify crl "issuing CRL" "$(openssl crl -in "$ISSUING_DIR/crl/issuing-ca.crl.pem" -noout -crlnumber | cut -d= -f2)" \
       "$(crl_end "$ISSUING_DIR/crl/issuing-ca.crl.pem")" $(( crl_warn_hours * 3600 )) "warn < ${crl_warn_hours} h; re-sign with gen-crl.sh" STALE
[ -s "$ISSUING_DIR/crl/root-ca.crl.pem" ] \
  && classify crl "root CRL" "$(openssl crl -in "$ISSUING_DIR/crl/root-ca.crl.pem" -noout -crlnumber | cut -d= -f2)" \
       "$(crl_end "$ISSUING_DIR/crl/root-ca.crl.pem")" $(( root_crl_warn_days * 86400 )) "warn < ${root_crl_warn_days} d; root CRL ceremony" STALE

# ---- leaf certificates still valid in the CA database ------------------
# index.txt is tab separated and the revocation-date column is EMPTY for valid entries; bash `read`
# would merge the two tabs, so awk splits the line and passes "notAfter|serial|subject".
while IFS='|' read -r notafter serial subject; do
  name="${subject##*/CN=}"
  classify leaf "$name" "$serial" "$(idx_end "$notafter")" $(( warn_days * 86400 )) "warn < ${warn_days} d"
done < <(awk -F'\t' '$1=="V" {print $2 "|" $4 "|" $6}' "$ISSUING_DIR/index.txt")

summary="ok=$n_ok warn=$n_warn expired_or_stale=$n_bad test=$n_test"
[ "$LOG_ON" = yes ] && jq -cn --arg ts "$run_ts" --arg s "$summary" --argjson worst "$worst" \
  '{ts:$ts, event:"expiry.summary", summary:$s, exit_code:$worst}' >> "$LOG"
echo "SUMMARY $run_ts  $summary"
exit "$worst"
