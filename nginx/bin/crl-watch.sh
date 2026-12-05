#!/bin/sh
# =====================================================================
# CRL watcher (Phase 5, D-19). Runs next to nginx in the nginx container.
#
# nginx reads ssl_crl only when it starts or reloads. Every CRL_POLL_SEC seconds (default 10) this
# script checks whether the published CRL bundle (root + issuing CRL, written by the issuing CA's
# publish.sh into the read-only pki-public volume) has changed. If it has:
#   * `nginx -t` must accept the new configuration (it parses the CRLs);
#   * then a graceful `nginx -s reload`: new connections use the new CRL, open idle connections close.
# If the new bundle is broken or missing, nginx is NOT reloaded and keeps the last good CRL in memory.
# That CRL still expires at its nextUpdate, after which uploads fail closed (D-05).
# Every decision is logged to /var/log/nginx/crl-reload.jsonl (public data only).
# =====================================================================
BUNDLE=/srv/pki-public/crl/crl-bundle.pem
LOG=/var/log/nginx/crl-reload.jsonl
POLL="${CRL_POLL_SEC:-10}"

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
digest() { sha256sum "$BUNDLE" 2>/dev/null | cut -c1-64 || true; }
# "number@nextUpdate" for each CRL in the bundle (public data)
crl_info() {
  [ -s "$BUNDLE" ] || { echo none; return; }
  rm -rf /tmp/crlw.d; mkdir -p /tmp/crlw.d
  awk '/BEGIN X509 CRL/{n++} n>0 {print > ("/tmp/crlw.d/" n)}' "$BUNDLE"
  out=""
  for f in /tmp/crlw.d/*; do
    [ -e "$f" ] || continue
    i="$(openssl crl -in "$f" -noout -issuer -nameopt multiline 2>/dev/null | sed -n 's/^ *commonName *= *//p')"
    num="$(openssl crl -in "$f" -noout -crlnumber 2>/dev/null | cut -d= -f2)"
    nu="$(openssl crl -in "$f" -noout -nextupdate 2>/dev/null | cut -d= -f2)"
    out="${out}${out:+; }${i:-?} #${num:-?} next ${nu:-?}"
  done
  rm -rf /tmp/crlw.d
  printf '%s' "${out:-unreadable}"
}
log() {  # log <result> <detail>
  d="$(printf '%s' "$2" | tr -d '"\\' | tr '\n' ' ')"
  printf '{"time":"%s","event":"crl.reload","result":"%s","bundle_sha256":"%s","detail":"%s"}\n' \
    "$(now)" "$1" "$cur" "$d" >> "$LOG"
}

# wait for nginx to be up, then remember the bundle it started with
while [ ! -s /run/nginx/nginx.pid ]; do sleep 1; done
cur="$(digest)"; last="$cur"
log started "watching $BUNDLE every ${POLL}s; nginx loaded: $(crl_info)"

while :; do
  sleep "$POLL"
  cur="$(digest)"
  [ "$cur" = "$last" ] && continue
  last="$cur"
  if [ -z "$cur" ]; then
    log refused "bundle missing; nginx keeps the last good CRL until its nextUpdate"
    continue
  fi
  if t="$(nginx -t 2>&1)"; then
    if nginx -s reload 2>/tmp/crlw.err; then
      log reloaded "$(crl_info)"
    else
      log error "reload failed: $(cat /tmp/crlw.err)"
    fi
  else
    log refused "nginx -t rejected the new bundle, nginx keeps the last good CRL: $(printf '%s' "$t" | grep -m1 -iE 'emerg|error')"
  fi
done
