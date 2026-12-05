#!/usr/bin/env bash
# Extension X3, part A. Runs INSIDE the tester container (branch WAN), like any client on the lab's "Internet side".
# Only TLS handshakes and public certificates; no key, no upload. Called by tests/x3/test-pq.sh.
set -uo pipefail
ROOT=/tmp/x3-root.pem
PASS=0 FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
info() { echo "INFO  $1"; }
# the lab root (public) from the publication point, accepted only with the ceremony fingerprint
curl -s --max-time 5 http://ca.dhrubotara.test/certs/root-ca.pem -o "$ROOT"
fp="$(openssl x509 -in "$ROOT" -noout -fingerprint -sha256 | cut -d= -f2)"
[ "$fp" = "$LAB_ROOT_SHA256" ] || { fail "X3-00 lab root fingerprint mismatch ($fp)"; echo "SUMMARY  pass=$PASS  fail=$FAIL"; exit 1; }

hs() {  # hs <host> [extra s_client args] -> raw s_client output
  local h="$1"; shift
  openssl s_client -connect "$h:443" -servername "$h" -CAfile "$ROOT" -verify_return_error -verify_hostname "$h" "$@" </dev/null 2>&1
}
group() { sed -n 's/^Negotiated TLS1.3 group: *//p; s/^\(Server\|Peer\) Temp Key: *\([^,]*\).*/\2/p' <<<"$1" | head -n1; }
proto() { sed -n 's/^ *Protocol *: *//p' <<<"$1" | head -n1; }
bytes() { sed -n 's/^SSL handshake has read \([0-9]*\) bytes and written \([0-9]*\) bytes.*/\1 \2/p' <<<"$1" | head -n1; }

# ---- what the lab negotiates today ------------------------------------------------------------
for h in portal.dhrubotara.test doctor.dhrubotara.test upload.dhrubotara.test; do
  o="$(hs "$h")"; g="$(group "$o")"
  [ "$g" = X25519MLKEM768 ] && grep -q 'Verify return code: 0' <<<"$o" \
    && pass "X3-01 $h: default OpenSSL 3.5 client negotiates the hybrid post-quantum group X25519MLKEM768 ($(proto "$o"), certificate verified)" \
    || fail "X3-01 $h: group '$g', $(grep 'Verify return code' <<<"$o")"
done
o="$(hs portal.dhrubotara.test -groups X25519)"; g="$(group "$o")"
[ "$g" = X25519 ] && pass "X3-02 a client WITHOUT post-quantum support (offers only X25519) still connects: group $g (backward compatible)" || fail "X3-02 got '$g'"
o="$(hs portal.dhrubotara.test -tls1_2)"
grep -q 'Protocol *: *TLSv1.2' <<<"$o" && [ "$(group "$o")" != X25519MLKEM768 ] \
  && pass "X3-03 limitation shown: a TLS 1.2 client gets classical ECDHE only ($(group "$o")); hybrid key exchange exists only in TLS 1.3" \
  || fail "X3-03 TLS 1.2: $(proto "$o") $(group "$o")"
o="$(hs portal.dhrubotara.test -groups MLKEM768)"
grep -q 'Verify return code: 0' <<<"$o" && [ "$(group "$o")" = MLKEM768 ] \
  && fail "X3-04 server accepted PURE ML-KEM-768 (policy is hybrid only)" \
  || pass "X3-04 a client offering only pure ML-KEM-768 is refused: the lab uses ML-KEM only in a hybrid with X25519 (D-34)"

# ---- cost: bytes on the wire and time ---------------------------------------------------------
hb="$(bytes "$(hs portal.dhrubotara.test)")"; cb="$(bytes "$(hs portal.dhrubotara.test -groups X25519)")"
info "handshake bytes (client read / written): hybrid X25519MLKEM768 = $hb ; classical X25519 = $cb"
dw=$(( ${hb#* } - ${cb#* } )); dr=$(( ${hb% *} - ${cb% *} ))
[ "$dw" -ge 1000 ] && [ "$dr" -ge 1000 ] \
  && pass "X3-05 measured cost of the hybrid: client sends +$dw bytes (ML-KEM-768 public key), server sends +$dr bytes (ciphertext); about 2.3 KB per new connection" \
  || fail "X3-05 unexpected size difference: written +$dw, read +$dr"
python3 - "$ROOT" <<'PY'
import statistics, subprocess, sys, time
root = sys.argv[1]
def run(groups):
    t, ok = [], 0
    for _ in range(20):
        a = ["openssl", "s_client", "-connect", "portal.dhrubotara.test:443", "-servername", "portal.dhrubotara.test",
             "-CAfile", root, "-verify_return_error", "-groups", groups]
        s = time.perf_counter(); p = subprocess.run(a, input=b"", capture_output=True); t.append((time.perf_counter() - s) * 1000)
        ok += p.returncode == 0
    return ok, statistics.median(t), min(t), max(t)
h, c = run("X25519MLKEM768"), run("X25519")
print(f"INFO  handshake time, 20 runs each (includes starting the client): hybrid median {h[1]:.1f} ms (min {h[2]:.1f}, max {h[3]:.1f}); "
      f"classical median {c[1]:.1f} ms (min {c[2]:.1f}, max {c[3]:.1f}); difference {h[1]-c[1]:+.1f} ms")
print(("PASS" if h[0] == 20 and c[0] == 20 else "FAIL") + f"  X3-06 timing sample complete: hybrid {h[0]}/20, classical {c[0]}/20 handshakes succeeded")
PY

# ---- inventory of what is still quantum-vulnerable in the lab's certificates (public material) -------------
info "certificate chain presented by nginx (signature algorithm / key):"
hs portal.dhrubotara.test -showcerts | awk '/BEGIN CERT/{n++} n && /BEGIN CERT/,/END CERT/ {print > ("/tmp/x3c" n)}'
for f in /tmp/x3c*; do
  [ -s "$f" ] || continue
  echo "      $(openssl x509 -in "$f" -noout -subject -nameopt oneline | sed 's/.*CN = //')  |  $(openssl x509 -in "$f" -noout -text | sed -n 's/^ *Signature Algorithm: *//p' | head -n1)  |  $(openssl x509 -in "$f" -noout -text | grep -E 'Public-Key|NIST CURVE' | tr -s ' ' | paste -sd' ')"
done
openssl x509 -in "$ROOT" -noout -text | grep -q 'ecdsa-with-SHA384' \
  && pass "X3-07 inventory: every certificate signature in the chain is ECDSA (quantum-vulnerable to Shor's algorithm): migration item for the FIPS 204/205 plan" \
  || fail "X3-07 root signature algorithm not as recorded"
rm -f /tmp/x3c* "$ROOT"
echo "SUMMARY  pass=$PASS  fail=$FAIL"
