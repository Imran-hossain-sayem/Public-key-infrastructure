#!/usr/bin/env bash
# Extension X3, part B. Runs INSIDE a disposable pki-tools container: --network none, tmpfs, nothing kept.
# Rehearses the FIPS 204 / FIPS 205 migration on THROWAWAY keys: an ML-DSA CA chain, a fully post-quantum TLS 1.3
# handshake (ML-KEM hybrid key exchange + ML-DSA certificate) over the container's own loopback, the
# compatibility limit, the size cost, and SLH-DSA document signatures. No lab key or volume is touched.
set -uo pipefail
W=/tmp/x3; rm -rf "$W"; mkdir -p "$W"; cd "$W"
PASS=0 FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
info() { echo "INFO  $1"; }
q() { "$@" >/dev/null 2>&1; }
SUBJ="/C=BD/O=Rehearsal (throwaway)"

# chain <prefix> <root alg> <ca alg> <leaf alg> [digest]   builds root -> issuing (pathlen 0) -> portal server cert
chain() {
  local p="$1" ra="$2" ca="$3" la="$4" md="${5:-}" k
  for k in root:$ra iss:$ca leaf:$la; do
    case "${k#*:}" in
      EC-*) q openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:${k#*:EC-}" -out "$p-${k%%:*}.key" ;;
      *)    q openssl genpkey -algorithm "${k#*:}" -out "$p-${k%%:*}.key" ;;
    esac
  done
  q openssl req -x509 -new -key "$p-root.key" $md -days 30 -subj "$SUBJ/CN=$p Root" -out "$p-root.pem" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
  q openssl req -new -key "$p-iss.key" -subj "$SUBJ/CN=$p Issuing" -out "$p-iss.csr"
  printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > ca.ext
  q openssl x509 -req -in "$p-iss.csr" -CA "$p-root.pem" -CAkey "$p-root.key" $md -set_serial 1 -days 30 -extfile ca.ext -out "$p-iss.pem"
  q openssl req -new -key "$p-leaf.key" -subj "$SUBJ/CN=portal.dhrubotara.test" -out "$p-leaf.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:portal.dhrubotara.test\n' > leaf.ext
  q openssl x509 -req -in "$p-leaf.csr" -CA "$p-iss.pem" -CAkey "$p-iss.key" $md -set_serial 2 -days 30 -extfile leaf.ext -out "$p-leaf.pem"
}
der() { openssl x509 -in "$1" -outform DER | wc -c; }

chain pq  ML-DSA-87 ML-DSA-65 ML-DSA-65
chain ec  EC-P-384  EC-P-384  EC-P-256 -sha384
openssl verify -CAfile pq-root.pem -untrusted pq-iss.pem pq-leaf.pem >/dev/null 2>&1 \
  && pass "X3-R1 ML-DSA chain built and verified (root ML-DSA-87, issuing ML-DSA-65 pathlen 0, server ML-DSA-65): FIPS 204 works in OpenSSL $(openssl version | cut -d' ' -f2)" \
  || fail "X3-R1 ML-DSA chain does not verify: $(openssl verify -CAfile pq-root.pem -untrusted pq-iss.pem pq-leaf.pem 2>&1 | tail -n1)"
info "certificate size (DER bytes): server ECDSA P-256 $(der ec-leaf.pem) vs ML-DSA-65 $(der pq-leaf.pem); issuing ECDSA P-384 $(der ec-iss.pem) vs ML-DSA-65 $(der pq-iss.pem); root ECDSA P-384 $(der ec-root.pem) vs ML-DSA-87 $(der pq-root.pem)"

# serve <prefix> <port>: a TLS 1.3 server on the container's own loopback (no network exists), 1 connection
serve() {
  openssl s_server -accept "127.0.0.1:$2" -cert "$1-leaf.pem" -key "$1-leaf.key" -cert_chain "$1-iss.pem" -tls1_3 -groups X25519MLKEM768:X25519 -naccept 1 -quiet >/dev/null 2>&1 &
  sleep 1
}
client() {  # client <prefix> <port> [extra]
  local p="$1" port="$2"; shift 2
  timeout 10 openssl s_client -connect "127.0.0.1:$port" -servername portal.dhrubotara.test -CAfile "$p-root.pem" \
    -verify_return_error -verify_hostname portal.dhrubotara.test "$@" </dev/null 2>&1
}
serve pq 4431; o="$(client pq 4431)"
sig="$(sed -n 's/^Peer signature type: *//p' <<<"$o" | head -n1)"; grp="$(sed -n 's/^Negotiated TLS1.3 group: *//p' <<<"$o" | head -n1)"
pqread="$(sed -n 's/^SSL handshake has read \([0-9]*\) bytes.*/\1/p' <<<"$o")"
grep -q 'Verify return code: 0' <<<"$o" && grep -qi 'mldsa\|ml-dsa' <<<"$sig" && [ "$grp" = X25519MLKEM768 ] \
  && pass "X3-R2 fully post-quantum TLS 1.3 handshake: key exchange $grp + server authentication $sig, certificate verified" \
  || fail "X3-R2 group='$grp' sig='$sig' $(grep 'Verify return code' <<<"$o")"
serve ec 4432; o="$(client ec 4432)"; ecread="$(sed -n 's/^SSL handshake has read \([0-9]*\) bytes.*/\1/p' <<<"$o")"
[ -n "$pqread" ] && [ -n "$ecread" ] && [ "$pqread" -gt "$ecread" ] \
  && pass "X3-R3 measured cost: a client receives $pqread bytes in an ML-DSA handshake vs $ecread with ECDSA (+$(( pqread - ecread )) bytes, mostly certificates and signatures)" \
  || fail "X3-R3 sizes pq='$pqread' ec='$ecread'"
serve pq 4433; o="$(client pq 4433 -sigalgs ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256)"
# s_client prints a session summary even after a failed handshake: judge by the TLS alert and the missing peer signature
if grep -q 'alert handshake failure' <<<"$o" && ! grep -q '^Peer signature type' <<<"$o"; then
  pass "X3-R4 limitation shown ($(grep -o 'SSL alert number [0-9]*' <<<"$o" | head -n1): handshake failure): a client that does not understand ML-DSA cannot connect to an ML-DSA-only server, so a real switch needs dual (ECDSA + ML-DSA) certificates or clients that support ML-DSA"
else fail "X3-R4 a client without ML-DSA support connected to an ML-DSA-only server (unexpected): $(grep -E 'Peer signature|alert' <<<"$o" | head -n2)"; fi
wait 2>/dev/null

# ---- document signatures (the lab's PDF reports and approvals are signatures too) -------------------------
printf 'Synthetic lab report RPT-0001 for patient P-SYN-001: haemoglobin 13.5 g/dL\n' > report.txt
cp report.txt edited.txt; sed -i 's/13.5/15.3/' edited.txt
for alg in EC-P-256 ML-DSA-65 SLH-DSA-SHA2-128s; do
  case "$alg" in EC-*) q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$alg.key"; dg="-digest sha256" ;;
                 *)    q openssl genpkey -algorithm "$alg" -out "$alg.key"; dg="" ;; esac
  q openssl pkey -in "$alg.key" -pubout -out "$alg.pub"
  s=$(date +%s%N); q openssl pkeyutl -sign -rawin $dg -inkey "$alg.key" -in report.txt -out "$alg.sig"; e=$(date +%s%N)
  ok=no; bad=no
  openssl pkeyutl -verify -rawin $dg -pubin -inkey "$alg.pub" -in report.txt -sigfile "$alg.sig" >/dev/null 2>&1 && ok=yes
  openssl pkeyutl -verify -rawin $dg -pubin -inkey "$alg.pub" -in edited.txt -sigfile "$alg.sig" >/dev/null 2>&1 || bad=refused
  info "$alg: public key $(openssl pkey -pubin -in "$alg.pub" -outform DER | wc -c) B, signature $(wc -c < "$alg.sig") B, signing took $(( (e - s) / 1000000 )) ms"
  [ "$ok" = yes ] && [ "$bad" = refused ] \
    && pass "X3-R5 $alg: report signature verifies, and the edited report (13.5 -> 15.3) is refused" \
    || fail "X3-R5 $alg: verify=$ok edited=$bad"
done
cd /; rm -rf "$W"
echo "SUMMARY  pass=$PASS  fail=$FAIL"
[ "$FAIL" = 0 ]
