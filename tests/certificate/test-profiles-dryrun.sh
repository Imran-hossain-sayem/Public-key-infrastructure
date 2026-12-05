#!/usr/bin/env bash
# =====================================================================
# PKI profile dry run (Phase 2, BEFORE the real key ceremony)
#
# Builds a THROWAWAY root -> issuing -> leaf hierarchy from the real config files
# (pki/profiles/*.cnf) and the real policy checker (pki/scripts/policy-check.sh),
# then proves the profiles behave as the certificate policy says.
#
# Safety: runs in a disposable container with --network none, a read-only root
# filesystem, NO Docker volumes, and all CA material on a tmpfs that disappears when
# the container exits. The throwaway keys are unencrypted test keys. They are never
# printed, never written to the host and never related to the real lab CA.
#
#   PRF-01..05  hierarchy and profile structure          (R4)
#   PRF-06..08  wrong-purpose certificates are rejected  (R4, TC-04 / TC-16 profile level)
#   PRF-09      CSR cannot inject extensions             (copy_extensions = none)
#   PRF-10      name constraints block a real-world name (R4)
#   PRF-11      pathlen:0 blocks a rogue sub-CA          (R4)
#   PRF-12..13  CRL revocation works and lifetimes match D-04 (R7 groundwork)
#   PCK-01..12  policy-check.sh accepts / refuses requests (issuance rules)
#
# Usage (Git Bash, project root):  bash tests/certificate/test-profiles-dryrun.sh
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

HOSTDIR="$(pwd -W 2>/dev/null || pwd)"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/PRF-profiles-dryrun-${TS}.log"

docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --tmpfs /ca:rw,mode=700 --tmpfs /tmp:rw \
  --mount "type=bind,source=${HOSTDIR}/pki/profiles,target=/pki/profiles,readonly" \
  --mount "type=bind,source=${HOSTDIR}/pki/scripts,target=/pki/scripts,readonly" \
  dhrubotara-lab/pki-tools:local bash -s <<'INNER' 2>&1 | tee "$OUT"
set -uo pipefail
umask 077
P=/pki/profiles
PASS=0; FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
q() { "$@" >/dev/null 2>&1; }

echo "PKI profile dry run  $(date -u +%Y-%m-%dT%H:%M:%SZ)  $(openssl version)"
echo "network interfaces: $(ls /sys/class/net | tr '\n' ' ')  (throwaway CA on tmpfs)"
echo "------------------------------------------------------------"

# ---------- throwaway hierarchy, same paths as the real CA -----------
mkdir -p /ca/root/{certs,crl,newcerts,private} /ca/issuing/{certs,crl,newcerts,private,tmp} /tmp/w
for d in root issuing; do : > /ca/$d/index.txt; echo 1000 > /ca/$d/crlnumber; done
cd /tmp/w
q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out /ca/root/private/root-ca.key.pem
q openssl req -config $P/root-ca.cnf -new -x509 -days 1826 -key /ca/root/private/root-ca.key.pem -out /ca/root/certs/root-ca.cert.pem
q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out /ca/issuing/private/issuing-ca.key.pem
q openssl req -config $P/issuing-ca.cnf -new -key /ca/issuing/private/issuing-ca.key.pem -out issuing.csr
q openssl ca -batch -config $P/root-ca.cnf -extensions v3_issuing_ca -days 730 -notext -in issuing.csr -out /ca/issuing/certs/issuing-ca.cert.pem
q openssl ca -config $P/root-ca.cnf -gencrl -out root.crl
ROOT=/ca/root/certs/root-ca.cert.pem; ICA=/ca/issuing/certs/issuing-ca.cert.pem
[ -s "$ICA" ] || { echo "FAIL  could not build the throwaway hierarchy (config error)"; exit 1; }

# mk_leaf <file> <section> <subject> <days> [san...]  (same mechanism as issue-cert.sh)
mk_leaf() {
  local f="$1" sec="$2" subj="$3" days="$4"; shift 4
  q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$f.key"
  q openssl req -new -key "$f.key" -subj "/CN=requested-by-csr" -out "$f.csr"
  { cat $P/issuing-ca.cnf; printf '\n[ san_names ]\n'; local i=1
    if [ $# -eq 0 ]; then echo "DNS.1 = unused.dhrubotara.test"; fi
    for s in "$@"; do echo "DNS.$i = $s"; i=$((i+1)); done; } > "$f.cnf"
  openssl ca -batch -config "$f.cnf" -extensions "$sec" -days "$days" -notext \
     -subj "$subj" -in "$f.csr" -out "$f.pem" >/dev/null 2>&1
}
S="/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)"
mk_leaf srv  server_cert        "$S/OU=Head Office Services/CN=portal.dhrubotara.test" 90 portal.dhrubotara.test doctor.dhrubotara.test
mk_leaf br01 branch_client_cert "$S/OU=Branch Upload Devices/CN=BR-01" 180
mk_leaf doc  doc_signing_cert   "$S/OU=Pathology/CN=PATH-01" 365

V() { openssl verify -CAfile "$ROOT" -untrusted "$ICA" "$@" 2>&1; }
expect_ok()   { local n="$1"; shift; out="$(V "$@")"; grep -q ': OK$' <<<"$out" && pass "$n" || fail "$n :: $(tail -n1 <<<"$out")"; }
expect_fail() { local n="$1" why="$2"; shift 2; out="$(V "$@")"; grep -Eq "$why" <<<"$out" && pass "$n (rejected: $why)" || fail "$n :: expected '$why', got: $(tail -n1 <<<"$out")"; }
txt() { openssl x509 -in "$1" -noout -text; }

# ---------- PRF-01..05 structure -------------------------------------
rt="$(txt $ROOT)"
q openssl verify -CAfile $ROOT $ROOT && grep -q 'CA:TRUE' <<<"$rt" && grep -q 'secp384r1' <<<"$rt" \
  && grep -q 'ecdsa-with-SHA384' <<<"$rt" && grep -q 'Certificate Sign, CRL Sign' <<<"$rt" \
  && pass "PRF-01 root: self-signed, CA:TRUE, P-384, ecdsa-with-SHA384, keyCertSign+cRLSign" || fail "PRF-01 root structure"
it="$(txt $ICA)"
q openssl verify -CAfile $ROOT $ICA && grep -q 'CA:TRUE, pathlen:0' <<<"$it" && grep -q 'X509v3 Name Constraints: critical' <<<"$it" \
  && grep -q 'DNS:dhrubotara.test' <<<"$it" && grep -q 'http://ca.dhrubotara.test/crl/root-ca.crl' <<<"$it" \
  && pass "PRF-02 issuing CA: chains to root, pathlen:0, critical name constraints, root CDP" || fail "PRF-02 issuing CA structure"
expect_ok "PRF-03 server cert valid for TLS server + hostname portal.dhrubotara.test" -purpose sslserver -verify_hostname portal.dhrubotara.test srv.pem
st="$(txt srv.pem)"
grep -q 'CN=portal.dhrubotara.test' <<<"$st" && ! grep -q 'requested-by-csr' <<<"$st" \
  && pass "PRF-03b subject comes from the CA (-subj), not from the CSR" || fail "PRF-03b subject taken from CSR"
expect_ok "PRF-04 branch cert (CN=BR-01) valid for TLS client under name constraints" -purpose sslclient br01.pem
dt="$(txt doc.pem)"
expect_ok "PRF-05 document-signing cert chains to root" doc.pem
grep -Eq '1\.3\.6\.1\.5\.5\.7\.3\.36|[Dd]ocument ?[Ss]igning' <<<"$dt" && grep -q 'Non Repudiation' <<<"$dt" \
  && pass "PRF-05b doc-signing EKU id-kp-documentSigning + nonRepudiation" || fail "PRF-05b doc-signing extensions"

# ---------- PRF-06..08 wrong purpose ---------------------------------
expect_fail "PRF-06 branch client cert used as TLS SERVER cert (TC-04)" "(unsuitable|unsupported) certificate purpose" -purpose sslserver br01.pem
expect_fail "PRF-07 server cert used as TLS CLIENT cert (TC-16)"       "(unsuitable|unsupported) certificate purpose" -purpose sslclient srv.pem
expect_fail "PRF-08a doc-signing cert used as TLS client (TC-16)"      "(unsuitable|unsupported) certificate purpose" -purpose sslclient doc.pem
expect_fail "PRF-08b doc-signing cert used as TLS server"              "(unsuitable|unsupported) certificate purpose" -purpose sslserver doc.pem

# ---------- PRF-09 CSR cannot inject extensions ----------------------
q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out evil.key
q openssl req -new -key evil.key -subj "/CN=BR-03" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "subjectAltName=DNS:evil.example.com" -addext "extendedKeyUsage=serverAuth" -out evil.csr
{ cat $P/issuing-ca.cnf; printf '\n[ san_names ]\nDNS.1 = unused.dhrubotara.test\n'; } > evil.cnf
q openssl ca -batch -config evil.cnf -extensions branch_client_cert -days 30 -notext -subj "$S/OU=Branch Upload Devices/CN=BR-03" -in evil.csr -out evil.pem
et="$(txt evil.pem)"
grep -q 'CA:FALSE' <<<"$et" && ! grep -q 'evil.example.com' <<<"$et" && ! grep -q 'TLS Web Server' <<<"$et" \
  && pass "PRF-09 CSR asked for CA:TRUE + evil SAN + serverAuth: none copied" || fail "PRF-09 CSR extensions were copied"

# ---------- PRF-10 name constraints ----------------------------------
mk_leaf ext server_cert "$S/OU=Head Office Services/CN=www.example.com" 30 www.example.com
expect_fail "PRF-10 cert for www.example.com (policy script bypassed) fails validation" "permitted subtree violation" -purpose sslserver ext.pem

# ---------- PRF-11 pathlen:0 -----------------------------------------
q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out sub.key
q openssl req -new -key sub.key -subj "/CN=rogue" -out sub.csr
printf '[ v3_sub ]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > sub.ext
q openssl ca -batch -config evil.cnf -extfile sub.ext -extensions v3_sub -days 30 -notext -subj "$S/OU=Rogue/CN=Rogue Sub CA" -in sub.csr -out sub.pem
q openssl x509 -req -in evil.csr -CA sub.pem -CAkey sub.key -days 1 -copy_extensions none -out under-sub.pem
out="$(openssl verify -CAfile $ROOT -untrusted <(cat $ICA sub.pem) under-sub.pem 2>&1)"
grep -q 'path length constraint exceeded' <<<"$out" \
  && pass "PRF-11 leaf under a rogue sub-CA fails (rejected: path length constraint exceeded)" || fail "PRF-11 pathlen :: $(tail -n1 <<<"$out")"

# ---------- PRF-12..13 CRL -------------------------------------------
q openssl ca -config $P/issuing-ca.cnf -revoke br01.pem -crl_reason keyCompromise
q openssl ca -config $P/issuing-ca.cnf -gencrl -out issuing.crl
expect_fail "PRF-12 revoked branch cert with CRL checking" "certificate revoked" -purpose sslclient -crl_check_all -CRLfile root.crl -CRLfile issuing.crl br01.pem
expect_ok   "PRF-12b unrevoked server cert passes full CRL checking" -purpose sslserver -crl_check_all -CRLfile root.crl -CRLfile issuing.crl srv.pem
hours() { local a b; a=$(date -d "$(openssl crl -in "$1" -noout -lastupdate | cut -d= -f2)" +%s); b=$(date -d "$(openssl crl -in "$1" -noout -nextupdate | cut -d= -f2)" +%s); echo $(( (b-a)/3600 )); }
days_of() { local a b; a=$(date -d "$(openssl x509 -in "$1" -noout -startdate | cut -d= -f2)" +%s); b=$(date -d "$(openssl x509 -in "$1" -noout -enddate | cut -d= -f2)" +%s); echo $(( (b-a)/86400 )); }
[ "$(hours issuing.crl)" = 48 ] && [ "$(hours root.crl)" = $((180*24)) ] \
  && pass "PRF-13 CRL lifetimes: issuing 48 h, root 180 d" || fail "PRF-13 CRL lifetimes issuing=$(hours issuing.crl)h root=$(hours root.crl)h"
[ "$(days_of $ROOT)" = 1826 ] && [ "$(days_of $ICA)" = 730 ] && [ "$(days_of srv.pem)" = 90 ] \
  && pass "PRF-13b cert lifetimes: root 1826 d, issuing 730 d, server 90 d (D-04)" || fail "PRF-13b lifetimes root=$(days_of $ROOT) ica=$(days_of $ICA) srv=$(days_of srv.pem)"

# ---------- PCK policy checker ---------------------------------------
PC="bash /pki/scripts/policy-check.sh"
pck() { local n="$1" want="$2"; shift 2; out="$($PC "$@" 2>&1)"; rc=$?
  if [ "$want" = allow ] && [ $rc -eq 0 ]; then pass "$n allowed"
  elif [ "$want" = refuse ] && [ $rc -eq 2 ]; then pass "$n ${out}"
  else fail "$n :: rc=$rc $out"; fi; }
q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ok.key; q openssl req -new -key ok.key -subj "/CN=x" -out ok.csr
q openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.key; q openssl req -new -key rsa.key -subj "/CN=x" -out rsa.csr
q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out p521.key; q openssl req -new -key p521.key -subj "/CN=x" -out p521.csr
q openssl req -new -key ok.key -subj "/CN=BR-01" -out t.csr
hex="$(openssl req -in t.csr -outform DER | od -An -tx1 -v | tr -d ' \n')"
printf "$(sed 's/42522d3031/42522d3039/; s/../\\x&/g' <<<"$hex")" | openssl req -inform DER -outform PEM -out tampered.csr 2>/dev/null
pck "PCK-01 server portal+doctor"                allow  --profile server --csr ok.csr --cn portal.dhrubotara.test --san portal.dhrubotara.test --san doctor.dhrubotara.test
pck "PCK-02 server SAN not on allow-list"        refuse --profile server --csr ok.csr --cn portal.dhrubotara.test --san portal.dhrubotara.test --san wrong.dhrubotara.test
pck "PCK-03 server SAN real-world domain"        refuse --profile server --csr ok.csr --cn www.example.com --san www.example.com
pck "PCK-04 server CN not among SANs"            refuse --profile server --csr ok.csr --cn upload.dhrubotara.test --san portal.dhrubotara.test
pck "PCK-05 branch BR-01"                        allow  --profile branch-client --csr ok.csr --cn BR-01
pck "PCK-06 branch bad CN 'BR-1'"                refuse --profile branch-client --csr ok.csr --cn BR-1
pck "PCK-07 branch cert with host-name SAN"      refuse --profile branch-client --csr ok.csr --cn BR-01 --san portal.dhrubotara.test
pck "PCK-08 RSA key"                             refuse --profile branch-client --csr rsa.csr --cn BR-01
pck "PCK-09 P-521 key"                           refuse --profile branch-client --csr p521.csr --cn BR-01
pck "PCK-10 tampered CSR (signature broken)"     refuse --profile branch-client --csr tampered.csr --cn BR-09
pck "PCK-11 validity above profile maximum"      refuse --profile server --csr ok.csr --cn portal.dhrubotara.test --san portal.dhrubotara.test --days 398
pck "PCK-12 unknown profile 'sub-ca'"            refuse --profile sub-ca --csr ok.csr --cn x

echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL"
[ "$FAIL" -eq 0 ]
INNER
rc=${PIPESTATUS[0]}
echo "log=$OUT"
exit "$rc"
