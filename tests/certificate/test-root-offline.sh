#!/usr/bin/env bash
# =====================================================================
# TC-23: root CA key exposure (R4, R9). Run AFTER the key ceremony.
#
#   RO-01  root-ca container is not running
#   RO-02  root-ca has only the loopback interface and no routes
#   RO-03  Compose definition: network_mode none, profile "ceremony", root-ca-state mounted ONLY by root-ca
#   RO-04  root key exists in root-ca-state, encrypted at rest, file 0400, directory 0700
#   RO-05  no other lab volume holds any root key file; transfer and public volumes hold NO private key
#   RO-06  issuing-ca-state holds exactly one private key (the issuing CA's), encrypted, 0400
#   RO-07  published root certificate == root certificate inside the offline volume
#
# Reads key files only to test the first line (the PEM label) with `grep -q`;
# key material is never printed. Volumes are mounted read-only in throwaway
# containers with --network none.
# Usage (Git Bash, project root):  bash tests/certificate/test-root-offline.sh
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

PROJECT=dhrubotara-lab
IMG=dhrubotara-lab/pki-tools:local
TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/TC-23-root-offline-${TS}.log"
exec > >(tee "$OUT") 2>&1

PASS=0; FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
# Run a command in a throwaway container with the given volumes mounted read-only.
inspect() { local mounts=(); while [ "$1" != "--" ]; do mounts+=(-v "${PROJECT}_$1:/v/$1:ro"); shift; done; shift
            docker run --rm --network none --cap-drop ALL "${mounts[@]}" "$IMG" sh -c "$*"; }
D='-----'
PEMKEY="${D}BEGIN ([A-Z0-9]+ )*PRIVATE KEY${D}"        # built by concatenation: this file must not
ENCHDR="${D}BEGIN ENCRYPTED PRIVATE KEY${D}"      # contain a literal key header (TC-20)

echo "TC-23 root CA offline / key exposure  run=${TS} (UTC)"
echo "------------------------------------------------------------"

# RO-01
docker compose ps --status running --format '{{.Service}}' | grep -qx root-ca \
  && fail "RO-01 root-ca is running" || pass "RO-01 root-ca is not running"

# RO-02
net="$(docker compose run --rm --no-deps -T root-ca sh -c 'echo "if=$(ls /sys/class/net | tr "\n" " ")"; echo "routes=$(ip route | wc -l)"' 2>/dev/null)"
grep -qx 'if=lo ' <<<"$net" && grep -qx 'routes=0' <<<"$net" \
  && pass "RO-02 root-ca interfaces: lo only; routes: none" || fail "RO-02 root-ca network: $(tr '\n' ' ' <<<"$net")"

# RO-03
cfg="$(docker compose --profile ceremony config --format json)"   # --profile: otherwise root-ca is omitted
chk="$(docker run --rm -i --network none "$IMG" jq -r '
  [ (.services["root-ca"].network_mode == "none"),
    (.services["root-ca"].profiles == ["ceremony"]),
    ([.services | to_entries[] | select(any(.value.volumes[]?; .source == "root-ca-state")) | .key] == ["root-ca"]) ] | map(tostring) | join(",")' <<<"$cfg")"
[ "$chk" = "true,true,true" ] && pass "RO-03 compose: network_mode none, profile ceremony, root-ca-state used only by root-ca" \
                              || fail "RO-03 compose checks (netnone,profile,onlyroot) = $chk"

# RO-04
r="$(inspect root-ca-state -- '
  k=/v/root-ca-state/private/root-ca.key.pem
  [ -s $k ] || { echo missing; exit; }
  head -n1 $k | grep -qx -- "'"$ENCHDR"'" && e=enc || e=PLAINTEXT
  echo "$e $(stat -c %a $k) $(stat -c %a /v/root-ca-state/private)"')"
[ "$r" = "enc 400 700" ] && pass "RO-04 root key present, encrypted at rest (PKCS#8 + passphrase), key 0400, dir 0700" \
                         || fail "RO-04 root key state: '$r' (want 'enc 400 700')"

# RO-05
others="issuing-ca-state ca-transfer pki-public nginx-tls branch-01-state branch-02-state tester-state upload-store app-logs nginx-logs"
named="$(inspect $others -- 'find /v -iname "*root-ca*key*" 2>/dev/null')"
pub="$(inspect ca-transfer pki-public -- "grep -rlE -- '$PEMKEY' /v 2>/dev/null || true")"
[ -z "$named" ] && [ -z "$pub" ] && pass "RO-05 no root key file in any other volume; transfer and public volumes hold no private key" \
                               || fail "RO-05 found: ${named} ${pub}"

# RO-06
r="$(inspect issuing-ca-state -- "
  keys=\$(grep -rlE -- '$PEMKEY' /v/issuing-ca-state 2>/dev/null | sort)
  k=/v/issuing-ca-state/private/issuing-ca.key.pem
  head -n1 \$k 2>/dev/null | grep -qx -- '$ENCHDR' && e=enc || e=PLAINTEXT
  echo \"\$(echo \$keys) | \$e \$(stat -c %a \$k 2>/dev/null)\"")"
[ "$r" = "/v/issuing-ca-state/private/issuing-ca.key.pem | enc 400" ] \
  && pass "RO-06 issuing-ca-state holds only the issuing key; encrypted; 0400" || fail "RO-06 issuing-ca-state: '$r'"

# RO-07
fp_off="$(inspect root-ca-state -- 'openssl x509 -in /v/root-ca-state/certs/root-ca.cert.pem -noout -fingerprint -sha256')"
fp_pub="$(inspect pki-public -- 'openssl x509 -in /v/pki-public/certs/root-ca.pem -noout -fingerprint -sha256')"
[ -n "$fp_off" ] && [ "$fp_off" = "$fp_pub" ] && pass "RO-07 published root == offline root (${fp_off#*=})" \
                                              || fail "RO-07 offline='$fp_off' published='$fp_pub'"

echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
[ "$FAIL" -eq 0 ]
