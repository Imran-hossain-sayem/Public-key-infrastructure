#!/usr/bin/env bash
# =====================================================================
# Extension X3: post-quantum readiness.
#   Part A (live lab, from the tester on the branch WAN): which key exchange the lab negotiates today, that old
#     clients still connect, the TLS 1.2 limit, the measured byte and time cost, and an inventory of the
#     quantum-vulnerable signatures in the served chain. Handshakes and public certificates only.
#   Part B (throwaway, disposable no-network container): FIPS 204 ML-DSA CA chain, a fully post-quantum TLS 1.3
#     handshake, the client-compatibility limit, sizes, and FIPS 204 / FIPS 205 document signatures.
#   bash tests/x3/test-pq.sh
# Log: evidence/raw/X3-pq-<UTC>.log
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
HOSTDIR="$(pwd -W 2>/dev/null || pwd)"
TS="$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p evidence/raw
OUT="evidence/raw/X3-pq-${TS}.log"
ROOT_FP="$(sed -n 's/^ *LAB_ROOT_SHA256: *"\(.*\)"/\1/p' docker-compose.yml | head -n1)"
{
  echo "X3 post-quantum readiness  run=$TS (UTC)"
  echo "------------------------------------------------------------"
  echo "== Part A: live lab (tester on wan-net) =="
  docker compose exec -T -e LAB_ROOT_SHA256="$ROOT_FP" tester bash /tests/x3/pq_live_inner.sh 2>&1 | tr -d '\r'
  echo "== Part B: throwaway rehearsal (no network, tmpfs) =="
  docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
    --mount "type=bind,source=${HOSTDIR}/tests/x3,target=/opt/x3,readonly" \
    --entrypoint bash dhrubotara-lab/pki-tools:local /opt/x3/pq_rehearsal_inner.sh 2>&1 | tr -d '\r'
} | tee "$OUT"
p=$(grep -c '^PASS' "$OUT"); f=$(grep -c '^FAIL' "$OUT")
echo "------------------------------------------------------------" | tee -a "$OUT"
echo "TOTAL  pass=$p  fail=$f   log=$OUT" | tee -a "$OUT"
echo "SUMMARY  pass=$p  fail=$f" >> "$OUT"
[ "$f" = 0 ]
