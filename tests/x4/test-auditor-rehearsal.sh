#!/usr/bin/env bash
# =====================================================================
# Extension X4 rehearsal: the REAL issuance auditor (pki/auditor/auditor.sh) against a THROWAWAY CA.
# Disposable pki-tools container, no network, everything on tmpfs: no lab volume is touched, no lab key exists.
#   bash tests/x4/test-auditor-rehearsal.sh
# Log: evidence/raw/X4-rehearsal-<UTC>.log
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
HOSTDIR="$(pwd -W 2>/dev/null || pwd)"
TS="$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p evidence/raw
OUT="evidence/raw/X4-rehearsal-${TS}.log"
echo "X4 issuance-auditor rehearsal  run=$TS (UTC)" | tee "$OUT"
echo "------------------------------------------------------------" | tee -a "$OUT"
docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
  --mount "type=bind,source=${HOSTDIR}/pki/auditor,target=/opt/auditor,readonly" \
  --mount "type=bind,source=${HOSTDIR}/pki/profiles,target=/pki/profiles,readonly" \
  --mount "type=bind,source=${HOSTDIR}/tests/x4,target=/opt/x4,readonly" \
  --entrypoint bash dhrubotara-lab/pki-tools:local /opt/x4/auditor_rehearsal_inner.sh 2>&1 | tr -d '\r' | tee -a "$OUT"
exit "${PIPESTATUS[0]}"
