#!/usr/bin/env bash
# =====================================================================
# Phase 6 rehearsal: PDF signing + timestamp + verification, end to end, with THROWAWAY keys.
#
# Runs the real code (report-sign, services/tsa/tsa.py, services/portal/app/reportcheck.py, the real
# certificate profiles) in a disposable pdf-signer container: --network none (the TSA listens on loopback),
# read-only root filesystem, no Docker volumes; every key lives on a tmpfs and vanishes on exit.
# The real pathologist keys are never involved, so nobody types a password here.
#
#   PDF-R01..R14, TC-13a..e, TC-14a..c, TC-21-pdf  (see tests/pdf/rehearsal_inner.py)
#
# Usage (Git Bash, project root):  bash tests/pdf/test-pdf-rehearsal.sh
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
HOSTDIR="$(pwd -W 2>/dev/null || pwd)"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/PDF-rehearsal-${TS}.log"

docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:rw,exec \
  --mount "type=bind,source=${HOSTDIR}/pki/profiles,target=/pki/profiles,readonly" \
  --mount "type=bind,source=${HOSTDIR}/services/tsa,target=/opt/tsa,readonly" \
  --mount "type=bind,source=${HOSTDIR}/services/portal,target=/opt/portal,readonly" \
  --mount "type=bind,source=${HOSTDIR}/tests/pdf,target=/opt/tests,readonly" \
  -e PYTHONDONTWRITEBYTECODE=1 \
  dhrubotara-lab/pdf-signer:local python3 -W ignore /opt/tests/rehearsal_inner.py > "$OUT" 2>&1
rc=$?
grep -E '^(RESULT|SUMMARY|CMD FAILED|      details)|Traceback|Error' "$OUT" | sed 's/^RESULT //'
echo "full transcript: $OUT"
exit "$rc"
