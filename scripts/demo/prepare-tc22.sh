#!/usr/bin/env bash
# =====================================================================
# TC-22 (R8): put two report files on the "doctor's PC" (D-11 b) for a non-technical tester.
#
#   bash scripts/demo/prepare-tc22.sh
#
#   * the GENUINE signed R-0001, copied from the reports volume (since Phase 9a the portal releases a report only to
#     the signed-in patient it belongs to; the patient download path itself is tested in TC-28)
#   * an EDITED copy of it (Haemoglobin 13.5 -> 15.5, changed after signing)
# They are saved as Report-A.pdf and Report-B.pdf in a RANDOM order, so the tester cannot guess from
# the name. The answer key is written only to lab-state/tc22-answer-key.txt (git-ignored): show it to
# the tester only AFTER they have given their answers. Both files are synthetic (fictional patient).
# =====================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
mkdir -p lab-state

echo "==> copying the genuine signed R-0001 and making an edited copy (tester container)"
docker compose exec -T portal-app cat /reports/signed/R-0001.pdf | docker compose exec -T tester sh -c '
  set -e; d=/tmp/tc22; rm -rf $d; mkdir -p $d
  cat > $d/genuine.pdf; head -c 5 $d/genuine.pdf | grep -q "%PDF-" || { echo "ERROR: R-0001 is not a PDF" >&2; exit 1; }
  sed "s/Haemoglobin: 13.5/Haemoglobin: 15.5/" $d/genuine.pdf > $d/edited.pdf
  cmp -s $d/genuine.pdf $d/edited.pdf && { echo "ERROR: edit did not change the file" >&2; exit 1; }
  tar -C $d -cf - genuine.pdf edited.pdf; rm -rf $d' > lab-state/tc22.tar

if [ $((RANDOM % 2)) -eq 0 ]; then A=genuine; B=edited; else A=edited; B=genuine; fi

echo "==> copying them to the doctor's PC as Report-A.pdf and Report-B.pdf"
docker run --rm -i --network none --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
  -v dhrubotara-lab_doctor-inbox:/inbox -e A="$A" -e B="$B" alpine:3.22 sh -c '
  set -e; cd /tmp; tar -xf -
  rm -f /inbox/*.pdf
  cp "$A.pdf" /inbox/Report-A.pdf; cp "$B.pdf" /inbox/Report-B.pdf
  chmod 755 /inbox; chmod 644 /inbox/*.pdf; ls -l /inbox' < lab-state/tc22.tar
rm -f lab-state/tc22.tar

cat > lab-state/tc22-answer-key.txt <<EOF
TC-22 answer key, prepared $(date -u +%Y-%m-%dT%H:%M:%SZ)
Report-A.pdf = $A
Report-B.pdf = $B
(genuine -> expected GREEN "GENUINE"; edited -> expected RED "DO NOT TRUST")
EOF
echo "==> done. Answer key: lab-state/tc22-answer-key.txt (do NOT show it to the tester before the test)."
