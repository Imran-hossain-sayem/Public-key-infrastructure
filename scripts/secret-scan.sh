#!/usr/bin/env bash
# =====================================================================
# TC-20: no private key or secret in Git (R9)
#
#   SEC-01  no tracked file contains a PEM private-key block
#   SEC-02  no tracked or committable file has a key/cert/secret extension
#   SEC-03  no commit in the history ever contained a PEM private-key block
#   SEC-04  .gitignore ignores sample key, cert, env and evidence paths
#   SEC-05  no tracked file contains a PKCS#12 / PFX container signature
#   SEC-06  committable-but-untracked files (would be picked up by `git add .`) are clean too
#
# Prints FILE NAMES ONLY, never matching content. Runs on the host (Git Bash).
# Usage: bash scripts/secret-scan.sh
# =====================================================================
set -uo pipefail
cd "$(dirname "$0")/.."

TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/TC-20-secret-scan-${TS}.log"
exec > >(tee "$OUT") 2>&1

PASS=0; FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }

# Built by concatenation so this script never contains a literal key header.
DASH='-----'
PEM_KEY_RE="${DASH}BEGIN ([A-Z0-9]+ )*PRIVATE KEY${DASH}"
BAD_EXT_RE='\.(key|pem|p12|pfx|p8|pk8|jks|keystore|csr|crt|cer|der|crl|pass|passphrase|secret|token)$|(^|/)\.env$|(^|/)\.env\.[^/]+$'

echo "TC-20 secret scan  run=${TS} (UTC)  commit=$(git rev-parse --short HEAD 2>/dev/null || echo none)"
echo "------------------------------------------------------------"

tracked="$(git ls-files)"
untracked="$(git ls-files --others --exclude-standard)"

# SEC-01 ---------------------------------------------------------------
hits="$(git grep -lIE -e "$PEM_KEY_RE" -- . 2>/dev/null || true)"
[ -z "$hits" ] && pass "SEC-01 no tracked file contains a PEM private-key block ($(wc -l <<<"$tracked") files scanned)" \
               || fail "SEC-01 private-key block in: $(tr '\n' ' ' <<<"$hits")"

# SEC-02 ---------------------------------------------------------------
bad="$(printf '%s\n%s\n' "$tracked" "$untracked" | grep -E "$BAD_EXT_RE" | grep -v '^\.env\.example$' || true)"
[ -z "$bad" ] && pass "SEC-02 no tracked or committable key/cert/secret files by extension" \
              || fail "SEC-02 forbidden file types: $(tr '\n' ' ' <<<"$bad")"

# SEC-03 ---------------------------------------------------------------
revs="$(git rev-list --all 2>/dev/null)"
if [ -z "$revs" ]; then pass "SEC-03 no commits yet (history empty)"
else
  hist="$(git grep -lIE -e "$PEM_KEY_RE" $revs -- . 2>/dev/null | sort -u || true)"
  [ -z "$hist" ] && pass "SEC-03 no private-key block anywhere in history ($(wc -l <<<"$revs") commits)" \
                 || fail "SEC-03 private-key block in history: $(tr '\n' ' ' <<<"$hist")"
fi

# SEC-04 ---------------------------------------------------------------
samples=(
  "lab-state/root/private/root-ca.key.pem" "pki/root-ca/root-ca.key.pem" "pki/issuing-ca/issuing-ca.key"
  "nginx/tls/server.key" "branch-client/br-01.p12" "services/pdf-signing/path-01.pfx"
  "pki/issuing-ca/index.txt" "pki/issuing-ca/serial" "pki/issuing-ca/crlnumber"
  "pki/issuing-ca/issuing-ca.csr" "pki/public/root-ca.crt" "pki/public/issuing-ca.crl" "ca-chain.pem"
  ".env" ".env.local" "ca.passphrase" "approvals/keys/approver1.key"
  "evidence/raw/TC-01.log" "uploads/BR-01/sample.json" "services/pdf-signing/samples/report.pdf"
)
notignored=()
for p in "${samples[@]}"; do git check-ignore -q --no-index "$p" || notignored+=("$p"); done
git check-ignore -q --no-index ".env.example" && notignored+=(".env.example(should be tracked)")
[ ${#notignored[@]} -eq 0 ] && pass "SEC-04 .gitignore ignores all ${#samples[@]} sample secret paths (and keeps .env.example)" \
                            || fail "SEC-04 not ignored: ${notignored[*]}"

# SEC-05 ---------------------------------------------------------------
p12=""
while IFS= read -r f; do
  [ -f "$f" ] || continue
  # PKCS#12 files are binary DER: SEQUENCE ... INTEGER 3 (version). Check the first bytes only.
  if [ "$(head -c 1 "$f" | od -An -tx1 | tr -d ' ')" = "30" ] && od -An -tx1 -N 8 "$f" | tr -d ' \n' | grep -q '020103'; then p12+="$f "; fi
done <<<"$tracked"
[ -z "$p12" ] && pass "SEC-05 no PKCS#12/PFX container among tracked files" || fail "SEC-05 possible PKCS#12: $p12"

# SEC-06 ---------------------------------------------------------------
if [ -z "$untracked" ]; then pass "SEC-06 no untracked committable files"
else
  uh="$(xargs -d '\n' grep -lIE -e "$PEM_KEY_RE" -- <<<"$untracked" 2>/dev/null || true)"
  [ -z "$uh" ] && pass "SEC-06 $(wc -l <<<"$untracked") untracked committable file(s) contain no private-key block" \
               || fail "SEC-06 private-key block in untracked: $(tr '\n' ' ' <<<"$uh")"
fi

echo "------------------------------------------------------------"
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
[ "$FAIL" -eq 0 ]
