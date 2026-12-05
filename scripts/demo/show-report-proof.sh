#!/usr/bin/env bash
# =====================================================================
# Independent proof for a signed report, for the faculty demo (B-36).
#
#   bash scripts/demo/show-report-proof.sh R-0002
#
# Uses ONLY public material and plain OpenSSL, not the portal's own verdict:
#   1. take the signer's certificate (public) and the TSA timestamp out of the signed PDF;
#   2. fetch the CA chain and CRLs over plain HTTP from ca.dhrubotara.test, like any relying party (tester box, WAN);
#   3. build the chain to the lab root with `openssl verify` and check the CRL;
#   4. show the CRL entry for this signer: serial, revocation date and reason;
#   5. compare the revocation date with the trusted signing time.
# Prints no key, no password, no patient data.
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
rid="${1:-}"
[[ "$rid" =~ ^R-[0-9]{4}$ ]] || { echo "usage: bash scripts/demo/show-report-proof.sh R-0002"; exit 2; }

# 1. signer certificate (PEM) + trusted timestamp, from the PDF the portal serves
info="$(docker compose exec -T portal-app python -W ignore - "$rid" <<'EOF' | tr -d '\r'
import sys
from asn1crypto import cms, pem
from pyhanko.pdf_utils.reader import PdfFileReader
rid = sys.argv[1]
try:
    s = PdfFileReader(open(f"/reports/signed/{rid}.pdf", "rb")).embedded_signatures[0]
except (FileNotFoundError, IndexError):
    print("ERROR no signed report " + rid); sys.exit(1)
ts = "none"
for a in s.signer_info["unsigned_attrs"] or []:
    if a["type"].native == "signature_time_stamp_token":
        tst = a["values"][0]["content"]["encap_content_info"]["content"].parsed
        ts = tst["gen_time"].native.strftime("%Y-%m-%d %H:%M:%S UTC")
print("TSA_TIME " + ts)
print(pem.armor("CERTIFICATE", s.signer_cert.dump()).decode().strip())
EOF
)"
grep -q '^ERROR' <<<"$info" && { echo "$info"; exit 1; }
tsa="$(sed -n 's/^TSA_TIME //p' <<<"$info")"
cert="$(sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' <<<"$info")"
[ -n "$cert" ] || { echo "Could not read $rid from portal-app (is the lab running? is Docker short of memory?)"; exit 1; }

echo "=== Independent check of $rid (public material, plain OpenSSL) ==="
echo "Trusted signing time (TSA timestamp in the PDF): $tsa"
printf '%s\n' "$cert" | docker compose exec -T tester sh -c '
  cd "$(mktemp -d)" && cat > signer.pem
  curl -s -o chain.pem http://ca.dhrubotara.test/certs/ca-chain.pem
  curl -s -o i.crl    http://ca.dhrubotara.test/crl/issuing-ca.crl.pem
  curl -s -o r.crl    http://ca.dhrubotara.test/crl/root-ca.crl.pem
  echo; echo "--- 1. Who signed it (signer certificate inside the PDF) ---"
  openssl x509 -in signer.pem -noout -subject -issuer -serial -dates -ext extendedKeyUsage | sed "s/^/   /"
  echo; echo "--- 2. Lab root it chains to (compare with the fingerprint from the root key ceremony) ---"
  awk "/BEGIN/{n++} n==2" chain.pem | openssl x509 -noout -subject -fingerprint -sha256 | sed "s/^/   /"
  echo; echo "--- 3. openssl verify: chain + revocation list (CRL from http://ca.dhrubotara.test) ---"
  cat i.crl r.crl > crls.pem
  openssl verify -CAfile chain.pem -CRLfile crls.pem -crl_check_all signer.pem 2>&1 | sed "s/^/   /"
  echo; echo "--- 4. The CRL entry for this signer ---"
  openssl crl -in i.crl -noout -issuer -lastupdate -nextupdate | sed "s/^/   /"
  ser="$(openssl x509 -in signer.pem -noout -serial | cut -d= -f2 | sed "s/^0*//")"
  entry="$(openssl crl -in i.crl -noout -text | awk -v s="$ser" "
      /Signature Algorithm:/ {p=0}
      /Serial Number:/ {p=0; v=\$3; sub(/^0+/, \"\", v); if (toupper(v)==toupper(s)) p=1}
      p" )"
  if [ -n "$entry" ]; then printf "%s\n" "$entry" | sed "s/^ */   /"; else echo "   not on the CRL: the certificate is not revoked"; fi
'
echo
echo "--- 5. How to read it ---"
echo "   * 'certificate revoked' + reason Key Compromise  -> DO NOT TRUST: a thief could have signed it, at any claimed time."
echo "   * revoked for another reason (e.g. Affiliation Changed) AFTER the trusted signing time above -> still GENUINE (D-25)."
echo "   * 'OK' -> chain to the lab root is valid and the signer is not revoked."
echo "   The portal's Verify button applies exactly these rules; this script shows the same facts with plain OpenSSL."
