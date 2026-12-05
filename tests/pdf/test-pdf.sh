#!/usr/bin/env bash
# =====================================================================
# Phase 6: signed PDF reports on the LIVE lab (R8; R7 for revoked signers and stale status).
# A "doctor" is the tester container on the WAN: it gets a signed report and checks it at the portal's /verify page
# (JSON answer for the test; the page shows the same verdict). Since D-40 /verify needs an account: the script makes a
# throwaway doctor account (random password created in the tester, piped, never printed) and deletes it at the end.
#
#   bash tests/pdf/test-pdf.sh before    after R-0001 (PATH-01), R-0002 (PATH-02), R-0003 (PATH-03) are signed:
#        PDF-01  TSA has a certificate, answers on ho-net only, granted tokens logged
#        PDF-02  signing keys: volume mounted only by pdf-signer; keys encrypted + 0600 (only a yes/no leaves the container)
#        TC-13a  genuine R-0001 -> GREEN, signer PATH-01, trusted TSA time
#        TC-13b  byte-edited copy (Hb 13.5 -> 15.5) -> RED content_changed
#        TC-13c  copy edited by an incremental update (text box over the value) -> RED modified_after_signing
#        TC-13d  forged: rogue-CA "PATH-01" signature -> RED untrusted_signer
#        TC-13e  unsigned report -> RED unsigned
#        PDF-03  R-0002 and R-0003 GREEN before any revocation
#   (student) revoke PATH-02 keyCompromise and PATH-03 affiliationChanged
#   bash tests/pdf/test-pdf.sh revoked
#        TC-14a  R-0002 -> RED signer_key_compromised       TC-14b  R-0003 -> GREEN with "signed before" note (D-25)
#        TC-14c  R-0001 control GREEN                       PDF-04  signing with PATH-02 refused
#   (student) gen-crl.sh --test-valid-minutes 3
#   bash tests/pdf/test-pdf.sh stale     TC-21-pdf  genuine R-0001 -> AMBER crl_stale ("status unknown", D-05)
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
stage="${1:-}"
case "$stage" in before|revoked|stale) ;; *) sed -n '2,24p' "$0"; exit 1 ;; esac
TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/PDF-${stage}-${TS}.log"
exec > >(tee "$OUT") 2>&1
PASS=0; FAIL=0
pass() { echo "PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
on()   { local c="$1"; shift; docker compose exec -T "$c" sh -c "$*" 2>&1 | tr -d '\r'; }
jf()   { sed -n "s/.*\"$2\": *\"\([^\"]*\)\".*/\1/p" <<<"$1" | head -n1; }
TT=/tester/trust/root-ca.pem
D=/tester/pdf

# verify <label> <file in tester> <verdict> <reason> [extra grep]
verify() {
  local label="$1" f="$2" want_v="$3" want_r="$4" extra="${5:-}" out v r
  out="$(on tester "python3 /tests/pdf/verify_inner.py check $f")"
  v="$(jf "$out" verdict)"; r="$(jf "$out" reason)"
  if [ "$v" = "$want_v" ] && [ "$r" = "$want_r" ] && { [ -z "$extra" ] || grep -q "$extra" <<<"$out"; }; then
    pass "$label: $v / $r / \"$(jf "$out" headline)\"$( [ -n "$(jf "$out" signer_note)" ] && echo " note: $(jf "$out" signer_note)")"
  else fail "$label: got '$v' / '$r'  $(head -c 400 <<<"$out")"; fi
}
download() {  # download <report id>: copy the signed PDF into the tester (since Phase 9a only the signed-in patient
              # it belongs to can download it from the portal; that path is tested in TC-28)
  docker compose exec -T portal-app cat "/reports/signed/$1.pdf"   | docker compose exec -T tester sh -c "mkdir -p $D && chmod 777 $D && cat > $D/$1.pdf && head -c 5 $D/$1.pdf | grep -q '%PDF-' && echo ok"   | tr -d '' | grep -qx ok
}

echo "PDF report tests  stage=$stage  run=$TS (UTC)"
echo "issuing CRL: $(on issuing-ca 'openssl crl -in /ca/public/crl/issuing-ca.crl.pem -noout -crlnumber -nextupdate' | tr '\n' ' ')"
echo "------------------------------------------------------------"
for r in R-0001 R-0002 R-0003; do download "$r" || { echo "SETUP ERROR: $r is not signed/downloadable yet"; exit 2; }; done
VEMAIL="$(on tester 'python3 /tests/pdf/verify_inner.py setup' | sed -n 's/^EMAIL //p')"
[ -n "$VEMAIL" ] || { echo "SETUP ERROR: verifier account"; exit 2; }
vcleanup() { docker compose exec -T portal-app python -m app.admin delete-user --email "$VEMAIL" >/dev/null 2>&1
             docker compose exec -T tester rm -rf /tmp/pdfv >/dev/null 2>&1; }
trap vcleanup EXIT
docker compose exec -T tester sh -c 'cat /tmp/pdfv/pw; echo' | docker compose exec -T portal-app python -m app.admin \
  create-user --role doctor --email "$VEMAIL" --name "Synthetic Verifier" --password-stdin 2>&1 | tr -d '\r' | sed 's/^/      /'

case "$stage" in
before)
  h="$(on portal-app 'wget -qO- http://tsa:8318/healthz')"
  wan="$(on tester 'curl -s -o /dev/null -w %{http_code} --max-time 3 http://tsa:8318/healthz; echo " exit=$?"')"
  granted="$(on tsa 'grep -c "\"result\": \"granted\"" /tsa/log/tsa-events.jsonl')"
  if [ "$h" = ok ] && grep -q 'exit=[1-9]' <<<"$wan" && [ "${granted:-0}" -ge 3 ]; then
    pass "PDF-01 TSA: ready on ho-net; not reachable from the WAN (tester: $wan); $granted granted timestamps logged"
  else fail "PDF-01 TSA health='$h' wan='$wan' granted='$granted'"; fi
  mounts="$(docker ps -a --filter volume=dhrubotara-lab_pdf-signing-keys --format '{{.Names}}' | grep -v pdf-signer-run || true)"
  # grep -q prints nothing: only the verdict "encrypted"/"NOT-encrypted" leaves the container, never key content
  # (header split in two so the repository secret scan, TC-20, does not see a key header in this file)
  enc="$(docker compose run --rm -T --no-deps pdf-signer sh -c 'L="-----BEGIN ENCRYPTED PRIVATE"; for d in /signing/PATH-*; do
      if grep -qx -- "$L KEY-----" "$d/key.pem"; then e=encrypted; else e=NOT-encrypted; fi
      echo "${d##*/}:$e:$(stat -c %a "$d/key.pem")"; done' 2>/dev/null | tr -d '\r')"
  if [ -z "$mounts" ] && [ "$(grep -c ':encrypted:600$' <<<"$enc")" -ge 3 ] && ! grep -q 'NOT-encrypted' <<<"$enc"; then
    pass "PDF-02 pathologist keys: volume used only by pdf-signer; every key ENCRYPTED and 0600 ($(tr '\n' ' ' <<<"$enc"))"
  else fail "PDF-02 key storage: other containers='$mounts' keys='$enc'"; fi

  verify "TC-13a genuine R-0001 downloaded from the portal" $D/R-0001.pdf GREEN ok '"signer": *"PATH-01"'
  on tester "sed 's/Haemoglobin: 13.5/Haemoglobin: 15.5/' $D/R-0001.pdf > $D/R-0001-edited.pdf; cmp -s $D/R-0001.pdf $D/R-0001-edited.pdf && echo SAME || echo changed" | grep -q changed \
    || fail "TC-13b could not edit the value in the copy"
  verify "TC-13b byte-edited copy (Haemoglobin 13.5 -> 15.5)" $D/R-0001-edited.pdf RED content_changed
  # incremental update and rogue signature: throwaway pdf-signer container, no network, no lab volumes except the tester's files
  docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL -u 0 -v dhrubotara-lab_tester-state:/tester \
    -e PYTHONWARNINGS=ignore --entrypoint sh dhrubotara-lab/pdf-signer:local -c '
    set -e; cd /tmp
    python3 - <<PY
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.generic import pdf_name
w = IncrementalPdfFileWriter(open("/tester/pdf/R-0001.pdf","rb"))
page = w.root["/Pages"]["/Kids"][0].get_object()
a = generic.DictionaryObject({pdf_name("/Type"): pdf_name("/Annot"), pdf_name("/Subtype"): pdf_name("/FreeText"),
  pdf_name("/Rect"): generic.ArrayObject([generic.FloatObject(x) for x in (130, 600, 260, 620)]),
  pdf_name("/Contents"): generic.TextStringObject("15.5"), pdf_name("/DA"): generic.TextStringObject("/Helv 11 Tf 0 g")})
ann = page.get("/Annots", generic.ArrayObject()); ann.append(w.add_object(a)); page[pdf_name("/Annots")] = ann
w.update_container(page); w.write(open("/tester/pdf/R-0001-incremental.pdf","wb"))
PY
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout rr.key -days 5 -out rr.pem \
      -subj "/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)/CN=Dhrubotara Lab Root CA R1" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout rp.key -out rp.csr \
      -subj "/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)/OU=Pathology/CN=PATH-01" 2>/dev/null
    printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation\nextendedKeyUsage=1.3.6.1.5.5.7.3.36\n" > rp.ext
    openssl x509 -req -in rp.csr -CA rr.pem -CAkey rr.key -days 5 -extfile rp.ext -out rp.pem 2>/dev/null
    python3 - <<PY
from pyhanko.sign import signers, fields
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from reportlab.pdfgen import canvas
c = canvas.Canvas("/tmp/u.pdf", pageCompression=0); c.drawString(60, 800, "Dhrubotara Diagnostics Ltd (Lab) - Haemoglobin: 15.5 g/dL - PATH-01"); c.save()
s = signers.SimpleSigner.load("rp.key", "rp.pem", ca_chain_files=["rr.pem"])
signers.PdfSigner(signers.PdfSignatureMetadata(field_name="Sig", subfilter=fields.SigSeedSubFilter.PADES), signer=s) \
  .sign_pdf(IncrementalPdfFileWriter(open("/tmp/u.pdf","rb")), output=open("/tester/pdf/forged-rogue.pdf","wb"))
import shutil; shutil.copy("/tmp/u.pdf", "/tester/pdf/unsigned.pdf")
PY' >/dev/null 2>&1 || fail "TC-13c/d could not build the forged copies"
  verify "TC-13c copy edited by an incremental update (text box over the value)" $D/R-0001-incremental.pdf RED modified_after_signing
  verify "TC-13d forged: rogue-CA certificate claiming PATH-01 and the lab root's name" $D/forged-rogue.pdf RED untrusted_signer
  verify "TC-13e unsigned report" $D/unsigned.pdf RED unsigned
  verify "PDF-03 R-0002 (PATH-02) before any revocation" $D/R-0002.pdf GREEN ok
  verify "PDF-03 R-0003 (PATH-03) before any revocation" $D/R-0003.pdf GREEN ok
  ;;
revoked)
  verify "TC-14a R-0002: signer PATH-02 revoked keyCompromise" $D/R-0002.pdf RED signer_key_compromised
  verify "TC-14b R-0003: signer PATH-03 revoked affiliationChanged AFTER signing (D-25)" $D/R-0003.pdf GREEN ok '"signer_note"'
  verify "TC-14c control: R-0001 (PATH-01 not revoked)" $D/R-0001.pdf GREEN ok
  docker compose run --rm -T --no-deps pdf-signer report-sign make-report --id R-0004 --patient SYN-000004 --pathologist PATH-02 >/dev/null 2>&1
  r="$(docker compose run --rm -T --no-deps pdf-signer report-sign sign --signer PATH-02 --report R-0004 2>&1 | tr -d '\r')"
  if grep -q 'REVOKED. Not signing' <<<"$r"; then pass "PDF-04 signing with revoked PATH-02 refused before any password prompt: $(grep -m1 ERROR <<<"$r")"
  else fail "PDF-04 signing with revoked PATH-02: $r"; fi
  ;;
stale)
  verify "TC-21-pdf genuine R-0001 while the issuing CRL is past nextUpdate" $D/R-0001.pdf AMBER crl_stale
  ;;
esac
echo "------------------------------------------------------------"
echo "verify events (last 3):"; on portal-app 'tail -n 3 /var/log/dhrubotara/verify-events.jsonl' | sed 's/^/      /'
echo "SUMMARY  pass=$PASS  fail=$FAIL   log=$OUT"
[ "$FAIL" -eq 0 ]
