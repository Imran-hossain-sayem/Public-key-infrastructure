# Opening the website in your own browser (Chrome or Edge) — D-39

The website normally runs only inside the Docker lab, and the doctor's browser is used to view it (D-11). This
guide lets a team member open https://portal.dhrubotara.test in their own Chrome or Edge on their own PC, with a
normal padlock. TLS is **not** weakened: the browser checks the real lab certificate chain and the CRL.

## How it works
- `site-relay` (Compose profile `chrome`) forwards **127.0.0.1:443** and **127.0.0.1:80** on the PC to nginx. It
  is a plain TCP pass-through: it has no certificate and cannot read the HTTPS traffic. It listens on loopback only,
  so other computers on the Wi-Fi cannot reach it. ISO-02 (TC-24) allows exactly these ports.
- Port 80 is there for `http://ca.dhrubotara.test`, which serves the CA certificates and CRLs, so the browser can
  check revocation. Every other plain-HTTP name redirects to HTTPS.
- Branch uploads (`upload.dhrubotara.test`) still need a branch device certificate (mTLS). A normal PC has none, so
  that site refuses it. That is intended.

## One-time setup (each student on their own PC)
1. **Start the relay**
   ```
   docker compose --profile chrome up -d site-relay
   ```
2. **Add the lab names to the hosts file.** Open Notepad **as administrator**, open
   `C:\Windows\System32\drivers\etc\hosts` (choose "All files"), add this line at the end, and save:
   ```
   127.0.0.1  portal.dhrubotara.test doctor.dhrubotara.test ca.dhrubotara.test
   ```
3. **Trust the lab root certificate (public part only, no key).**
   - Export it (it goes to the git-ignored `lab-state/` folder):
     ```
     docker compose exec -T nginx cat /srv/pki-public/certs/root-ca.crt > lab-state/dhrubotara-lab-root.crt
     ```
     In Git Bash, put `MSYS_NO_PATHCONV=1` in front of that command. In PowerShell, use
     `docker compose cp nginx:/srv/pki-public/certs/root-ca.crt lab-state/dhrubotara-lab-root.crt`, because
     PowerShell 5.1 `>` re-encodes binary output.
   - Double-click `lab-state\dhrubotara-lab-root.crt`, go to the **Details** tab, and check that the **Thumbprint**
     (SHA-1) is `4c2193d5539dfaea03caa30e0c3c10c0a0afdead`. The SHA-256 fingerprint is
     `91:32:B4:5B:2F:BD:B6:7B:4F:11:60:7A:FB:89:A6:97:2E:41:BB:90:2B:AA:40:E8:0B:EE:9A:4B:6E:39:22:29`.
     Stop if it differs.
   - **General** tab → **Install Certificate…** → **Current User** → *Place all certificates in the following
     store* → **Trusted Root Certification Authorities** → Finish → Yes.
4. Close all Chrome windows and open **https://portal.dhrubotara.test** (type `https://`).

## Risk and removal
- While installed, this PC trusts certificates issued under the lab root. The issuing CA is name-constrained to
  `dhrubotara.test`. The root key is offline and passphrase-protected. Install the root for **Current User** only,
  never on a PC that is not yours.
- **Remove it at the end of the semester**, and before the key destruction:
  1. Win+R → `certmgr.msc` → Trusted Root Certification Authorities → Certificates.
  2. Delete *Dhrubotara Lab Root CA R1*.
  3. Delete the hosts-file line.
  4. Run `docker compose stop site-relay`.
