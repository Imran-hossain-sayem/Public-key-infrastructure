# How to check a Dhrubotara report (for doctors and employers)

*One page. You do not need to install anything or understand certificates.*

Every genuine Dhrubotara report is **digitally signed** by the pathologist who approved it. The signature breaks if
anyone changes even one number after signing. A scanned signature image proves nothing; this check does.

## Check a report in 4 steps

1. Open **https://doctor.dhrubotara.test/verify** in your web browser.
2. Sign in with the account the lab gave you (patients: your own patient account). The page comes back by itself.
3. Press **Browse…** (in some browsers: **Choose file**) and pick the PDF report you received (by e-mail, WhatsApp, download or from the patient).
4. Press **Check report**. Read the coloured box.

## What the answer means

| You see | Meaning | What to do |
|---|---|---|
| 🟩 **GENUINE** | Signed by a Dhrubotara pathologist (for example PATH-01) at the time shown, and **not changed since**. | You can rely on the values. |
| 🟥 **DO NOT TRUST** | Changed after signing, not signed, signed by someone outside the lab, or the pathologist's key was reported stolen. | Do not use the values. Ask the patient for the original report or call the lab. |
| 🟨 **CANNOT CONFIRM NOW** | The check could not be completed right now (for example, the lab's list of withdrawn signatures is out of date). | Call the lab before relying on the report. |

A green box may add a line such as *"Certificate later withdrawn … this report was signed before that and stays
valid."* That is normal after a pathologist leaves the lab. The report is still genuine.

## Good to know

- Check **the file you actually received**. A printout or a photo of a report cannot be checked; ask for the PDF.
- The check page shows the pathologist's code (PATH-01 …), not a scanned signature.
- The patient's details are not stored by the check page. Only the result and a fingerprint of the file are logged.
- In a PDF reader the signature panel may say "validity unknown". That only means your reader does not know
  Dhrubotara's certificate. Use the check page for the answer.

*Lab exercise (CSE487): fictional company, synthetic reports only. `.test` addresses work only inside the lab network.*
