# Scan

The user double-clicks one file. The tool says what it will do, scans in eight steps, and ends in one of three results: PC BERSIH (green), AMARAN (yellow, only warnings) or BAHAYA (red). A scan changes nothing.

## Sub-features

- `APA AKAN JADI` tells the user what will happen before anything runs.
- `IMBASAN` shows eight steps, each with BERSIH, PERIKSA or BAHAYA and a count.
- `KEPUTUSAN` lists each finding with its meaning (Maksud) and what to do (Buat).

## How to get to it (user POV)

- Double-click `MULA-SINI.bat`, which offers to clean afterwards.
- Double-click `1-SCAN-IMBAS.bat`, which only scans.
- Type `irm waz.afuit.dev | iex` in PowerShell, which runs `run.ps1`.
- IT staff: `wa-zip-cleaner.ps1 -ReportPath C:\log` chooses where the log goes, and `-Owner Office` keeps the company's own remote tools as warnings.

## Driving it with verify

Preconditions: baseline.

- **Clean PC.** Run `verify prove clean`. It scans, then also runs the clean-up. Three lines matter: PC BERSIH, and no file changed among about 1800, which include the look-alikes of past false alarms from `tests/plant-clean.ps1`.
- **Infected PC.** Run `verify launch kena --infected` and `verify drive kena 1-SCAN-IMBAS.bat`. KEPUTUSAN ends in `60 BAHAYA, 3 AMARAN` or close to it, and the files are still there.
- **Proof.** `clean-scan-*.png` in the evidence folder: every step green.

## Gotchas

- A number that changes between versions is normal. A BAHAYA on the clean PC never is.
- `run.ps1` downloads the published tool, so the lab cannot run it (no internet). `./check` covers its syntax and Windows PowerShell 5.1 compatibility, nothing covers the download itself.
