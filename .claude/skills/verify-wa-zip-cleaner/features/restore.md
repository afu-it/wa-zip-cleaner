# Restore

Undo for a clean-up. The user gives the manifest path the clean-up printed, and every file, registry entry and scheduled task goes back.

## Sub-features

- One line per item: Dipulih for files, Registry dipulih, Task dipulih.
- A manifest that does not exist ends with a message and changes nothing.

## How to get to it (user POV)

- Double-click `3-RESTORE-PULIH.bat` and paste the path of `manifest.json`.
- IT staff: `wa-zip-cleaner.ps1 -Restore -Manifest C:\WAZipQuarantine\<date>\manifest.json`.

## Driving it with verify

Preconditions: a PC that has been cleaned.

- **With the journey.** The last line of `verify prove infected` is the restore check.
- **By hand.** Run `verify drive kena 3-RESTORE-PULIH.bat --answer ">=C:\WAZipQuarantine\<date>\manifest.json"`. The screen ends in `Siap. Restart PC.`
- **Proof.** `restore.txt`, and the PASS line that compares every file's SHA-256.

## Gotchas

- Restore puts the stand-in infection back. Delete the PC afterwards.
- Services come back in the registry; real Windows lists them only after a restart.
