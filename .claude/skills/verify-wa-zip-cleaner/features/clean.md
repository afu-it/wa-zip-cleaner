# Clean

After a BAHAYA result the user types Y. The tool stops the malware, moves its files to `C:\WAZipQuarantine`, exports and removes its registry entries, services and tasks, and says what to do next. What Windows will not let go is removed after an automatic restart into Safe Mode.

## Sub-features

- `LANGKAH SETERUSNYA` shows OK or the reason for each item, KUARANTIN SIAP with the manifest path, and the advice that follows from what was found.
- `SAFE MODE AUTO` announces the restart when something stays locked, came back, or protects itself.
- `PAKSA BUANG` asks for a 1 before Safe Mode, only when the automatic one did not run last time.

## How to get to it (user POV)

- Type Y at the end of `MULA-SINI.bat` or of the PowerShell command.
- Double-click `2-CLEAN-BERSIH.bat`, which runs `wa-zip-cleaner.ps1 -Fix` without asking.
- Type 1, then Enter, on the PAKSA BUANG screen.
- The tool itself: `-SafeAuto` is how it starts in Safe Mode.
- IT staff: `-QuarantineRoot D:\Q` moves the quarantine folder. `-Owner Personal` and `-RemoveManageEngine` force what is already the default.

## Driving it with verify

Preconditions: baseline.

- **Whole journey.** Run `verify prove infected`. It answers Y, then checks that every planted bad file is gone from its place and in quarantine byte for byte, that no good file changed, that a second scan has no BAHAYA, and that restore brings everything back.
- **By hand.** Run `verify launch kena --infected`, then `verify drive kena MULA-SINI.bat --answer "Taip  Y  dan tekan Enter=Y"`. Look for `KUARANTIN SIAP`.
- **An old mistake.** Run `git show <commit>:wa-zip-cleaner.ps1 > old.ps1` and `verify prove infected --tool old.ps1`.
- **Proof.** `infected-scan-and-Y-*.png`, `infected-scan-and-Y.txt` and `result.txt`.

## Gotchas

- The PC still holds `KafanInputService.exe`, `Thunder.exe` and `WebDriver.dll` afterwards. They are genuine programs the attackers borrow, and they do nothing without the fake DLL that was removed.
- A locked file is not enough to reach Safe Mode: Windows is told to delete it at the next restart, and the item says DIKUNCI.
- `SAFE MODE AUTO` is proven up to the restart by `verify suite run-extra-4`. The Safe Mode run itself needs real Windows, and nothing covers `PAKSA BUANG`.
