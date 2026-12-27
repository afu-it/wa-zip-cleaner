---
name: verify-wa-zip-cleaner
description: "Runs the real WA-ZIP Cleaner on made-up Windows PCs on this Mac and proves that it removes a planted infection and leaves a clean PC alone. Use after any change to wa-zip-cleaner.ps1, a .bat launcher or a detection rule, to see a screen as a clinic worker sees it, or to show that an old version had a bug."
---

# Verify WA-ZIP Cleaner

`scripts/verify` gives each run its own small Windows PC: a Wine folder with a C: drive, PowerShell 7, and stand-ins for the parts of Windows that Wine lacks. It double-clicks the real `.bat` files, types the answers, and keeps the screens. The infection is `tests/simulate-infection.ps1`: text files and copies of harmless programs under the names the malware uses. Programs inside a PC have no internet, cannot read `/Users` and can write only to that PC's folder.

Paths below are from the repo root. `verify` stands for `.claude/skills/verify-wa-zip-cleaner/scripts/verify`.

## Launch

- `verify setup` downloads the pinned tools into `.tools/` and builds the PC template (30 seconds; about 2 GB the first time). It needs a Mac with Apple silicon, Rosetta 2 and 10 GB free.
- `verify launch <pc>` makes a PC with ordinary clinic files. `--infected` plants the infection too. It is ready when the command returns.

## Doctor

`verify doctor` checks that Windows programs run and that the inside has no internet. `verify doctor <pc>` also checks that the PC has the cleaner from this checkout. Launch a new PC after every edit.

## Drive

- `verify prove` is the whole journey on fresh PCs (4 minutes). `verify prove clean` and `verify prove infected` run half of it. `--tool <file>` uses another version of the cleaner; one from before December 2026 also asks a question, so add `--answer "Type 1 = office, 2=2"`.
- `verify drive <pc> <file.bat> --answer "QUESTION=TEXT"` runs one starter file and types TEXT when QUESTION appears.
- `verify powershell <pc> "<command>"` runs a command inside, to break something first or to look afterwards.
- `verify suite run-e2e`, or `run-extra-1` to `run-extra-4`, runs a suite from `tests/` inside a fresh PC.
- `verify map` compares [the feature map](./features/README.md) with the tool's own screens, starter files and switches. `./check` runs it too.

Read the feature file before you drive a feature.

## Evidence

Each drive writes to `.lab/evidence/<date-time>/`: the whole screen text, one picture per screen, and `result.txt` with the PASS and FAIL lines. Open the pictures before you say what they show. A proof needs the file hashes as well as the screen, and `prove` compares them.

These need real Windows, where the `e2e` jobs in `.github/workflows/test.yml` run the same suites:

- Windows PowerShell 5.1 itself. The lab has PowerShell 7; `./check` looks for 5.1 problems by reading the code.
- The restart into Safe Mode, and files Windows keeps locked.
- Defender, scheduled tasks, mounted disks, event logs and signatures. `scripts/WinStandIns.psm1` answers for them from files in `C:\WazLab`.
- The UAC prompt. In the lab the user is already an administrator.

## Cleanup

`verify cleanup <pc>` or `verify cleanup` switches the PCs off and deletes them. The evidence and the template stay. To remove everything, delete `.lab/` and `.tools/`.

## Helpers

- `scripts/build-host.ps1` builds `LabHost.cs` into the `powershell.exe` and `curl.exe` that the PCs use. `verify setup` calls it.
- `scripts/lab.sb` is the sandbox around every program in a PC.
- `scripts/map-check.ps1` is `verify map`.
