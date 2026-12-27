# Report

At the end the tool offers to send its maker a report, and after a clean-up also the quarantined program files. Nothing leaves the PC without a Y. Without internet the report is saved on the Desktop.

## Sub-features

- `LAPORAN` sends the findings and the log, with account names, the PC name, e-mail addresses and home or office network addresses taken out first.
- `SAMPEL VIRUS` sends quarantined program files only, never documents, pictures, ZIPs or anything from Downloads, Desktop or Documents.

## How to get to it (user POV)

- Finish a scan without BAHAYA, or a clean-up, and type Y at `Taip Y dan Enter untuk hantar`.
- Press Enter there to send nothing.

## Driving it with verify

Preconditions: `verify launch kena --infected`.

- **Say yes without internet.** Run `verify drive kena 2-CLEAN-BERSIH.bat --answer "Enter je untuk tak hantar=Y"`. The screen says where the report was saved, and the SAMPEL VIRUS offer that follows is declined.
- **Nothing private in it.** Run `unzip -p .lab/pcs/kena/pfx/drive_c/users/klinik/Desktop/Laporan-*.zip | grep -ci klinik`. It prints 0.
- **Say no.** `verify prove clean` declines, and the log says so.
- **Proof.** `2-CLEAN-BERSIH-*.png` and the ZIP's file list.

## Gotchas

- Never point the tool at the real report address. The lab has no internet, which is what makes a Y safe here.
- `tests/run-extra.ps1 -Part 1` sends to a fake server on the same PC and checks what arrives.
