# Repair Windows

When the infection (or a "Lite" Windows) left Windows Update off or Windows Security missing, the tool offers to put them back after the result. Each repair waits for a Y.

## Sub-features

- `WINDOWS UPDATE MATI` switches the update services back on and removes the policies that block them, keeping a copy.
- `WINDOWS SECURITY TIADA` repairs Windows 10 with Microsoft's own tool. Files and programs stay. Other Windows versions get advice instead.

## How to get to it (user POV)

- Finish a scan with only AMARAN, or a clean-up, on such a PC. There is no other way in: no file or switch opens these screens.

## Driving it with verify

Preconditions: `verify launch rosak`, then break it with `verify powershell rosak "New-Item C:\WazLab\no-defender; Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv Start 4"`.

- **Both offers.** Run `verify drive rosak 1-SCAN-IMBAS.bat --answer "hidupkan semula Windows Update=Y" --answer "pasang semula Windows Security="`. The first screen ends in `OK  Windows Update hidup semula`, the second is declined.
- **Result.** `verify powershell rosak "(Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv).Start"` prints 3.
- **Proof.** The two screens in the evidence folder of that drive.

## Gotchas

- Do not answer Y to the second question in the lab: the repair downloads from Microsoft, and there is no internet. What happens after Y is only proven up to the command line, by `tests/run-extra.ps1`.
