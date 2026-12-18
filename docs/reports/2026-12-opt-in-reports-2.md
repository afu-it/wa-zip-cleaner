# Case Report: Opt-in Reports, 6 to 18 December 2026

**Campaign:** the same WhatsApp lures as the [previous report](2026-12-opt-in-reports.md): disk images in ZIPs that end with the attacker's ManageEngine agent, the IP-guard and Ping32 monitoring agents, UltraViewer, and Defender exclusions.

**Scope:** 130 reports sent by [`wa-zip-cleaner.ps1`](../../wa-zip-cleaner.ps1) (builds .128 to .144) when the PC owner chose to send one.

**Privacy:** reports never hold documents, owner names, PC names, user names or home-network addresses. Since build .143 a report carries a 12-character PC code (a one-way hash of the Windows install ID) so reports from the same PC can be grouped without knowing whose PC it is. No malware samples were collected or uploaded. All file hashes and attacker servers are in [IOCS.md](../../IOCS.md) and [docs/iocs.csv](../iocs.csv).

All times are Malaysia time (UTC+8).

---

## In numbers

| | |
|---|---|
| Reports | 130 (54 Fix, 20 Safe Mode, 56 Scan) |
| Reports with at least one HIGH finding | 71 |
| Items removed or quarantined | 3,261 |
| Most common HIGH findings (reports) | ManageEngine 51, UltraViewer 21, IP-guard 21, Ping32 6, Winos 4 |
| Attacker servers seen live | `192.229.81.104` (5), `134.122.204.75` (2), `101.33.117.120`, `202.61.160.203`, `156.234.7.51` |

## Summary

| Case (reports in order) | What was found | Result |
|---|---|---|
| D5JY2, WLSQP, MHLSA | Fake `%APPDATA%\Kaspersky Total Security\` with a miner and a trojan, next to ManageEngine and IP-guard | Whole folder quarantined since v139. |
| Victim photos, then 7F4EV | Fake `%APPDATA%\Microsoft\Krita\krita.exe` asking for admin again after every No, restarted by Run value `KritaUpdater` | v139 removes Krita; v141 removes any program in its own folder under `%APPDATA%\Microsoft\` that starts itself. |
| GUQYP, 5T8DW, UTY69, DK5YC | IP-guard reporting to `134.122.200.248`, same /16 as the ManageEngine server `134.122.204.75` | Server added in v140. |
| 7FB8U -> SJZV3 -> 4RL8S -> LLZZN | 8 IP-guard Defender exclusions that the registry refused to delete, in normal mode and in Safe Mode | v142 takes ownership of the key first. LLZZN removed all 8, 0 failed. |
| SJZV3 ... FBXDX -> CJ5YV | Ping32 gone, but its `NSecRTX2` auto-start service under `Common Files\NSEC` stayed as a warning | v144 removed it (5 removed, 0 failed); next scan clean. |
| JQ4FF -> JM3SK -> P78TZ | ManageEngine + Ping32; 9 items locked in normal Windows | Safe Mode removed all 9; v144 removed the Ping32 leftovers. Clean. |
| KE4Q2 -> 7XEV6 | ManageEngine live to `134.122.204.75`, UltraViewer | 28 removed online, the 4 locked items in Safe Mode. Clean. |
| TP79N -> A83TF -> MVVGM | ManageEngine + IP-guard found by its code-signing company (v144) | 35 removed online; Safe Mode removed 255 more, 0 failed. Clean. |
| HYNE6 -> 2M3HK | ManageEngine from a VHD opened straight from a ZIP | Safe Mode removed the 7 locked items. |
| KHUTN | 56 Defender exclusions set by policy, UAC off | All 61 items removed, 0 failed. No follow-up scan yet. |

Many other reports were clean scans, or warnings only (AnyDesk or TeamViewer the owner installed, or Defender detections of crack tools).

---

## What we learned

1. **"Locked" is not "failed".** ManageEngine's `MEARWService` and Ping32's `NSecRTS.exe` protect themselves while Windows runs, so online removal always leaves a few items. In every case that sent a follow-up report, the automatic Safe Mode round removed them with 0 failures.
2. **Renamed tools need a second check.** Ping32 survived under the name `NSecRTX2`. Since v144 Ping32, UltraViewer and IP-guard are also matched by the company that signed the file, so a new file name no longer hides them. IP-guard is only removed this way when the PC is personal or already shows the attacker; an office PC with no sign of attack keeps a warning.
3. **The registry can refuse even an administrator.** The attacker locked the Defender exclusion keys. Taking ownership of the key, as the tool already did for ManageEngine, works.
4. **Programs that hide in `%APPDATA%\Microsoft\`.** Fake Krita and Kaspersky folders sat where real installs never go, and the fake Krita kept asking for admin. The rule now covers any program there that starts itself, not just these two names.
5. **The attacker's servers sit close together.** `134.122.200.248` (IP-guard) and `134.122.204.75` (ManageEngine) share a /16, as do the earlier `134.122.128.120` and `134.122.155.183`.

## Still open

- CA863 needs a Safe Mode round; no follow-up report yet.
- KHUTN: no follow-up scan after the 56 exclusions were removed.
- `BUANG.bat` (the recovery-screen cleaner) gave an error when one owner ran it in normal Windows. It is only meant for the Windows recovery screen.
