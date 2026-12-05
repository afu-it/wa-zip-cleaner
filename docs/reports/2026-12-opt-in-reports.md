# Case Report: Opt-in Reports, 24 November to 5 December 2026

**Campaign:** WhatsApp lures (disk images in ZIPs, Malaysian and Indonesian finance names) that end with the attacker's own ManageEngine agent, the IP-guard spy agent, DLL sideloading, antivirus-killer drivers and remote-control programs.

**Scope:** the reports sent by [`wa-zip-cleaner.ps1`](../../wa-zip-cleaner.ps1) (builds .111 to .126) when the PC owner chose to send one.

**Privacy:** reports never hold documents, owner names, PC names, user names or home-network addresses; the tool removes them before sending. Reports are named by their 5-letter ID only. No malware samples were collected or uploaded. VirusTotal was used for hash lookups only. All file hashes and attacker servers are in [IOCS.md](../../IOCS.md) and [docs/iocs.csv](../iocs.csv).

All times are Malaysia time (UTC+8).

---

## Summary

| Case (reports in order) | What was found | Result |
|---|---|---|
| WXZB4 ... KZP7R, HQL97 (office) | Attacker ManageEngine with its self-protecting `MEARWService`, IP-guard to `143.92.40.187`, UltraViewer, UAC off | The owner re-ran the tool 6 times over 3 hours without a restart, because a pending Windows update blocked Safe Mode. After a restart, Safe Mode removed 251 items. Clean. Fixed in v121: the tool now restarts the PC itself. |
| BUFU6 -> CDVDQ -> FZXDL -> QK38T | ManageEngine + MEARW, ManageEngineCA root certificates, UltraViewer | Automatic Safe Mode worked first time. Clean in about 25 minutes. |
| WGKLK | ManageEngine kit in `ProgramData\Office02a2`, server `134.122.204.75` | Server added to the attacker list (v122). Safe Mode started; no follow-up report yet. |
| JKSY6 | Lure `.img`, antivirus-killer driver `41jf16aaaa`, `Toolkit.exe` + `yyzybase.dll` sideload live to `143.92.61.212`, ManageEngine live to `156.234.7.51` | 37 items removed online, the rest left for automatic Safe Mode. No follow-up report yet. |
| JGJFE -> 3XU2V -> A687Z, 7G5FR | ManageEngine + IP-guard (`143.92.40.187`), firewall blocking all outgoing traffic | Safe Mode removed 59 items. The firewall block stayed behind, so v125 now restores it. Clean. |
| P8U7T -> PREGL -> J9ZLM | VulcanRAT, ManageEngine, UltraViewer | Safe Mode, then a clean scan. |
| GDJVM -> XBW2F -> 6PYM5 | Winos loader in `Public\Libraries`, lure VHD, UltraViewer, ManageEngine | The owner chose Safe Mode but it never ran; a second run removed the ManageEngine leftovers. UltraViewer was back on the third run, which suggests someone reinstalled it to connect. |
| AU7MZ | ManageEngine + IP-guard (`192.229.81.104`), browser extension loaded from a random folder | Automatic Safe Mode. No follow-up report yet. v126 added the server and the extension rule. |
| KS9AM -> 6SK5B | Lure VHD, ManageEngine, IP-guard (`27.124.9.83`) installed 3 minutes later | Safe Mode removed 258 items. Clean. Server added in v127. |
| ZH2GY -> 7AMHF -> Z6HS7 | Indonesian invoice lure sideload pair, ManageEngine kit in `Public\Downloads\111a` | Safe Mode, then a clean scan. |
| CULP6, YRTPG | Indonesian bank-statement and reconciliation lures, sideload pair in `AppData\Local\<16 hex>` | CULP6 cleaned online. YRTPG went to automatic Safe Mode; no follow-up report yet. |

Many other reports in this period were clean scans, or warnings only (AnyDesk or TeamViewer the owner installed, or Defender exclusions made by a Windows crack tool).

---

## What we learned

1. **ManageEngine's anti-ransomware service protects the attacker.** `MEARWService` blocks stopping and removal even for an administrator. On every PC where it was installed, online removal left 4 items behind (process, service, registry key, folder). Since v118 the tool goes to Safe Mode by itself when this happens. Safe Mode then removed everything on every PC that came back with a follow-up report.
2. **A pending Windows update can block Safe Mode for hours.** One office PC ran the tool 6 times in 3 hours with the same process ID, so it was never restarted. Since v121 the tool offers to restart the PC itself (type R) and runs again after sign-in.
3. **IP-guard keeps appearing minutes after ManageEngine.** Four new IP-guard servers (`143.92.40.187`, `192.229.81.104`, `192.229.87.179`, `27.124.9.83`) were found on victim PCs. Any IP-guard found within 30 days of the attacker's ManageEngine is now treated as the attacker's, whatever its server.
4. **The attacker leaves settings behind.** Firewall set to block all outgoing traffic, UAC off, Windows Update off, and Defender exclusions. Since v125 the firewall is restored on an attacked PC.
5. **Indonesian-language finance lures.** File names such as `Laporan_Rekonsiliasi_*`, `Ringkasan_Faktur_Pemasok_*` and `Rekap_Mutasi_Akun_*` arrive with a signed NetEase `webview_support.dll` beside a renamed program, hidden in `AppData\Local\<16 hex characters>`. The tool catches the folder shape, so new file names are caught too.

## Still open

- No Safe Mode follow-up report yet from WGKLK, JKSY6, AU7MZ, YRTPG, GXVWW, MP8U5 or ZRDWK.
- UltraViewer returning on GDJVM's PC: the owner should ask who installed it.
