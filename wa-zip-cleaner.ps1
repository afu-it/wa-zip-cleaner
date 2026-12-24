<#
.SYNOPSIS
  WA-ZIP Cleaner: scan and clean Windows PCs infected by the WhatsApp
  "Click here to view" ZIP malware (Winos4.0 / ValleyRAT family).
  Pengimbas & pembersih malware ZIP WhatsApp (keluarga Winos4.0 / ValleyRAT).

.DESCRIPTION
  Default mode only SCANS and changes nothing.
  -Fix      : quarantine what was found (files moved, registry exported first).
  -Restore  : undo a previous -Fix using its manifest.
  -Owner    : Office keeps ManageEngine, IP-guard and remote tools as warnings (for IT staff only). Not asked any more:
             without it the tool removes them on every PC (AFU, Dec 2026).

  Mod asal hanya MENGIMBAS, tiada apa diubah.
  -Fix      : kuarantin apa yang dijumpai (fail dialih, registry disalin dulu).
  -Restore  : undur -Fix yang lepas guna manifest.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\wa-zip-cleaner.ps1
  powershell -ExecutionPolicy Bypass -File .\wa-zip-cleaner.ps1 -Fix
  powershell -ExecutionPolicy Bypass -File .\wa-zip-cleaner.ps1 -Restore -Manifest C:\WAZipQuarantine\20261022-2100\manifest.json
#>
[CmdletBinding()]
param(
  [switch]$Fix,
  [switch]$RemoveManageEngine,
  [ValidateSet('Office', 'Personal')][string]$Owner = '',
  [switch]$Restore,
  [string]$Manifest,
  [string]$QuarantineRoot = "$env:SystemDrive\WAZipQuarantine",
  [string]$ReportPath,
  [switch]$SafeAuto
)

$ErrorActionPreference = 'Continue'
$Version = '2026.12.24.150'

# 32-bit PowerShell on 64-bit Windows sees SysWOW64 as System32: no bcdedit.exe or netcfg.exe there, so automatic
# Safe Mode could never be set up (WAZ-B6PDP, Nov 2026: seven tries). Run again in 64-bit PowerShell, same arguments.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $PSCommandPath) {
  $ps64 = Join-Path $env:windir 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
  if (Test-Path -LiteralPath $ps64) {
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    foreach ($k in $PSBoundParameters.Keys) {
      $v = $PSBoundParameters[$k]
      if ($v -is [System.Management.Automation.SwitchParameter]) { if ($v.IsPresent) { $a += "-$k" } } else { $a += "-$k"; $a += "$v" }
    }
    & $ps64 @a
    exit $LASTEXITCODE
  }
}
if ($env:WAZIP_TEST_BITNESS) { Set-Content -LiteralPath $env:WAZIP_TEST_BITNESS -Value "$([Environment]::Is64BitProcess) $Owner $Fix"; exit 0 }

# ---------------------------------------------------------------- IOCs ---
# Known bad files (SHA-256). Sizes let us skip hashing unrelated files.
$KnownBad = @(
  @{ Sha = '550d08c8459ef11e6177309526c0738848d064f7de5c91e0760255fc93159f99'; Size = 3141543;  Name = 'Lure ZIP (Click here to view*.zip)' }
  @{ Sha = '053432539a408652f1104aad3c9c4d72d9e68f530f509aa5c982c75451f71958'; Size = 18919424; Name = 'Lure VHD (Click here to view*.vhd)' }
  @{ Sha = '539b49f6ddfa070d25adbd8cd47c10bbba5cacf5bf27fddfe89d96f0c729b2fb'; Size = 3361792;  Name = 'Winos4.0 stager (fake rime.dll)' }
  @{ Sha = '12b9470634bb7f76419c70ee9a510147cd6bcfce920f2abee5afdd13901b383d'; Size = 6076;     Name = 'Encrypted payload (.dat)' }
  @{ Sha = '46883bc25c77678f60c1b836f4c438d87158c9af6b229f533522f635a0d5276e'; Size = 93664;    Name = 'AV-killer driver ZyArk.sys (Baidu BdArKit, abused)' }
  @{ Sha = 'c1e184615241fe69db3bf4093a22c7c0bf5d6072d2f51e558142b844e871084f'; Size = 5242880;  Name = 'SilverFox loader active_desktop_render_x64.dll (Pelagos, KuGou variant)' }
  @{ Sha = '38e37bdef23d31ca49c2b72effd4d46ab617b86a5227343a3e407cfb7af92971'; Size = 6787333; Name = 'Lure ZIP 20260921125639-A901C2F58FFEBD.zip (Triage, Sep 2026)' }
  @{ Sha = '9524d7051fde6bfcfb8a90c305994e66df20686bd06cdfa9173149db9eb05467'; Size = 6966908; Name = 'Lure ZIP 20260928011445-82407B6DADBFA0.zip (Triage, Sep 2026)' }
  @{ Sha = '88e32dfea6c94b16a89e9c3b66a01f5bc1c99b4abddb48060cbe5c06b77907d3'; Size = 2619192; Name = 'ValleyRAT dropper L3914012809.exe (Triage, Sep 2026)' }
  @{ Sha = 'ff5c63c88e165d842ca962c442dc6199e56f544b00d24c0580783771814f456e'; Size = 8263680; Name = 'ValleyRAT loader pdfcorE8.dll (Triage, Sep 2026)' }
  @{ Sha = '4dfce433a8cea1829fc8fc9d7284cb5fdb332695413923a7fa1b702fd637bcb3'; Size = 12928233; Name = 'Lure ZIP PDF_<Japanese name>.ZIP (Triage, Sep 2026)' }
  @{ Sha = '7aad062881f577d7bb560bb7288800a29e041b11b3aef3c0103d08659e894c5e'; Size = 3950592; Name = 'Lure disk image DX03_702A.img (Triage, Oct 2026)' }
  @{ Sha = '743cc997baf10e3a072cd5dc6d724b1127b59c4d201524eaab3df0ccde6cbd35'; Size = 1610752; Name = 'ValleyRAT loader desk_compositor_x64.dll (Triage, Oct 2026)' }
  @{ Sha = '7eca6ff78c9a067293de9ac651b8f1292acc5f098e8e97dcafa1bdef9b8a61c2'; Size = 108928; Name = 'ValleyRAT launcher, Chinese HR-notice name (Triage, Oct 2026)' }
  @{ Sha = '633700324ad7abdf0fcaee0498e4d3bef9093c51ee4d611e02303e0f8f1a58e2'; Size = 1559216; Name = 'ValleyRAT stage 2 exe (Triage, Oct 2026)' }
  @{ Sha = '25a87693ff2e67858bb5379f7f30092b1eba127307b0bcf24029d04911b6ebbe'; Size = 4444160; Name = 'Lure disk image, Japanese tax-report name (Triage, Sep 2026)' }
  @{ Sha = 'c09d9caef509f0f6001f1d3e3bb7f71d57aa77b7bfa751e198fe12c317cb77f2'; Size = 450192; Name = 'ValleyRAT launcher, Japanese tax-report name (Triage, Sep 2026)' }
  @{ Sha = '42f21f4389db441c9b57b765320ba628673bd9856002bb20f0359bfd783d48a9'; Size = 463904; Name = 'Encrypted payload _Top.dat (Triage, Sep 2026)' }
  @{ Sha = 'c5d9b6e889ac776410b9e70930bc12afa202843d8ec2aa971204c416a3251c76'; Size = 35896; Name = 'Encrypted payload _Bottom.dat (Triage, Sep 2026)' }
  @{ Sha = '29f67c17b528a877949878a3d0453a34c6f5eee7d872edd33c0996b057b56258'; Size = 726016; Name = 'Encrypted payload _Driver.cnf (Triage, Sep 2026)' }
  @{ Sha = '65662fbfee31784502f46a4ea3cf58a5146d6f6299b40391cd71c9fc67e3e621'; Size = 7107; Name = 'WhatsApp VBS lure Statement of Debt(30K).vbs (MyCERT MA-1464)' }
  # More VBS lures of the same campaign (Hive Pro TA2026174, 23 Jun 2026, from Securelist); sizes from VirusTotal, 7 Nov 2026.
  @{ Sha = '09cfe9dbd75095b17ccea62466ff128279e54a0d501587ec9c5b992b987b5784'; Size = 10145; Name = 'WhatsApp VBS lure Debt Note (2).vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '03402dbfc9ccfe612c37405bbcf072c9c07273fe4f77e82f8238a31d0040094d'; Size = 5067; Name = 'WhatsApp VBS lure Applicationform1.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = 'b798fcbc54e84c03ac2b7be97d016d05f04cd754db36dd5c6cfbf3aedd0b7dff'; Size = 6714; Name = 'WhatsApp VBS lure Extrato de Conciliacao.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = 'f10dae1863e89f72adf8ba913b8a9fa898e6a430430098722e62600a2d4e94a4'; Size = 7107; Name = 'WhatsApp VBS lure Statement of Debt(29K).vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '1f92da4c68b8c88edf6e055ef75efd1dcf55296e252545f5782880f6556564d4'; Size = 7094; Name = 'WhatsApp VBS lure Outstanding Payment List.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '6169aee26b75b486018e4fd10a2ec8d67de7d382c9f2900f2b8d78ea0c1cda33'; Size = 10144; Name = 'WhatsApp VBS lure billing statement (2).vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = 'cca9c3f98c6552a7b52132b4fb3d969db5c743b7e663e630d37ce8b2f619c30a'; Size = 10142; Name = 'WhatsApp VBS lure Statement of Debt(A).vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '0d3d531a8fae455a0676ef4408a683c8af0671fd589bb6106aff4637439d73a7'; Size = 7146; Name = 'WhatsApp VBS lure Financial Reports(C1).vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '452259dc297f56cf22c7932e8fbcefe821ef9c3127134074fae585f89355d397'; Size = 6971; Name = 'WhatsApp VBS lure (no lure name) (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = 'a95ee5a8c40c7705f1612335f3e4f4fcd8a28692095c04e0d48f7a6e77caa42b'; Size = 27253; Name = 'WhatsApp VBS lure Outstanding Balance Sheet(A).vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '3140c5bee192b0f125e188451a68b82199ee551dbab78c92d04711588c400669'; Size = 20694; Name = 'WhatsApp VBS lure (no lure name) (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '2223cc6687d89a5273041e5410948a852536ed8b63d67a8cec9e0fdae884cb64'; Size = 72856; Name = 'WhatsApp VBS lure Penyata bank.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = 'f37d677ad936d6409e64a3ecc9f3685c455826db3dabbf21e8c54eb01ebd9128'; Size = 41784; Name = 'WhatsApp VBS lure Account Statement(13K) (2).vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '01f1eb07125db5de0c2362afc777aa015f136feabd769628f01d01ac6472646c'; Size = 12538; Name = 'WhatsApp VBS lure (no lure name) (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '02a7db29d35cf01ed94b6dfb14a7026bb2906d8fa9a99ef801040c52284cceb1'; Size = 6494; Name = 'WhatsApp VBS lure Bitte fullen Sie das Formular fur Umsatzsteuer-Nullsatz-Verkaufe aus..vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = 'd36f50ecfb6a9104f235df7aefdbddab699495532ede9c79ef1a577dce359a90'; Size = 61809; Name = 'WhatsApp VBS lure Account Statement.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = 'cff48752738313b9cb36bb381bbd415ac7d2e8395387b972460b58983af68fb7'; Size = 7050; Name = 'WhatsApp VBS lure Statement of Account(O).vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = 'ae44ee4b40c478c109e795c328812d9ebb82750233cf18d0dd3ac1d4518a08c6'; Size = 7062; Name = 'WhatsApp VBS lure Sila semak bil anda..vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '99681a15717aedb8f3d2df119d313334442f8505869866f8bfdabd54dd7c8ac3'; Size = 7078; Name = 'WhatsApp VBS lure Sila semak bil anda..vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '69efbea795491bdac117a299f18977f1e2968a06e7cd3a11f6366169d7214b04'; Size = 7149; Name = 'WhatsApp VBS lure (no lure name) (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '4195efdeb8833f17e545d1e46bfcbfa634382a5efe5696cedc24043c9e116372'; Size = 4522; Name = 'WhatsApp VBS lure (no lure name) (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '3a18072502c440c51cf8bf42f21fa6fa3216788982892868380c04818fb61291'; Size = 7042; Name = 'WhatsApp VBS lure (no lure name) (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '1c5e88505728e1b11507fe7d6672eb89de200bd45c79030fe60edae2a17b69cf'; Size = 5337; Name = 'WhatsApp VBS lure dfjieya.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '3c9cc5b72fdd0a52fcecae8c5b952933163527599a15189a01ded39a1a8609e4'; Size = 5332; Name = 'WhatsApp VBS lure 0lf.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '5adf130842c88d6b732def0f5fd1be2a889a3f7dfbc5af5ff7438374f3ded233'; Size = 10396; Name = 'WhatsApp VBS lure iowepv.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '27b5cea842c0add3cb0d7a106ee190eda65201e45cfcfd20f340fd26d1290118'; Size = 9450; Name = 'WhatsApp VBS lure btksfmsi.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '07f4130e0a52e8c63d8c3dcc989eb185161ea917a9c45900692fdf031af13ab1'; Size = 8990; Name = 'WhatsApp VBS lure home3.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '845d8887ec023255c9896d1644c821168c33b5e8426519228ab3003715fe19dc'; Size = 5510; Name = 'WhatsApp VBS lure zipats.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '50c74b468c217776b8890b841baefec8b196b14083a7873a9201c838a8e4c90a'; Size = 6400; Name = 'WhatsApp VBS lure 1122.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '76d351946565aed51b1cb8361097ca5e7d9a6d281300a188cfa8aff9b6845234'; Size = 2863; Name = 'WhatsApp VBS lure payload_1.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = 'be532be5beac3c7656654628cc557e546aea3ee47c0046428a53d23ac58875d1'; Size = 2883; Name = 'WhatsApp VBS lure sac8.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = 'c30408b75ebc58d15f2766db15e3789dbf2909b0d71c99a13499e25270c275ee'; Size = 38365; Name = 'WhatsApp VBS lure 6oy.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '28292b9822d83e28c0a5bb3befdd5b188be351314e9b3a1c2740702722999cfa'; Size = 6403; Name = 'WhatsApp VBS lure kof.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '4a1b69a8ab51378c1e36c5d9944c4a345e0502cb8cfe2ab7fd9a9496553b02c6'; Size = 31554; Name = 'WhatsApp VBS lure zip_bloy.vbs (Hive Pro / Securelist, Jun 2026)' }
  @{ Sha = '3fb74a2ca0526e34eafa9060f4a548d6c60b79966f4ff9facf47098a3a0391e3'; Size = 6899; Name = 'WhatsApp VBS stage 2 spsx.vbs' }
  @{ Sha = 'c26a0e6c06cfaff5680d6ce03a1028dfe04259f0c568904dc6e3d6764a9951b1'; Size = 1193; Name = 'WhatsApp VBS stage 2 run.vbs' }
  @{ Sha = '3d1a86ad729817d85377f59c3d5dcc67ba59af9824ae64aea8e626f6a4956d52'; Size = 1592; Name = 'ManageEngine silent installer setup1.vbs' }
  # WAZ-BAQKX (Dec 2026): stealer kit in systemprofile\AppData\Roaming\Microsoft\Windows\System, Run value 'WindowsUpdate' + Defender exclusion.
  @{ Sha = 'f01a727e7cc16032cb7c885da51905b3f49daf998eb69d760b7c4206ceaf282d'; Size = 46592; Name = 'Stealer loader svchost.exe (systemprofile System folder, WAZ-BAQKX)' }
  @{ Sha = 'b617a7a0b6727bd5d4d665fc7764066224d12847c65d350611536f5777688b41'; Size = 17408; Name = 'Stealer client.exe (systemprofile System folder, WAZ-BAQKX)' }
  @{ Sha = '1640ca2f4e37498b4848274f34332bcbe3cab91ede6fb5fe668b63055e654855'; Size = 11264; Name = 'Clipboard stealer clipper.exe (WAZ-BAQKX)' }
  @{ Sha = '042ad9e02428b52bfb57c0785f0f83c3df093e22353f29b88291c86e97f043b2'; Size = 10752; Name = 'Keylogger keylogger.exe (WAZ-BAQKX)' }
  @{ Sha = '7d266ee06799032bbd627e19d5dedeeb099deb9666d2557e487599dcd146e8bd'; Size = 32869697; Name = 'ManageEngine installer kit alOffic.zip / temp.zip' }
  @{ Sha = 'a8000f6bcf5b22fa1b27ca1901f743fe252cfae95b33aab58ac8f70e6755abb4'; Size = 32869803; Name = 'ManageEngine installer kit lose.zip' }
  @{ Sha = '74e58a7dc7b4d2395175bc4c46dd806ab5b7d0e8131944e953e2f73a2ab925dd'; Size = 900; Name = 'SORVEPOTEL lure COMPROVANTE_*.zip' }
  @{ Sha = '177bf59f3566ba84a15dfb29a944d256fd65f490f6e5b45b6c313eab60f31d8d'; Size = 1041; Name = 'SORVEPOTEL shortcut COMPROVANTE_*.lnk' }
  @{ Sha = '03f24d66323fd63b5f675dc48bb413ac688f93f55cd6ea1f72342cec7b795961'; Size = 32869803; Name = 'ManageEngine installer kit ffice.zip (WhatsApp VBS campaign, Triage)' }
  @{ Sha = '595d90dde0e74566397cffb01d51035336cca27124bea81f3c07179ed221a771'; Size = 32869805; Name = 'ManageEngine installer kit ficeo.zip (WhatsApp VBS campaign, Triage)' }
  @{ Sha = '6065297689a5072e649970a7b59cadb2201a257cd11261d361e884cda63d74d5'; Size = 32869794; Name = 'ManageEngine installer kit baollaaa.zip (WhatsApp VBS campaign, Triage)' }
  @{ Sha = 'd73ae223669bea2ffbb614fa947bc076a4d26894a0de87b1f0a9b64deddf678f'; Size = 32869800; Name = 'ManageEngine installer kit sunlloo.zip (WhatsApp VBS campaign, Triage)' }
  @{ Sha = 'e8e133c761d5aac5af8525286185dae8efe5963ebcd1eed8521682dce4713a8e'; Size = 32869690; Name = 'ManageEngine installer kit chrmgolm.zip (WhatsApp VBS campaign, Triage)' }
  @{ Sha = 'e7d45a098c6f6cc6f3732342a04a1623fd1600cbf89ed8b40ecff60a9550299e'; Size = 32869689; Name = 'ManageEngine installer kit LocOffice.zip (WhatsApp VBS campaign, Triage)' }
  @{ Sha = '3cd7b59ce013f160b2184c1c01c043a1e3be6b45e1f68fa87ced7d8782ab7517'; Size = 32869797; Name = 'ManageEngine installer kit 8aa.zip (WhatsApp VBS campaign, Triage)' }
  @{ Sha = '03643c2de44d47baf485ac13ef19ccd5fa57872b0b54fcc51e92bb1da102dd83'; Size = 32869812; Name = 'ManageEngine installer kit Lfic11e.zip (WhatsApp VBS campaign, Triage)' }
  @{ Sha = 'ef29a493709ee78d1e27d8146b7315b3a6f673e6f770696993b7712dab2b78e0'; Size = 32869796; Name = 'ManageEngine installer kit azhu.zip (WhatsApp VBS campaign, Triage)' }
  @{ Sha = '548736f279070da7d9c4681768e915dc5e8771980c90dd523389acd13871cc64'; Size = 32869799; Name = 'ManageEngine installer kit kioop.zip (WhatsApp VBS campaign, Triage)' }
  @{ Sha = 'fddab5f43dbec60c3a1820567319718a3054fa9a4417b589c4ffbfaa2b4a5691'; Size = 32869795; Name = 'ManageEngine installer kit xiaox.zip (WhatsApp VBS campaign, Triage)' }
  @{ Sha = 'c232666d44d6b4b22ec8f0b84fd9f3bf7d3a06fec40247c88e1f2b0784b75854'; Size = 32869799; Name = 'ManageEngine installer kit .bin (WhatsApp VBS campaign, Triage)' }
  @{ Sha = 'd32c6269361615085cf996dd14e0b2c0a07bd5c20dd6e384da55d79bb7a064b9'; Size = 32869805; Name = 'ManageEngine installer kit .bin (WhatsApp VBS campaign, Triage)' }
  @{ Sha = 'b988bc34d240204a586504d73a04b82e70fa71fab93e26ee85ca89cc1d26ffb8'; Size = 32870031; Name = 'ManageEngine installer kit .bin (WhatsApp VBS campaign, Triage)' }
  @{ Sha = 'f0ca28df5607f66448229439e0bd2adb0a3a134952ad83bb41aa5e45cdf9eed2'; Size = 32869811; Name = 'ManageEngine installer kit unnamed (WhatsApp VBS campaign, Triage)' }
  @{ Sha = '6d68cac0477bedd3fdac978e9553dcbac1719ddb1a2e5c5deeb8179f53dc2c80'; Size = 32799144; Name = 'ManageEngine installer kit 25405092496.zip (WhatsApp VBS campaign, Triage)' }
  @{ Sha = 'b57b23342e6d7dbaf4cebd3e3664bb2697eca3e8593aee6a81757cd30dbf6e92'; Size = 1670; Name = 'Attacker DCAgentServerInfo.json (WhatsApp VBS campaign)' }
  @{ Sha = '68eaeb29ad982b515ef13fcf731a60ec2b3c02e5be250a0099c7cff5fdc90048'; Size = 3950313; Name = 'Lure ZIP SENARAIDOKUMEN.zip (Triage, Oct 2026)' }
  @{ Sha = '5f7446871ba78c9c19eac3b5bbb1db62a983b754100e6d5b0b502966fdfa2e74'; Size = 3972897; Name = 'Lure ZIP SENARAIDOKUMEN.zip (Triage, Oct 2026)' }
  @{ Sha = 'a692da9f60b4eb890c8636bb57e380af7d6517835b863e66c81c3f8b00658cf1'; Size = 3868051; Name = 'Lure ZIP SENARAIDOKUMEN.zip (Triage, Oct 2026)' }
  @{ Sha = '355ee70e091b82b987d09db3cf8ba4176da316c220a72742f74a9e604199c79b'; Size = 411648; Name = 'Lure ISO LHDNCUKAI*.iso (Triage, Oct 2026)' }
  @{ Sha = '1b89fbcd8fdf994ca32c48889ba617919ee16443692b1cfc7a2b8f3f5518a2c9'; Size = 448512; Name = 'Lure ISO Open_to_view*.iso (Triage, Oct 2026)' }
  @{ Sha = 'de0b9b6656c9e9fc9db4271610a09c2ae27d07c5a4757e94b2e0314a9dda6ee4'; Size = 25672; Name = 'ValleyRAT launcher Open_to_view.exe (LHDN/Open_to_view ISOs, Oct 2026)' }
  @{ Sha = '5634caef6a5988f33d5116c74403892ddb648929983c52a6b9d7893ac5549401'; Size = 3041300; Name = 'Lure ZIP <date>-INVOIS_<n>.zip (Triage, Oct 2026)' }
  @{ Sha = '2db09f27b7f8b17dee095f71e65910864345659a7c4fe00d0fff30f95d0a8c57'; Size = 3347821; Name = 'Lure ZIP INVOIS.vhd.zip (Triage, Oct 2026)' }
  @{ Sha = '0569371406eeca4d84078be94c2be98916294b89a7121c1e757b687a5ccdfe30'; Size = 3170806; Name = 'Lure ZIP Memeriksa.vhd.zip (Triage, Oct 2026)' }
  @{ Sha = 'b46788cb5d9def3e1c7136de29eb8904ac9543b5c28035fb1fa0e9006c3aeb29'; Size = 13063; Name = 'Lure email NOTIS TUNTUTAN CUKAI DAN PENALTI.eml (Triage, Oct 2026)' }
  @{ Sha = '9eaa140159f6e91af428a5f3ae608a170346238eb4ebca27ed36cb791af8bfc4'; Size = 1766235; Name = 'Lure ZIP SSM-1.IMG.zip (Triage, Oct 2026)' }
  @{ Sha = '3a89fee824764cd99e6e0c7c7f1655bc2fe1bd41b79ab4f2eb0074e0e866fd9b'; Size = 4525653; Name = 'Lure ZIP PDF_32JG2C_*.ZIP (Triage, Oct 2026)' }
  @{ Sha = '23b927dd668e5707d1de867e9e3f6217ef8cfc6803d18ac9a168dcfc9416070b'; Size = 3140084; Name = 'Lure ZIP SOA.vhd.zip (Triage, Oct 2026)' }
  @{ Sha = '971eecc4288a550ff9606dd8af9601c10714f9e41a2d5fcac325647a0cdf0cd0'; Size = 18919424; Name = 'Lure VHD 10200944247016.*.vhd (Triage, Oct 2026)' }
  @{ Sha = '07806661d056305e832b509a1b517241420d8aa6bccadaff5e0768d5131406fd'; Size = 2009626; Name = 'Lure ZIP JK-18005144.zip (Notice from Tax Departmen.exe, Oct 2026)' }
  @{ Sha = '426bfd72b3143c76c83bfb3246f820e3cc17902ea04293a35764b67fc635ec3d'; Size = 655359; Name = 'ValleyRAT IRBM sample ZIP (Triage, Oct 2026)' }
  @{ Sha = 'e43c872558aeac504df57d7f292518086f61c8b5c4abf282576bcf6bd1cecbed'; Size = 1564951; Name = 'Lure ZIP TAX_*.img.zip (TaxFiling.exe, Oct 2026)' }
  @{ Sha = '97ca10750526e7026bc65cb77d71afd47312834080ad991f385e883506198cc3'; Size = 3913007; Name = 'Lure ZIP Rekonsiliasi Akun.zip (opt-in report, Nov 2026; not on VirusTotal)' }
  @{ Sha = 'cf8ee9652aa18d5f2326669c7e392a137966ef3200e11847b4752900c241148b'; Size = 32506368; Name = 'Lure VHD from Rekonsiliasi Akun.zip (opt-in report, Nov 2026; not on VirusTotal)' }
  @{ Sha = '7173bd2d0f2f17b2fd1e71ba09a9bd03807b3af188dae725bb5c2606781bf620'; Size = 12583424; Name = 'Lure VHD Notis Denda.vhd (opt-in report, Nov 2026; not on VirusTotal)' }
  @{ Sha = '5a08a4196574ef2ff72c103104a23a0f5c27475d678fc847d80f0e2ebae5ae93'; Size = 14716928; Name = 'Lure VHD MYS2026C*.vhd opened from a WhatsApp ZIP (opt-in report, Nov 2026; not on VirusTotal)' }
  @{ Sha = 'c163f979d5dec3a40b7f14ef03b4ca9af62d785c615568f1e08de5af321f4386'; Size = 638313;   Name = 'Hidden+System hs_rt32_*.dll in Temp (opt-in report, Nov 2026; not on VirusTotal)' }
  @{ Sha = '18db96354a00c1be908e4f3faebe7ab51e83d7e3342124bb7cacc5dbf7856d1a'; Size = 18713;    Name = 'Encrypted payload eneio64.dat (opt-in report, Nov 2026; not on VirusTotal)' }
  @{ Sha = '2c77d954eb79cc5b038b024d84848360d496b51c85ac8e97399d70d1bc3d0413'; Size = 1288192; Name = 'ValleyRAT dropper, becomes WinCombo.exe (MicroPoint chain, Oct 2026)' }
  @{ Sha = '701d51b7be8b034c860bf97847bd59a87dca8481c4625328813746964995b626'; Size = 16603648; Name = 'TCLBANKER loader (Elastic, Oct 2026)' }
  @{ Sha = '8a174aa70a4396547045aef6c69eb0259bae1706880f4375af71085eeb537059'; Size = 3844096; Name = 'TCLBANKER payload (Elastic, Oct 2026)' }
  @{ Sha = '668f932433a24bbae89d60b24eee4a24808fc741f62c5a3043bb7c9152342f40'; Size = 3845120; Name = 'TCLBANKER payload (Elastic, Oct 2026)' }
  @{ Sha = '3ba89047b9fb9ae2281e06a7f10a407698174b201f28fc1cadb930207254e485'; Size = 109848541; Name = 'Silver Fox installer (Chinese security reports, 2026)' }
  @{ Sha = '9ace6a1e4bee5834be38b4c2fd26780d1fcc18ea9d58224e31d6382c19e53296'; Size = 291328; Name = 'Silver Fox component (Chinese security reports, 2026)' }
  @{ Sha = 'a14b681ec50328d3ac04f76ac18ef96fb7176425ff96325e2099ea57df3a1998'; Size = 149504; Name = 'Silver Fox component (Chinese security reports, 2026)' }
  @{ Sha = 'ad91e674edb5f376d27a3c56df45ebb967229ee9ba623ec158f8c4835d577def'; Size = 1724051; Name = 'Lure ZIP, Japanese tax-report .img.zip (Triage, Sep 2026)' }
  @{ Sha = '5f8e2cbb69fc774b1e770636729ea8ae2242b91f25a5b4818ff08965a49f0558'; Size = 22776198; Name = 'Lure ZIP 20261030C754FC89.zip (OBS libcef.dll sideload, Oct 2026)' }
  @{ Sha = '13018ec3150e92eccb0ebfe8c1e2a47152d84bf50919987c753939c9b5e0f365'; Size = 104857600; Name = 'Lure VHDX 20261030C754FC89.vhdx (OBS libcef.dll sideload, Oct 2026)' }
  @{ Sha = '64002d80150dd9c6dc27cee586d12bc8144ba2ab11066eb67877cc10c1dddefc'; Size = 47764992; Name = 'Fake libcef.dll loaded by a renamed OBS program (Oct 2026)' }
  # MyCERT MA-1493.102026 (29 Oct 2026), sizes from VirusTotal.
  @{ Sha = '9a6b0c60745faa0944c8f47d365f17f8ae19ae044be87251e17c49efb5a57f59'; Size = 2077267; Name = 'Lure ZIP PDF_R6LWXF_20261009152217.zip (VLC libvlc.dll sideload, MyCERT MA-1493)' }
  @{ Sha = '67b6f787371c1ff435cab4370ef4c158b90b10bd6226821380dbfa8cb310154b'; Size = 125952; Name = 'Fake libvlc.dll that installs the attacker ManageEngine agent (MyCERT MA-1493)' }
  @{ Sha = '398e35fefb034bc4b4b25b4ba1ec4a7ff9fde5ad557ca141cb43e7536bae0f53'; Size = 4344811; Name = 'Lure ZIP 2026.10.14.zip (Adobe CRcliENT.dll sideload, MyCERT MA-1493)' }
  @{ Sha = '9c8a508b2063719d7bc50a248c91197349cf756c9f755c6164ee73b33505dc09'; Size = 6060032; Name = 'Fake CRcliENT.dll (MyCERT MA-1493)' }
  @{ Sha = 'f8a5e09c793aa7b56819c42ae4a45c28306c684c4e9052f49e861ce2041debe6'; Size = 15640; Name = 'Fake ARPHADUMP.DLL that installs the attacker ManageEngine agent (MyCERT MA-1493)' }
  @{ Sha = 'd315ec62c5207f2d5b40305cf63a8df5fed05a89d37e1de01195c8cb5bbfa44a'; Size = 1740961; Name = 'Lure ZIP Financial_Report_*_PDF.*.zip (UltraViewer msvbvm60.dll sideload, MyCERT MA-1493)' }
  @{ Sha = '508a83c08e647d2ac339729510538d54a0d6782e1b31837fe7b460cc2af7f519'; Size = 2657760; Name = 'Fake msvbvm60.dll backdoor (MyCERT MA-1493)' }
  @{ Sha = 'e2bf8b7cd396ee950a5b6911ea098c2e49d4ed002a6c04d5d660ccd4f7d66baa'; Size = 5390336; Name = 'Disk image inside PDF_C2841_20260911100446.zip (KuGou sideload, MyCERT MA-1493)' }
  @{ Sha = '9bb1fc7af052fa22759101ec10e01c2e35ae7a83e30c7836cb7aa041df6dcaf4'; Size = 402; Name = 'install.vbs that installs the attacker ManageEngine agent (OBS VHDX lure, Oct 2026)' }
  @{ Sha = '180195558475b32abedb88b3103c06ee464148809986b78de32d8fdba897c516'; Size = 20480; Name = 'UEMSAgent.mst pointing ManageEngine at the attacker (OBS VHDX lure, Oct 2026)' }
)
# Kaspersky register of lure containers (VHDX/IMG/ISO/ZIP) shared with MyCERT, MA-1491.102026. Sizes from VirusTotal.
foreach ($l in @'
02a39ca8ca9c8afe3d6082901d4feeec3ccb98650c76fc010a77b149d092c76a 71303168
02fde26cb24984edb6a8d2369d54d90d586e87a7fc22b7345144832c61ac6c3a 7268417
06a4cc34893707ceef544a696056f93e4d09658758bc4a2e4c2a0a9ed2df6fb5 5959680
0e05af52444835f2546d955707a660747c0f9b6e242fde2eb08aab0276e7bda9 37748736
0e5eb33573ff83fe6dc3db12ee9a9b5e0f90ce251365ada01c9130790b7df40b 71303168
12c06241a24a03f21111a454e30240105ab1855d94959101d601a767aec77394 37748736
135d5b3e0f24f65af14a3ca372b9bab951913f531d13e9cd803985fad0ae80ef 37748736
13b56fa0e3c53397147f0ec25f79e28a751063758c857d3f3f51d675a4010d68 37748736
14eb3e240d4e5eee2e80688fb3b77a707259b80563aea944677d78b46aec69aa 8658622
1560bb88388c3914dbfbe9e9a2c43fd30d382bb414f794141b08127201e1d76f 71303168
1715fad2b3e8130e7c8d3ff1a4be1c85a4f141d47403bfbd126854b8128e2757 313344
18b220b6a4b2d33228910c42721283ecb270b0d53ab1f114c5ce89b95177ad41 2479821
1aedd1a668d74bd929a5d832f8f54e5a631eca92774fca5dde38203c3a574544 37748736
1b08d38f6588f896880c080973b7282131a8e2120363b2015cc2382e4f8f7ca8 63795027
1b2f337098a6570ef7341388077bc7799bcda9093f04bf1faba17393ee2287f7 37748736
1c9b60387662fb3ea736339bbb00244ee404f4c088df673fab46af9d1ce5fff1 8212480
1cd7d58df3390b3262c08f27ef90161d3bd217fa13d3e83890d563d4a6eb5819 71303168
1cdca91edeac04705334461e0a7758e339d23427bd721c18abbd1ab8dd4393f5 37748736
1fda6926c3bf7ba9163bb1434bb3f2ef66de2bb3f9558374a1a4b4c79cb14c3e 37748736
20aa371f734826cbdef4d48ff556e2bb8db8435302e6f7d82728b5b8391c4c97 37748736
2361d157cf9d4e54a8716223876e4099f3ff2a46be0bb62889ec58cc559a672a 37748736
23e2f43053a5eb0b4dc5e79b2dfd1961da468ba1b4e8d4460efbd768b49a5e45 299008
26d7ee66196c80df47f43b5723000466c13cd20e12959e9c0f47f8806d4c3fc1 37748736
27359af83c0c842678a01474469c352ce00dcaa39cd997c638326c82ac781e8a 37748736
27767b75ad1c5b7fc2844363bb28091b22b80016d47af6359831d080bc2eb7ed 5959680
2782ecd79d3c6e8ede02b4c141d4dfe7f9ab9e954c90c352aea21a3b9833101e 102755
2c6a7940c33e1254fc7fe8f79fcf7b09aae53b7d407ec0550507db38d638ac18 4800512
2e35ee3e15b2260246477186cf52258c426c97b4fc223b0f558e8c468363fdf1 10420224
31144ec715288c9098a4cb3a7ab1f20ac69edc18ab93ff59b25ec9b6047faae4 37748736
320763f4ac63a15f2a9b690c1d7adc753c3d8665b1371578f80a25417673ec95 2479801
36f47e5e635e523fc6fd3e74f4d830c682ec2ff0f5be99660d856660ba368f6b 37748736
37a5d83567805f56a2a4b7f400883bfc4c7de9e256cf0494cec4046772be04f0 313344
37f57867c9083267b9be8cadfbd93b6d14a317909b046a6e52b8fa0508030b99 37748736
3a0babacc548eb16f7f21188a00435d0ea88c6e94eb290e625bd5ff214bd108d 37748736
3cdc667b0979cf26989d99534d3681530fc973f6afe4f5dd15b40e5e6c0e6db7 4800512
3fd065d5455e576a818196dba012d1f739b8ebe73e1be4d176d8503a90e83485 37748736
43f6d3db90066d1c43b655fba3b509315c32ba6f4a2c0712c41bbb3bb2a963f6 37748736
44ad12116111f49351771c8425dde42031bbea769011492cc30a96dab54849ee 296960
49eac5cec473e9039f96ee57358bd07fc25b494e21b703ffc5d0740b85730a4d 37748736
4a762ec05efedb00fb2bfcffcc606bde3bcc30dccac194dc727cf763579080a6 37748736
4a8ffe26ea034dcc8233e91085e5938674d64df268cdd6a55e4bd87d22b2c48c 37748736
4a96974af2533cf6fd8da322362764c92a1cca360c8ceb81acdb460b39fc01f1 37748736
4ad3d6788079f54e92ba7f36e69524b85904ee21e42c89eed0b2bd4fb64f338f 11559318
4d02026c1a793edd68875b6f410ef43230d842c0d9466f5064d04d44efb36e37 109163
50a1c7c9eb5436e24298733d7f74949a9bc8aa9e45b79c5d46edf7bba0bbfb66 37748736
5235cfc82602ec70f414820fee175dd7a1448ca5ea9e3129fb62365e91689a46 4675103
536e05cbcc288f6d5044d3bc3a995e8062be87217337785127c5bf81013cd75d 4800512
53d4271b6f845afe81a722c85ac9c4e345372a3a0da7a9be50f4d372c83fd683 7532919
58b947ef929262267c82cbcbb841c59e18a656aeefdc856f024f47467b0453ac 291906
59ffb17e20314f45d47c486b921c1167967e8753ffc14619cdcc404c1165e872 7616512
5d194b9b0188b5846522fc3665b2dd49d9d27b044723b45a58af054293cde262 37748736
5d87af184942b81316dcd49f7bae9aa62f665765561ed9d1feec7676aa540988 10878976
68cf43b2f2da59ca38ec53d5c0b4eda0476c353fd46591c87609ce6dc8981eea 71303168
6b6e12c2c3680d52ddd728c837a7d75a4ab69f763cade512bc2b1e61e8c15d92 37748736
6cb4afc9a58dd688aa2009312acbafc29d9ca8e8447ca649de52e0c17a0edda1 9184256
6d89846f29dd17fef937971e561889daf384fdebc05ebe65be4ad7036f38fe99 37748736
719453d29091dcdb8723b1b9efff818b17a58a92faa234692efb5bf4f453de81 37748736
7248f4195cd6127e674888de5ffdabf377d5079db93e335224eb09438557296a 10485760
7cab7991e88f631f4fc51d18eb3507cd4aaa66659742c22e7f83fb5309b5cdf7 37748736
7cdf28a9abb4a29015cb1954a7d5f75b6ad6871f1124e031e43618e8bb07e5d8 37748736
7e3e3801f96886b8bee3740930babe22a0219270e8d68f1bc334bf6e8439aa48 10420224
8098395632678a72a5d5dc1840dacb0073c25a1292b39e6edd4af8d3ec0c2da2 10420224
80a81fe75a6ad918b7e352b792de52838080f8cd2d831fdb59495bdd16036c56 37748736
852aba95254e9af57284f5335831c37a00a755598c59804a071b426005eb28b0 7420287
85e67400001efc435c5648477847a1d12def7e3ed1863def369a04201636d1d3 4800512
87ccd6e4577f873bb66246c983225f8c336fa58c5283ac8bf39654da62a003c8 6922387
87fbbb20904003630db2f82a7053ca4bdc77a7bcd68dbd3def0677cbc4d15f1c 7616512
8ad984f47871496bfae879f9b6616f8cea7d5cf4f6a0f7e79a8a0f615a732dba 8212480
8c2582fd9af40db2bb0f7864b7d88bef87ee836ca1c2d6500b96138ba2442847 9022464
8ea86d6bc9f4051c2e73a67d549f810d46310cb7cb3145861a2ded556b4ca92c 37748736
9182db88c6018abca836bca6f7a2d7d3fe98d08dcc0c5e2fd5f91d9f9f53194f 37748736
92f3b7e85234ee4d13a0b8c98dd8d5b3b668d64c3f3a6a10cb14eed3912760ee 37748736
935394cf6573a00c5b817bbfa6e0c2cf2edfb2498ee247e99c41e998ae2c878b 37748736
94d7a12c2dd59f182c5b16191bfa23ef56ce8431baaa7c392d6307446580aebd 133061
970d3a4c3c6d7c8b6e5ca8127b5d558d2b43fe866fb1154cfac6ee2dd4d49e8e 37748736
9a26e98c4f1d2df4fbeab6a3f0557e27a3f66e45a23b260c618f22196c53a17a 6794097
9b1d9a26fbf0402eab9bc5f789e039979db86dfdab0d0cf59d70da9ca821a883 298853
9dd371e6337d3ff39b69ac45a7f7daec7a13a7c8f44e208a64783cefc96def76 37748736
9e4ae7eac8fe39999c40c853d3bcdb49a64d990a80fa215035b611f8fae1b43b 37748736
9ef3dd250200a8a74c59dc2a1f011ec053e6f9d5a9834f328b4c7de29e5a7e69 4800512
a18aa3ee1f2b97c5beb8d6ed5e021cc93e45e2c586e3639ff70db86e8fe5a03b 10354688
a35f03736a2df68228dcc7e8c9b72385cccd9ace5d2c9cfa307d81d153c15a03 37748736
a44e3d32b8a3cb9042d7023da658f030f35dae7f28dcdbf24a6f45390073785f 4800512
a5d6bef0e74b535cc11479c2528f8058ae9402699236181d511b54954d7a205d 37748736
a719287beaee973e1926fedaebadd7434d7f77a88d531b84cd71d051898e4f99 7444659
a8f5d9a933549666b6e5070efdde08bed5b37bc492d76ed2955ce01cead662f4 2479786
a9624ad50037e49f5d2e9ba37d079ba4c71341745649e43841ea9612fc21c089 37748736
ac8c8a6e727596136469f29ad5354292ddac589c7c8be1aa1ebf8f2aa0029afd 7616512
b2d24e6c1f09a57c20340b70c70cd0c7370c13b9e6f29d319bc4ed184a52118b 37748736
b3020e22ca6cedfd6d4a2b9fce8a7b84f27a827cf6eadda410d6d5ddfddcebf1 37748736
b4b1dd8e3e851247afb29f735214c8ebcca9d45e2304697dbbe9fe959c818abf 37748736
b4e0b27a7c6f8766c8a823d0f49b18a0578b9aaefa7f4e51f4d7623dd041eff9 37748736
b500680f831dfbd3899a8b242d8e62a7e2f4258ab537c205ae4bab9545fb8724 4800512
b6094679828bdebfd6a87a009c4be707b4bd76b1ac324455bd79f87a2ac4628c 37748736
b7f41cc1f4c07dd2ac713b6294507c73d40bcecdd0b52625b9bd3f1c620fbf9b 37748736
b89648901a7ca419fe45ca973b7b7d2b7416214bcb0dcf17a5a5b93ecc097e5b 4800512
b8b4a9a7aac26e7f122b13d24d012e3a9215feae6acc918e80473d5595ce49cc 37748736
b9b131c9128e81fb2ec413c38c3ce2f257e3c98afceee0b7ec30475803120617 37748736
bbc52f76d5ccbd414f95090e4e1243c45a31fe17f23626f9d35f4669c5f9ebdc 37748736
bc6da4483a9d7f4c2f10270e5d10f86f4da8414a8a12af0c1cb840c1b7da0a69 10878976
bda23166783260774d1de37839a9f2f78e8a9a896ecdf18752341e5973893123 37748736
bdadca3a7919eab3c427646c213188075643a9f66a3e8650949d0f0e3d66f8c5 4800512
be5ea0fe68fa02b0a1c9d5ea89dd9f3cc8b3d147971fde12ef9d420c4d716b5d 37748736
be612d277457423a102b0beae42e4e584205515e6629c7b0ef514ab62761e18c 37748736
c10543aefa4731463b7a1d0b2beeb58eb2f886d33fad81d1940e9ad6ffa7b27c 37748736
c44a102ce226dd02cf26eb496f302a2e661ce9e59b86dc3d222f1d4c389aa70b 8212480
c45bd087ff8dcb62963e60d84f54b868de44b3c8b937e5dbb0f99a8cdefc2c90 3239085
c48ebb9c4718278d4d2328ecce253e4332f13ffa145245d3710f177bf325318d 37748736
c5fe081479306e4c3e80fd7e9a2340c89eceae2eca92ac655bd833b99a39e298 7600677
c7285d6a6a75f4147008a27563cca9de3442eefa0d92d5352c028c6ff1a77d75 37748736
cb74f57e07bb0d3fc41a5b5a934f12b1e6b217e7fb1c5ea019bf643e20acef5c 37748736
cc20c83b71e5d96ad9ab7d599a8e6147763c803d67971dddd2b743a72ae0aafa 37748736
cc22b9353ce2b7cf0e36c3ba64bec97dfa91076cf5b89c91ef40e31fa62953f7 37748736
cc816e454906758bfcae14ef41ede98cfdf09b26d6e32d65422fe0c67da125e9 4800512
cff79d83c7c85999f1c94de24a2e33451b745b8e6d3ea0b7f485270a4e8b0967 37748736
d01e6031c1fd7146acd6b4df646655b30be0dc163f9b1f34b4a9369c20204960 37748736
d117440fb7a7b05a56039aa680be7270009b56cdbf09e8d661e3f248cf0ef05b 37748736
d24ea17f8862d475e57b61de66bb7472da62cebc0a2e610a0a4d79938ce1fedb 37748736
d3f9fb7dcee23f91da660cf7f98165ebe245bbe46ccaabe2dfbf216d7d181ff6 315392
d6b0e699b63ab3919022ce77ec12d77e08e9be3948dd10a3de0a16e7672a8272 37748736
d73b090b01914f16566b2b27d803b21339ea83e4bdb6a942b61e4aaf1dfb9563 37748736
d753495b840c782ea813f2bbf061d6169160c33c4770f069514ddc8e358768dc 7616512
dbd01d5c57a3b74bbbf3582a8dbb94ab4fa87d8661ba1b04a70d0fd0c408bd4a 37748736
e17e856c49fc2304b6b01dc665ee66641fcc2cbc9c9096602d985ccd4156c31f 7439601
e338cd0c543becba52e5bb3a183f611e052396b6bba9c2ed10237ece9b2bfe13 37748736
e3dc8e9db546407c6e41f3c0f0d3c2ca2f8e59e3c4641b56e2a098ce7bffebae 6861057
e51117021d1f8500f261924fcf99ded8ab54439ebad707f53ad3b576d9a3aa58 10090496
e55cdbe363e70341eb969bc826feeea3692c12e4a4fb306ccc1313bae5f77336 7338972
e614ccf8c77566472946403fa91c8924a1452537d75a20a37fc4dca92f6b2141 37748736
e648ea85197da2eb5ddb9c69f1374a58d8994362a9a23e62499453d27c214fda 37748736
ebfc3ee7ca7f8e31bd083a383de0d1ea2ebbd5e902d7fd70844fec7e0f7e0f04 71303168
ec0a5d5fe2ddc9acfbd6fa4ca066021e1343b300110da28abfb6b58aab193919 7616512
edbd203060b5032af315f9178e81de8bbdb9a0c69822bbd915f59a4eae230883 37748736
ee4a696c6c65a48ac65a6e907e8975725f2c4b173d339522553d7dd2d54a7e17 2479809
ef24d97599d195d483ecdcbd5c4173177fca62f6631c4fddabee8d0214404ff7 5957632
f3a19d86bd8abd9e4aed39253e689f6dd45bb6a5e5c2d23f1f68ea939df8561e 37748736
f47461650951864b02a6922ec01f609baf39ebf9f44cd9cdbcf4e10e26edafb8 4800512
f5694bfc987066e0c6607f1f433c18a7ef15eafa44846269660ff53b5f961fef 4800512
f65d5e69f7f3246e3c49576efd17f1e004af663e79fb9c1d2505ac21e44c94f3 8212480
f7fd124bfb8f063cab59d32f3ecebc2a7d21008efabec9a854f1cba43c9f7e6d 37748736
f812c476b1f0b370b9010931fad65f8db049971af2491e09439529233a0626af 8212480
fb7479d6787a44d210a0ec730a39fbd0697194b70b9bda6d0b3e0c0101765a36 37748736
'@ -split "`r?`n") {
  $h, $sz = $l -split ' '
  if ($sz) { $KnownBad += @{ Sha = $h; Size = [long]$sz; Name = 'Lure disk image or archive (Kaspersky register, MyCERT MA-1491)' } }
}
# Signed, legitimate files that this malware abuses. Bad only outside their vendor folder.
# TankRAT / Overlord LHDN and finance lures (amirulcyber.com 2 Nov 2026, NetbyteSEC 28 Oct 2026, bomccss Sep 2026).
$KnownBad += @(
  @{ Sha = '50e2d8a24a26e22cc179767299fd65dde83bd166ab8ed9c3ae25278a1b953cfc'; Size = 2018504; Name = 'TankRAT lure ZIP CP14_Notice_*.zip (fake LHDN audit)' }
  @{ Sha = '37203ae9e53b8dea346882ca9fc782abcde8006764d8c70f23cdf2e26a1566ee'; Size = 2017936; Name = 'TankRAT lure ZIP Notis_CP14_*.zip (fake LHDN audit)' }
  @{ Sha = 'd10163e71436cf8a827af30737a5b0c96dddbcc0cfdf861142493a871cd1f0be'; Size = 122962;  Name = 'TankRAT lure ZIP MyInvois_e-Invoice_*.zip' }
  @{ Sha = 'a07ef268104ccd8691a0f80ab698820f4c202a4955d0fd40564e7f48f84ed9d2'; Size = 123280;  Name = 'TankRAT lure ZIP e-Invoice_INV*_Tenaga_*.zip' }
  @{ Sha = 'a594af1439096e08255b7fe89b736ad7bda8b194bd6674bf464d985b185c3778'; Size = 122309;  Name = 'TankRAT lure ZIP Penyata Akaun_*.zip (WhatsApp)' }
  @{ Sha = 'ba0a76532db536e62034c212536f3e60594cd2248fdedc9ba73b8a2380367f99'; Size = 123510;  Name = 'Overlord lure ZIP, Japanese tax-notice name' }
  @{ Sha = '78714f6f57c5177201837ce7a6185a2b2bb00a074883fc6cf03b8ade192a20ba'; Size = 135680;  Name = 'TankRAT loader badata_x64.dll (build 1)' }
  @{ Sha = '79667b9fab75fb02b3a2ff59bb1fad5bc1b4feb3cd7942c143ce4a15d6d04856'; Size = 132096;  Name = 'TankRAT loader badata_x64.dll (build 2)' }
  @{ Sha = '9500e41175cbe66a3e95bd863e0e855cf15f51ab9a44024fa082697ec992db0f'; Size = 109056;  Name = 'TankRAT loader tedutil.dll (MyInvois)' }
  @{ Sha = '4841193715abddabd3b85e8d9bab651ffd7169286365f59b6dc0f1fde1be8d97'; Size = 109568;  Name = 'TankRAT loader tedutil.dll (Tenaga)' }
  @{ Sha = 'e509be3c9befe158b710542bf3409ddff9866b0a74f3d321c39750f9017087a5'; Size = 105472;  Name = 'TankRAT loader tedutil.dll (Penyata Akaun)' }
  @{ Sha = '4e79b2033fe0c38372face45443f38799aa22253b380d3d553261c991bdbdc56'; Size = 7513303; Name = 'Encrypted Overlord payload devin-update.dat' }
  @{ Sha = '0eb261b68a7e9c671984a95fec2c50d2a213b4b8343ae5411044ef2291d01d16'; Size = 7513193; Name = 'Encrypted Overlord payload settings.dat' }
  @{ Sha = '7a30d6bf458da8cd1261e2c04428711e5b6d22a559b494e158520d2b3118a7fa'; Size = 7513295; Name = 'Encrypted Overlord payload (TankRAT file share)' }
  @{ Sha = '493a99e679eb26d7be631fee3956b2cec4fe1e384f58ba8b65d80d0661ab1ee4'; Size = 7513302; Name = 'Encrypted Overlord payload devin-us.dat (GitHub mariauyrnq)' }
  @{ Sha = 'e2883329bbfc82612181b883f30298992cbfbe22cf17041940e51227a92f4a31'; Size = 19432960; Name = 'Overlord RAT agent devin-update.exe' }
  @{ Sha = '8c4b1f299600584aecfec60750ac461e20d58a5dee207c40a8a9258b0e3a5595'; Size = 2175525; Name = 'WhatsApp lure TBK20261104_9635.zip (Edge helper + fake dbghelp.dll)' }
  @{ Sha = 'a490e729feafaee29873331fbaab9b653c7e1285a3e93b21653520559c210adc'; Size = 1869312; Name = 'Fake dbghelp.dll sideloaded by a renamed Edge notification_helper.exe (TBK lure)' }
  # Victim PC (Nov 2026), Get-FileHash only (size not known): matched by file name instead of size.
  @{ Sha = '67731346556f1e8921d0be0f346315298c5d683160a5d7cd906e02cc276e108e'; Size = 0; File = 'unityplayer.dll'; Name = 'Fake unityplayer.dll sideloaded by a signed Toolkit.exe (victim PC, Nov 2026)' }
  @{ Sha = '9af5d2aa96fae12f4e374523c02f0579002c63964b0114d2cc79782e9412b33f'; Size = 0; File = 'UX64'; Name = 'UX64 payload beside the fake unityplayer.dll (victim PC, Nov 2026)' }
  # Member lab report (CATAPHRACT, 4 Dec 2026): ISO with a signed Microsoft program + fake VSPMsg.dll that pulls a RAT from a Polygon contract.
  @{ Sha = 'eaac7b39fbf3bc97a90fc487a4d0039a6b24153defe350908e37110a167d5cde'; Size = 446464; Name = 'Lure ISO skyweq1203_14ca_1967.iso (VSPMsg.dll sideload, Dec 2026)' }
  @{ Sha = '8e44875c651a823a2b95204901a1c2e01a138a2a29f03226c1fe2d47a68dbaef'; Size = 17920; Name = 'Fake VSPMsg.dll loader (blockchain RAT download, Dec 2026)' }
)
$AbusedLegit = @(
  @{ Sha = '1c5129b4d63f2d5252b5b02a0a7d655dac3b6eac23dd4ed92b4dd55f243387ff'; Size = 18248;   Name = 'ardrv.sys (OPSWAT, abused as AV killer)'; Vendor = 'OPSWAT' }
  # Opt-in report (Nov 2026): dropped in Temp as pex7772.tmp and KV37F60000.sys and loaded as services PEx7772 / BOOTREPAIR.
  @{ Sha = 'f130c20c0e4f1bf184514efc658c4bdcccba4816204426ef0eead0ff77acc516'; Size = 17744;   Name = 'ardrv.sys build 2 (OPSWAT, abused as AV killer; VirusTotal 7/75)'; Vendor = 'OPSWAT' }
  # Opt-in samples (Nov 2026): reinstalled 1,669 times from a ProgramData symbol folder (WAZ-EUMT3); MonProcess.sys from a PC with KV<hex>.sys killers in Temp (WAZ-WH8DA).
  # Opt-in sample (WAZ-LLW58, Nov 2026): service RCFlCtrl from C:\Users\Public\<symbols>\<n>.992, reinstalled 1,191 times.
  @{ Sha = '04bdcd0c70fb07e1c551be3078cf0e82cf53dd4dba3752b74e5db4a715933d16'; Size = 107160;  Name = 'RCFlCtrl.sys (SGA Solutions RedCastle driver signed 2019, abused as AV killer; VirusTotal 0/75)'; Vendor = 'SGA Solutions' }
  # Opt-in sample (WAZ-KBXTR, Nov 2026): service ardrv from C:\Users\Public\<symbols>\847#}#.362.
  @{ Sha = '0b4c5a2d24810748de8ce6fb3d6a3e8acd0305272d6425fa054632410d23ec80'; Size = 17744;   Name = 'ardrv.sys build 4 (OPSWAT AppRemover driver signed 2017, abused as AV killer; VirusTotal 7/75)'; Vendor = 'OPSWAT' }
  @{ Sha = '9f326ede322930a7d5e149fa8720802b0623c1972dc54e41a2a73608fb6810dd'; Size = 17224;   Name = 'ardrv.sys build 3 (OPSWAT AppRemover driver, abused as AV killer; VirusTotal 5/75)'; Vendor = 'OPSWAT' }
  @{ Sha = '72d0b5615b996cbb01b1ca139e627079094f734da48a0435ffd8480a25d0a258'; Size = 57576;   Name = 'MonProcess.sys (vulnerable Honor driver abused as AV killer; VirusTotal 24/75)'; Vendor = 'Honor' }
  @{ Sha = 'eb57b6db9b6876a51c7bc05ef011adcf0909a7351da8a329d6a1aee52a286459'; Size = 30320;   Name = 'BootRepair.sys (vulnerable Lenovo driver abused as AV killer; VirusTotal 9/75)'; Vendor = 'Lenovo' }
  @{ Sha = 'c74f55247aa2c72001024bd977c869cb5adce6f8604a4d32329f015b73ae2a49'; Size = 1994600; Name = 'KafanInputService.exe (sideload host)';      Vendor = 'Kafan' }
  @{ Sha = 'f712c2a8b4abf2e299a2b480020333deb0f43364e9686cda78b1243c62e4830d'; Size = 102536;  Name = 'KuGou active_desktop_launcher.exe (sideload host)'; Vendor = 'KuGou' }
  @{ Sha = '3e82ef738e1b91bb99e4fb30948cbc4c2ae3b2e60e4b3f783ba6dd7da4b3ee08'; Size = 562960;  Name = 'OBS obs-browser-page.exe (libcef.dll sideload host)'; Vendor = 'obs-studio' }
  @{ Sha = '4cc729b554326ccc62205d46b95353dcb34cadf095b904e941814e902e0925b2'; Size = 969608;  Name = 'VLC vlc.exe 3.0.21 (libvlc.dll sideload host, MyCERT MA-1493)'; Vendor = 'VideoLAN' }
  @{ Sha = 'b2ee510d0b5012487dee143b459e4e2fcfb758960d3fe7ec4743552bc91be9e2'; Size = 211136;  Name = 'ArphaSDK arphaCrashReport.exe (ARPHADUMP.DLL sideload host, MyCERT MA-1491/1493)'; Vendor = 'Arpha' }
  @{ Sha = '23dfe3c02f083bae6e8a8aab0d7b96f9961c930f9208b48e6245033105b58afa'; Size = 1047520; Name = 'UltraViewer_Desktop.exe (msvbvm60.dll sideload host, MyCERT MA-1493)'; Vendor = 'UltraViewer' }
  @{ Sha = '1688fe4698c45680851f5d90aff71fffdccb19c1b283a8c10cbc729c8efca7d8'; Size = 227688;  Name = 'Microsoft topoedit.exe renamed as a document (tedutil.dll sideload host, TankRAT)'; Vendor = 'Windows Kits' }
  @{ Sha = 'e0ee8df47283ea4b1db8662dc7409b9069753de14754258b761c40b4e0cb19c2'; Size = 5798000; Name = 'Glorylogic True Burner renamed as a document (badata_x64.dll sideload host, TankRAT)'; Vendor = 'True Burner' }
  @{ Sha = '86cc4d3f1c4aaeb8f1d94087161f17f20abb136c5e653f6f2349f32c2f0a5e92'; Size = 2812400; Name = 'Microsoft Edge notification_helper.exe renamed as a document (dbghelp.dll sideload host, TBK lure)'; Vendor = 'Microsoft\Edge' }
  @{ Sha = 'a150614db8802e3700db945c42f7e9c2fb03cfdcbea7854b0b072a2e35a11b77'; Size = 375880;  Name = 'Microsoft VSPerfCmdUI.dll renamed SKYWEQ12.EXE (VSPMsg.dll sideload host, Dec 2026; VirusTotal 0/69)'; Vendor = 'Microsoft Visual Studio' }
  @{ Sha = '92f68fc7f6d0f544a750bf67b4903d1a4062d1372b7f98ab5c2f698eb61359bb'; Size = 33297920; Name = 'UEMSAgent.msi 6.0.3 dropped by the WhatsApp lures (MyCERT MA-1491)'; Vendor = 'ManageEngine' }
)
# Test hook: extra IOCs from a JSON file, so CI can exercise hash matching without real malware.
if ($env:WAZIP_TEST_IOCS -and (Test-Path -LiteralPath $env:WAZIP_TEST_IOCS)) {
  $extra = Get-Content -Raw -LiteralPath $env:WAZIP_TEST_IOCS | ConvertFrom-Json
  foreach ($e in @($extra | ForEach-Object { $_ })) {
    $entry = @{ Sha = $e.Sha.ToLower(); Size = [long]$e.Size; Name = $e.Name; File = $e.File }
    if ($e.Vendor) { $entry.Vendor = $e.Vendor; $AbusedLegit += $entry } else { $KnownBad += $entry }
  }
}
$PersistRegex ='\\Explorer\\thumbcache_[^\\]+\\|\\Microsoft\\DeviceSync\\[^\\]+\.exe|\\(Roaming|Local)\\Overlord\\|\bovd_[0-9a-f]{12}\.exe|\\Users\\Public\\Libraries\\.+\.(exe|dll)|\\AppData\\Local\\[0-9A-F]{16}\\|\\AppData\\Roaming\\Microsoft\\Windows\\System\\[^\\]+\.exe|rime\.dll|_vmclientcore@16|KafanInput|vcRuntimeMinimum_x86\.exe|\\H\d{8,}\.exe|ZyArk|\\ardrv\.sys|\\AppData\\Roaming\\Microsoft\\Update\\[^\\]+\.exe|active_desktop_(launcher|render)|Add-MpPreference|eneio64\.dat|plcc3a\.dat|-m\s+appclient|\\appclient\\python\\|HealthApp-[0-9a-f]{6}\.bat|\\ProgramData\\MicroPoint\\|WinCombo\.exe|CRClient\.dll|\\Toolkit\\winhttp\.dll|webview2_integration\.exe|encrashrep\.dll|\\ProgramData\\WindowsData\\|ExceptCatch\.dll|\\QNWallpaper\\|\\msvc-rt14\\|NtHandleCallback\.exe|\\(XiaoH|rwdriver|kabuto)\.sys|\\AppData\\Roaming\\Microsoft\\Krita\\'
$LureRegex    = '^(Click here to view.*\.(zip|vhd|vhdx)|Notice.*\.vhdx?|(PDF|DOC|CRY)_[A-Z0-9-]{3,8}_20\d{12,13}\.(zip|img|iso|exe|vhd|vhdx)|20\d{6}[.-]MYS20\d{2}Y\d{4}[A-Z0-9]{4,6}\.(zip|img|iso|vhd|vhdx)|(RES-20\d{6}_\d{6}|ORCAMENTO_\d{6}|COMPROVANTE_20\d{6}_\d{6}|ComprovanteSantander-[\d.]+|NEW-20\d{6}_\d{6}-PED_[0-9A-F]+|DOC-\d{8}_[0-9A-F]{8})\.(zip|lnk)|20\d{12}-[0-9A-F]{14}\.zip|SENARAI ?DOKUMEN.*\.zip|.+\.(vhdx?|img|iso)\.zip|LHDN.*\.(iso|img|vhdx?)|Open_to_view.*\.(iso|img)|TAX_[A-Za-z0-9]{6,}\.img(\.zip)?|SSM-\d+\.img(\.zip)?|20\d{6}[0-9A-F]{8}\.(zip|exe|img|iso|vhd|vhdx)|20\d{6}_\d{6}_\d{4}\.(zip|img|iso|vhd|vhdx)|Financial_Report_20\d{6}_PDF\.\d+\.(zip|exe|img|iso|vhdx?)|\d{14}(\.[0-9A-F]{3})?\.(img|iso|vhdx?)|[A-Z.]{3,9}[.-]Number[.-]20\d{10,12}\.(img\d?|iso|vhdx?)|(IMPS|UTR|TWV)_\d{3,4}-\d{1,2}-20\d{2}\d*(\.[0-9A-F]{3})?\.(img|iso|vhdx?)|20\d{12}\.[0-9A-F]{12}\.zip|SOA\d*\.(img|iso|vhdx?)|WA-[A-Z0-9]{5}-\d{3}-\d{6}.*\.(zip|img|iso|vhdx?)|MYS20\d{2}C\d{3}V[A-Z0-9]{3}\.(zip|img|iso|vhdx?)|Reconciliation[ _-]?Invoice.*\.(zip|img|iso|vhdx?)|Rekonsiliasi[ _-]?Akun.*\.(zip|img|iso|vhdx?)|E-statement\d*\.(img|iso|vhdx?)|RT\d{10}\.\d{3}\.img|.*_[CD]\d{10}(_.*)?\.(zip|exe|img|iso|vhdx?)|Notis_Penalti_\w+\.(zip|exe)|Notis[ _-]?Denda.*\.(zip|vhdx?|img|iso|exe)|TBK[-_]?\d{4,8}(_\d+)?\.(zip|exe)|SENARAI DOKUMEN\d*\.(zip|exe)|MyInvois_e-Invoice_INV\d+\w*\.(zip|exe)|e-Invoice_INV\d+_.+_Validated[\w-]*\.(zip|exe)|(TDS_Penalty_S\d+\w*_PAN_|GST_Non_Filing_Notice_|ITR_Scrutiny_\d+_Notice_PAN_).*\.(zip|exe|img|iso|vhdx?)|Common_Offline_Utility_ITR-.*\.(img|iso|vhdx?)|\u6240\u5F97\u7A0E.*\u7D0D\u7A0E\u901A\u77E5\u66F8\d*\.(zip|exe))$'
# Overlord RAT (open source, used by TankRAT) and its TankRAT loader keep their files in these folders.
$OverlordRegex = '(?i)\\Explorer\\thumbcache_[^\\]+\\|\\AppData\\Roaming\\Microsoft\\DeviceSync\\|\\AppData\\(Roaming|Local)\\Overlord\\|\\AppData\\Local\\Temp\\(Overlord(virtualDriver)?|ovld_[^\\]+)\\'
# Programs the October 2026 wave tells Windows Defender to skip. No real program needs these excluded.
$ExclProcRegex = '(?i)^(QtsUpdater|svchost|rundll32|powershell|cmd|wscript|cscript|mshta|regsvr32|explorer)\.exe$'
# One kit added about 50 exclusions at once (WAZ-BCMF9, Nov 2026): Windows\Temp, the SYSTEM profile's AppData,
# drive-root wildcards (C:\DeviceHub_*), wildcard or .dll "programs" and fake system names. No owner sets these.
$ExclPathBadRegex = '(?i)^[a-z]:\\Windows\\Temp(\\|$)|\\system32\\config\\systemprofile\\AppData(\\|$)|^[a-z]:\\[a-z]+_\*$|^[a-z]:\\ProgramData\\(CompanyTools|Microsoft\\DeviceSync)\\?$|\\Common Files\\NSEC\\'
$ExclProcBadRegex = '(?i)\*|\.dll$|^(svchost_update|svcruntime_x64|SCLoader_x64|ghost_x64|TestRun_x64|white_notepad_download|svcagent|EventLog|SkinInstaller|SynTPHelper)\.exe$'
# "<folder>\*" as a process exclusion means "programs started from that folder", not "every program".
# WAZ-WTM7R (Nov 2026): FreeFileSync\Bin\* was read as the bare name "*" and the tool quarantined
# V-Ray, IDM, DriverMax and Store apps. Such an entry is judged by its folder, like a path exclusion.
function Test-ExclProcFolder([string]$v) { $v -match '\\' -and (Split-Path $v -Leaf) -match '^\*(\.\*|\.exe)?$' }
function Test-ExclProcBad([string]$v) {
  if (Test-ExclProcFolder $v) { return [bool]($v -match $PersistRegex -or $v -match '(?i)\\(Temp|ProgramData)\\|\\AppData\\|^[a-z]:\\\*') }
  $l = Split-Path $v -Leaf
  [bool]($l -match $ExclProcRegex -or $l -match $ExclProcBadRegex -or $v -match $PersistRegex)
}
# Antivirus exclusions made by a Windows/Office activation crack, not the WhatsApp malware. SECOHook.dll: KMS activator
# hook in System32, re-added by its \AutoKMS task (WAZ-BAQKX / WAZ-44UGA, Dec 2026).
$CrackRx = '(?i)KMS|SppExtComObj|SECOHook|AAct|Re-?Loader|Microsoft Toolkit|HWID|activat'
# Known attacker servers (C2). A process talking to one of these is the malware.
# Kaspersky (Apr 2026): ValleyRAT and ABCDoor servers from the Silver Fox tax campaign.
$C2Ips = @('134.122.155.188',  # IP-guard server on an office PC with the attacker's ManageEngine (WAZ-4DX9C report, Nov 2026)
            '103.59.101.28', '85.137.60.92', '103.97.131.121', '149.104.24.197', '143.92.61.212', '134.122.128.120', '134.122.155.183', '38.207.172.161', '45.64.52.252', '45.207.219.46', '134.122.155.135', '134.122.155.148', '14.128.53.155', '45.202.1.249', '108.187.37.85', '108.187.42.63', '207.56.138.28', '45.118.133.203', '154.82.81.205', '154.82.81.192', '108.187.41.221',
            '103.20.195.147', '45.207.231.94', '45.207.231.107', '160.124.9.103', '109.176.30.141',
            '202.61.160.208', '202.61.160.202', '202.61.160.201', '202.61.160.160', '202.61.160.137', '38.55.151.63', '61.18.208.27',
            '202.61.160.203', '202.61.160.145', '137.220.205.167', '137.220.205.162', '137.220.224.63', '103.140.154.117', '206.238.68.33', '43.224.224.151',
            '165.154.254.44', '23.227.203.148', '77.111.101.169', '23.227.203.179', '140.99.164.81', '92.246.130.15',  # SORVEPOTEL (Trend Micro); last four: CloudSEK, Dec 2025
            '202.61.85.151', '202.61.85.179', '202.61.85.173', '202.61.85.47', '87.84.204.93', '156.251.11.79', '137.220.152.244', '154.213.180.91', '137.220.153.147',
            '202.146.222.95', '202.61.157.33', '202.61.160.183', '101.33.117.120', '143.109.37.187', '47.243.109.132', '204.194.50.231',
            '143.92.37.168', '103.45.66.18', '192.253.225.173', '154.201.87.124', '191.96.224.96',
            '38.91.115.114', '8.210.25.225', '95.40.29.190', '16.163.105.153', '183.90.186.193', '52.128.226.74', '154.83.17.175', '45.204.2.166',
            '27.124.41.218', '27.124.41.182',  # victim PC (Nov 2026): ManageEngine agent logs (DCServerIPAddress) and IP-guard OAgent.ini (SIP)
            '156.234.7.51',  # second victim PC (Nov 2026): ManageEngine server in a dropped DCAgentServerInfo.json (port 8383)
            '134.122.204.75',  # WAZ-WGKLK (Nov 2026): ManageEngine agent server (DCAgent config, host WIN-6ADT374O4C4) next to the Office02a2 install kit
            '143.92.40.187',  # IP-guard server (OAgent.ini SIP) on two office PCs, each installed next to the attacker's ManageEngine (WAZ-WXZB4 Nov 27, WAZ-JGJFE Dec 1 2026)
            '192.229.81.104', '192.229.87.179',  # IP-guard servers (OAgent.ini SIP) next to the attacker's ManageEngine (WAZ-AU7MZ Dec 2026, WAZ-FHYGQ Nov 2026)
            '27.124.9.83',  # IP-guard server (OAgent.ini SIP), installed 3 min after the attacker's ManageEngine (WAZ-KS9AM / WAZ-6SK5B Dec 2026)
            '103.112.97.81',  # IP-guard server (OAgent.ini SIP) next to the attacker's ManageEngine and Ping32 (WAZ-BAQKX Dec 2026)
            '103.112.97.252',  # IP-guard server (OAgent.ini SIP), installed 19 min after the attacker's ManageEngine (WAZ-4GQM6 Dec 2026)
            '134.122.200.248',  # IP-guard server next to the attacker's ManageEngine on 5 PCs (WAZ-HSY8Z/HATVP Nov 2026, WAZ-GUQYP/5T8DW/UTY69 Dec 2026)
            '8.219.59.146', '8.217.110.143', '47.243.159.21', '47.76.62.247')  # Alibaba Cloud hosts of the VSPMsg.dll ISO RAT domains (member lab report, Dec 2026)
# Added Oct 2026: Triage/ThreatFox ValleyRAT (Malaysian lures), Netresec Ping32 (143.92.37.168), Kaspersky QN Wallpaper,
# Sekoia (Malaysia), Elastic TCLBANKER, and Chinese reports (ThreatBook, Huorong, QiAnXin).
$C2Domains = '(?i)(^|\.)(fetish-friends\.com|3mkorealtd\.com|sudsmama\.com|woopami\.com|ilptour\.com|petitechanson\.com|doublemobile\.com|mcagov\.cc|roldco\.com|kcii2\.com|haijing88\.com|ggwk\.cc|yuxuanow\.top|itdd\.club|xzghjec\.com|gov-a\.(work|fit|club)|gvo-b\.club|gov-c\.club|govk\.club|swjc2025bjkb\.cn|2025swmm\.cn|zapgrande\.com|sorvetenopo(a)?te\.com|sorvetenoopote\.com|sorvetenopotel\.com|etenopote\.com|expa(h)?nsiveuser\.com|expansivebot\.com|imobiliariaricardoparanhos\.com|casadecampoamazonas\.com|bravexolutions\.com|adoblesecuryt\.com|saogeraldoshoping\.com|baskwms\.top|msopsa\.top|shoppes\.help|shaaslong\.one|baoxis\.cc|kammwv\.cc|azuheq\.s3\.ap-southeast-1\.amazonaws\.com|d156sk07toobyl\.cloudfront\.net|neescil\.top|velthora\.top|sinjiabo-1398259625\.cos\.ap-singapore\.myqcloud\.com|(bafauac|9ding)\.s3\.ap-southeast-1\.amazonaws\.com|(baolongwes|sdcwww)\.oss-ap-southeast-1\.aliyuncs\.com|(baoyuw2s|hksha3|sjdkjj23|xijkwm2|yifubafu)\.s3\.ap-southeast-1\.amazonaws\.com|(caiwuascw|facaia)\.s3\.us-east-005\.backblazeb2\.com|khltt1\.club|lsf168\.club|pxxjbh\.club|liyunee\.top|articio\.top|kyur7oz\.top|uykb10\.club|gntr30\.club|kufp16\.club|txpfproxy\.vip|jksdjkjs\.cc|shougong9\.com|thinnected\.com|tax(cerf|low|gg|zz|yy)\.top|fadaoxiao\.s3\.us-west-004\.backblazeb2\.com|xqwmwru\.top|360sdgg\.com|ef971a42\.workers\.dev|mxtestacionamentos\.com|uuuucome\.com|laosjdhd\.cn|xxxjjj250711\.com|twsww\.xin|cn-hk-oss-vip\.com|fafadownload\.com|haccrt\.top|mwkwnnn\.click|cakkaao\.com|tttkkkssww\.com|devin-us\.com|devin-hk\.shop|hasil-?gov-my\.shop|hasilgov-my\.my\.id|mida\.cam|midaoity\.my|mhftee\.my\.id|wwcvda\.my\.id|satgob-mx\.shop|mjdou\.vip|claudezhinan\.com|aitoolplanet\.net|appfenxiang\.com|jiazhuangquan\.com|qishipm\.com)$'
# Silver Fox fake-document programs (Kaspersky, Apr 2026: Statement of Account / GST / tax lures).
$ExeLureRegex = '(?i)^(Statement|Tax-\d{8,}|Review the file|BillReceipt|statement verify ?|Click File|GST ?Suvidha|Related material|MCA-Ministry|RemoteInstaller_[\d_]+_\w+|Open_to_view|TaxFiling|Notice from Tax Depart\w*)\.exe$'
if ($env:WAZIP_TEST_C2) { $C2Ips += $env:WAZIP_TEST_C2 }
# SilverFox KuGou variant (Pelagos Intel, Sep 2026) stages here and runs from a Run value named MicrosoftUpdate.
$StageRegex   = '(?i)\\AppData\\Roaming\\Microsoft\\(Update|Windows\\System)\\[^\\]+\.(exe|dll)$'
# Admin-prompt (UAC) loop: a program in its own folder under AppData\Roaming\Microsoft, started by an auto-start or task,
# asks for admin again and again until the user presses Yes (fake Krita, WAZ-7F4EV Dec 2026: Run value KritaUpdater).
# Microsoft's own folders there hold settings, not programs that start at logon, so they are skipped.
$UacLoopRegex = '(?i)\\AppData\\Roaming\\Microsoft\\(?!(Windows|Installer|Teams|Office|AddIns|Templates|Excel|Word|Outlook|PowerPoint|OneNote|Access|Publisher|Visio|Project|Signatures|Spelling|UProof|Proof|Protect|Crypto|SystemCertificates|Credentials|Vault|Network|Internet Explorer|Media Player|MMC|Speech|Document Building Blocks|Bibliography|Stationery|QueryEngine|Edge|EdgeUpdate|OneDrive)\\)[^\\"]+\\[^\\"]+\.exe\b'
# Remote-control programs (names from LOLRMM, lolrmm.io). Fine when you or your IT installed them;
# scammers and RAT crews also use them to control a PC.
$RmmTools = [ordered]@{
  'AnyDesk' = '^anydesk'; 'TeamViewer' = '^teamviewer'; 'RustDesk' = '^rustdesk'; 'HopToDesk' = '^hoptodesk'
  'ToDesk' = '^todesk'; 'SunLogin (Oray)' = '^(sunlogin|orayremote)'; 'GotoHTTP' = '^gotohttp'; 'UltraViewer' = '^ultraviewer'
  'ScreenConnect / ConnectWise' = '^screenconnect\.'; 'Splashtop' = '^(splashtop|strwinclt|srserver|srmanager|sragent)'
  'SimpleHelp' = '^(simplehelpcustomer|simpleservice)'; 'Atera' = '^ateraagent'; 'MeshCentral' = '^meshagent'
  'Tactical RMM' = '^tacticalrmm'; 'Remote Utilities' = '^rut(serv|view)'; 'Ammyy Admin' = '^ammyy'; 'AeroAdmin' = '^aeroadmin'
  'Supremo' = '^supremo'; 'Zoho Assist' = '^(zaservice|zmagent)'; 'NetSupport' = '\\netsupport\\'; 'Action1' = '\\windows\\action1\\'
  'Ping32' = '^nsecrts'; 'AnyViewer' = '^anyviewer'; 'AweSun (AweRay)' = '^(awesun|aweray_remote)'
  # Phishing e-mails install these first, then ScreenConnect (Microsoft Security Blog, 29 Sep 2026).
  'MSP360 RMM' = '^rmm\.agent(\.launcher)?\.exe$'; 'Faronics Deploy' = '^faronicsdeployagent'
  # Y5JSV report (Nov 2026): installed three times in a week and not listed with the others.
  'Chrome Remote Desktop' = '\\chrome remote desktop\\'
}
# ScreenConnect relay servers of the MSP360 / Faronics phishing e-mails (Microsoft Security Blog, 29 Sep 2026).
$RmmC2Domains = '(?i)(^|\.)(adswre\.cfd|trews\.cfd|adsaw\.cfd|swedcorry\.stefneyv\.com|ojsuyw\.niyari\.org|bunstar\.harej\.si|sdfghj\.rd-team\.ru)$'
# Remote-control and staff-monitoring vendors (mostly Chinese), matched by the company that signed the program, so a
# renamed copy is still found. Only vendors whose products are remote control or spying; big Chinese brands
# (WeChat, WPS, Huorong, Lenovo, Xiaomi) are not here. Signer names and sources are in IOCS.md.
$CnRmmSigners = [ordered]@{
  'ToDesk' = 'Hainan YouQu Technology'
  'Ping32' = '\u5c71\u4e1c\u5b89\u5728|Shandong Anzai'
  'IP-guard' = 'Guangzhou TEC Solutions|T\.E\.C Solutions \(G\.Z\.\)'
  # Vietnamese, not Chinese: listed so a renamed UltraViewer is removed too (FreeFixer, Softpedia: DUC FABULOUS CO.,LTD).
  'UltraViewer' = 'DUC ?FABULOUS'
}
if ($env:WAZIP_TEST_CNSIGNER) { foreach ($cnT in $env:WAZIP_TEST_CNSIGNER -split ';') { $cnK, $cnV = $cnT -split '=', 2; $CnRmmSigners[$cnK] = $cnV } }
# Browsers whose profiles we check. Chromium ones keep profiles under User Data; Opera keeps one in its own folder.
$BrowserRoots = @(
  @{ Name = 'Chrome'; Dir = 'AppData\Local\Google\Chrome\User Data'; Proc = 'chrome'; Policy = 'Google\Chrome' }
  @{ Name = 'Edge'; Dir = 'AppData\Local\Microsoft\Edge\User Data'; Proc = 'msedge'; Policy = 'Microsoft\Edge' }
  @{ Name = 'Brave'; Dir = 'AppData\Local\BraveSoftware\Brave-Browser\User Data'; Proc = 'brave'; Policy = 'BraveSoftware\Brave' }
  @{ Name = 'Opera'; Dir = 'AppData\Roaming\Opera Software\Opera Stable'; Proc = 'opera'; Policy = $null }
)
# A file opened straight from inside a ZIP is unpacked by Explorer to Temp\<guid>_<zip name>.zip<anything>\.
# Archive programs unpack a file opened from inside an archive to Temp: Explorer to <guid>_<name>.zip.<n>\, WPS Office to
# wpscompress\ (WAZ-LD2EW, Nov 2026: Defender caught WA-22NCC-123-112026.img there), 7-Zip to 7zO<hex>\, WinRAR to Rar$<id>\.
$TempZipRegex = '(?i)\\Temp\\([0-9a-f]{8}-[0-9a-f-]{27}_[^\\]+\.zip[^\\]*|wpscompress|7zO[0-9A-F]+|Rar\$[^\\]+)\\'
$VbsLureRegex = '(?i)(?<![a-z])(Statement|Debt|Hutang|Outstanding|Balance Sheet|Financial ?Report|Penyata|Invoice|Invois|Payment|Billing|Sila semak|Promissory|Reconciliation|Acknowledg|Application ?form|Income Tax|Cukai|Work Snapshot|Salary|Gaji|Claim|Tuntutan|LHDN|KWSP|EPF).*\.(vbs|vbe|js|wsf)$'
# A document-named script is only a lure when it is not part of a developer tool, and a .js only when it
# uses Windows Script Host. A developer PC had 11 Node.js files (firebase-tools, jose, VS Code extensions,
# build_salary_deck.js) quarantined by name alone (opt-in report, Nov 2026).
$DevPathRegex = '(?i)\\(node_modules|\.git|\.vscode|\.cursor|\.npm|site-packages|bower_components|vendor)\\|\\AppData\\Roaming\\(npm|Code|Cursor)\\|\\AppData\\Local\\Programs\\'
# A folder name with six or more of these symbols is the Winos/ValleyRAT hiding place (victim reports, Nov 2026).
$SymNameRegex = '([{}()\[\]@#!%&+=~,`''^$;][^\\]*){6}'
# Folder straight under C:\Users\Public named with symbols, e.g. 4~=@}.QuB_ (KBXTR) or ~9_+`('{#,#@... (LLW58), Nov 2026.
$PubSymRegex = '([{}()\[\]@#!%&+=~,`''^$;][^\\]*){4}'
# Archive entries that make a WhatsApp zip dangerous: a program, a script or a disk image. Documents alone are not.
$ArchRiskRegex = '(?i)\.(vhdx?|iso|img|vbs|vbe|js|jse|wsf|lnk|exe|msi|scr|bat|cmd|hta|ps1|com|pif)$'
function Test-ScriptLure($f) {
  if ($f.Name -notmatch $VbsLureRegex -or $f.FullName -match $DevPathRegex) { return $false }
  if ($f.Extension -ine '.js') { return $true }
  try {
    $fs = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite')
    $buf = New-Object byte[] ([Math]::Min(65536, [int]$f.Length)); $n = $fs.Read($buf, 0, $buf.Length); $fs.Close()
    $txt = [Text.Encoding]::ASCII.GetString($buf, 0, $n)
    return [bool]($txt -match '(?i)WScript\.|ActiveXObject|GetObject\s*\(|\bWSH\b')
  } catch { return $false }
}

# ------------------------------------------------------------- helpers ---
function Say([string]$ms, [string]$en, [string]$color = 'Gray') {
  # A step row waits on one line for its result tag; any message in between starts a fresh line.
  if ($script:MidLine) { Write-Host ''; $script:MidLine = $false }
  Write-Host "$ms" -ForegroundColor $color
  Write-Host "  ($en)" -ForegroundColor DarkGray
}

$script:MidLine = $false
$Rule = '  ' + ('_' * 62)
# Section title in the menu style: a ruled line, then the title indented.
function Show-Head([string]$ms, [string]$en) {
  Write-Host ''
  Write-Host $Rule -ForegroundColor DarkCyan
  Write-Host ''
  Write-Host "      $ms" -ForegroundColor White -NoNewline
  Write-Host "  ($en)" -ForegroundColor DarkGray
}
# A short status word on a coloured background, like BERSIH in green, so it reads at a glance.
function Show-Tag([string]$text, [string]$fg, [string]$bg) {
  Write-Host ' ' -NoNewline
  Write-Host " $text " -ForegroundColor $fg -BackgroundColor $bg
}
# Progress 0-100% in the window title while the scan runs (AFU, Nov 2026: victims could not tell the scan
# was still moving during the long file step). Dec 2026: Write-Progress moved to the title. On Windows 10 its bar redrew
# old lines over the RESULT list, so a victim could not read what BAHAYA was (WAZ-YGELB, 22/12). The title never touches the text.
# Each step owns a slice of the bar; the file step is most of the time, so it owns most of the bar.
$ProgSlice = @(0, 4, 4, 6, 8, 8, 60, 5, 5)
$script:Prog = @{ On = $false; Base = 0; Span = 0; Frac = 0.0; Step = ''; Sub = ''; Files = 0; Last = [Diagnostics.Stopwatch]::StartNew() }
function Show-Prog([switch]$Force) {
  $p = $script:Prog
  if (-not $p.On -or (-not $Force -and $p.Last.ElapsedMilliseconds -lt 200)) { return }
  $p.Last.Restart()
  $pct = [int][Math]::Min(100, [Math]::Floor($p.Base + $p.Span * [Math]::Min(1.0, $p.Frac)))
  $st = "$pct%  $($p.Step)"
  if ($p.Sub) { $st += "  -  $($p.Sub)" }
  if ($p.Files) { $st += "  ($($p.Files.ToString('N0')) fail / files)" }
  try { $Host.UI.RawUI.WindowTitle = "$st - WA-ZIP Cleaner v$Version" } catch {}
}
# Part of the current step done (0..1), with an optional folder name shown under the bar.
function Set-Prog([double]$frac, [string]$sub) { $script:Prog.Frac = $frac; if ($PSBoundParameters.ContainsKey('sub')) { $script:Prog.Sub = $sub }; Show-Prog }
# One scan step: label and dots on one line, then the result tag once the step finishes.
function Invoke-Step([int]$n, [string]$ms, [scriptblock]$run) {
  $before = $Findings.Count
  $label = "  [$n/8] $ms"
  $script:Prog.On = $true; $script:Prog.Base = ($ProgSlice[0..($n - 1)] | Measure-Object -Sum).Sum; $script:Prog.Span = $ProgSlice[$n]
  $script:Prog.Frac = 0.0; $script:Prog.Sub = ''; $script:Prog.Files = 0; $script:Prog.Step = "Langkah $n/8: $ms"
  Show-Prog -Force
  Write-Host $label -ForegroundColor Gray -NoNewline
  Write-Host (' ' + ('.' * [Math]::Max(3, 46 - $label.Length))) -ForegroundColor DarkGray -NoNewline
  $script:MidLine = $true
  $script:StepErr = New-Object System.Collections.Generic.List[string]
  if ($env:WAZIP_TEST_STEPERR -eq "$n") { Add-StepError 'test step error' }
  # Errors a check prints are collected, so a step that could not finish is not reported as clean (opt-in reports, Nov 2026).
  try {
    & $run 2>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { Add-StepError ("$($_.Exception.Message)" -replace '\s+', ' ') } else { $_ } }
  } catch { Add-StepError ("$($_.Exception.Message)" -replace '\s+', ' ') }
  $script:Prog.Frac = 1.0; $script:Prog.Sub = ''; Show-Prog -Force
  if ($n -ge 8) { $script:Prog.On = $false; try { $Host.UI.RawUI.WindowTitle = "WA-ZIP Cleaner v$Version" } catch {} }
  if (-not $script:MidLine) { Write-Host (' ' * 48) -NoNewline }
  $script:MidLine = $false
  $new = @($Findings | Select-Object -Skip $before | Where-Object Severity -ne 'OLD')
  $h = @($new | Where-Object Severity -eq 'HIGH').Count
  if ($h) { Show-Tag "BAHAYA $h" White DarkRed }
  elseif ($new.Count) { Show-Tag "PERIKSA $($new.Count)" Black DarkYellow }
  elseif ($script:StepErr.Count) { Show-Tag 'TAK DAPAT SEMAK' Black DarkYellow }
  else { Show-Tag 'BERSIH' Black DarkGreen }
  foreach ($e in @($script:StepErr | Select-Object -Unique -First 3)) {
    $short = if ($e.Length -gt 160) { $e.Substring(0, 160) + '...' } else { $e }
    Write-Host "        tak dapat semak (could not check): $short" -ForegroundColor DarkGray
    $script:NotChecked.Add("[$n/8] $($ms): $short")
  }
}

$Findings = New-Object System.Collections.Generic.List[object]
$DefExclLeft = @()
# ManageEngine pieces that can outlive the agent folder (user reports, Oct 2026). The filter drivers and the
# Device Control service were left behind on victim PCs after the agent folder went (opt-in reports, Nov 2026).
$MeSvcRegex = '(?i)^(MEARW?Service|MEARWFltDriver|DCFAFilter|uesAgentService)$'
# Checks a step could not finish (an error, or a Windows part that refused to answer). Such a step is never called BERSIH.
$script:StepErr = New-Object System.Collections.Generic.List[string]
$script:NotChecked = New-Object System.Collections.Generic.List[string]
function Add-StepError([string]$what) { $script:StepErr.Add($what) }
$script:HideUnits = @()
$script:ProcCache = $null
$script:BadSvcHist = @()
# Suspicious program files left in place (not quarantined), offered as samples: Prio 0 Defender-detected, 1 warning, 2 installed near the antivirus killer.
$script:Suspects = New-Object System.Collections.Generic.List[object]
$script:MeTimes = @(); $script:SvcEvents = @()
$script:MeNearBad = $null
$script:ActiveKiller = $false
$script:KillerWaves = $false
$script:LogonScripts = @()
$script:PiiFileNames = @{}
$MeRegKeys = 'HKLM:\SOFTWARE\ManageEngine', 'HKLM:\SOFTWARE\WOW6432Node\ManageEngine', 'HKLM:\SOFTWARE\AdventNet', 'HKLM:\SOFTWARE\WOW6432Node\AdventNet'
$SvcLeft = @()
$MeLeft = @()
$FileLeft = @()
$NeedRestart = $false
# A deleted service stays listed until the next restart, with DeleteFlag set.
function Test-ServicePendingDelete($name) {
  (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -ErrorAction SilentlyContinue).DeleteFlag -eq 1
}
function Add-Finding($Kind, $Severity, $Target, $Detail, $Extra = $null) {
  $key = "$Kind|$Target"
  # Never a Windows program: cmd.exe was marked for quarantine and a real Windows task deleted with it (WAZ-V8NC2, Nov 2026).
  if ($Kind -eq 'File' -and "$Target".StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase) -and
      (Test-Path -LiteralPath $Target -PathType Leaf) -and (Test-MicrosoftSigned $Target)) { return }
  $prev = @($Findings | Where-Object { "$($_.Kind)|$($_.Target)" -eq $key })
  if ($prev.Count) {
    # An IP-guard file replaces an earlier warning on it, or it is never removed (WAZ-3NR7T, Nov 2026: winrdgv3.exe
    # was first a "near ManageEngine" warning, so its IP-guard HIGH was dropped and it stayed). Other warnings stay.
    if ($Detail -eq 'IP-guard file' -and $prev[0].Severity -ne 'HIGH') { $prev[0].Severity = 'HIGH'; $prev[0].Detail = $Detail; $prev[0].Extra = $Extra }
    return
  }
  # Which program started a bad process, for the opt-in report (a fake FilmoraTray kept coming back, Nov 2026).
  if ($Kind -eq 'Process' -and $Extra -is [hashtable] -and $Extra.Pid) {
    try {
      $self = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$Extra.Pid)" -ErrorAction Stop
      $par = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$self.ParentProcessId)" -ErrorAction Stop
      if ($par) { $Extra.Parent = "$($par.Name) (PID $($par.ProcessId)): $($par.CommandLine)" }
    } catch {}
  }
  $Findings.Add([pscustomobject]@{ Kind = $Kind; Severity = $Severity; Target = $Target; Detail = $Detail; Extra = $Extra })
}

# Plain-Malay meaning and next step for each warning, shown under the English detail.
# A warning is something the tool will not remove by itself, so the user has to decide.
$WarnHelp = @(
  ,@('downloaded from WhatsApp Web', 'Fail ni dimuat turun dari WhatsApp Web. Malware ZIP WhatsApp sampai dengan cara ni.', 'Kalau anda tak minta fail ni atau tak kenal pengirim: padam dia. Kalau dah buka dan ada program atau VHD di dalam, jalankan tool ni dan taip Y.')
  ,@('Malware program ran', 'Rekod Windows tunjuk program malware ni pernah jalan di PC ni. Failnya mungkin dah dipadam, tapi PC ni pernah dijangkiti.', 'Jalankan tool ni dan taip Y untuk bersihkan. Tukar kata laluan bank dan emel guna telefon. Kalau tak pasti, backup dokumen dan format PC.')
  # History only: the killer file is gone. It matched 'driver' below and told victims to uninstall a program (WAZ-69CW8, Nov 2026).
  ,@('Service installed from a malware hiding place', 'Rekod lama: virus pernah pasang pembunuh antivirus di PC ni (tarikh di bawah). Fail tu dah tiada sekarang.', 'Kalau tiada merah [HIGH] lain, virus dah dibuang. Hidupkan Windows Update kalau dimatikan, dan tukar kata laluan bank dan emel guna telefon.')
  ,@('the attacker''s ManageEngine', 'Program ni dipasang hampir serentak dengan ManageEngine penggodam. Mungkin sebahagian serangan yang sama.', 'Taip Y bila tool tanya untuk hantar sampel supaya kami boleh semak. Kalau anda atau IT tak kenal program ni: Settings > Apps > Uninstall.')
  ,@('Defender detected', 'Windows Defender pernah jumpa virus di PC ni dalam 30 hari lepas.', 'Kalau nama virus tu ada ValleyRAT, Winos, Rozena atau Trojan: anggap PC pernah dijangkiti. Jalankan tool ni dan taip Y, kemudian tukar kata laluan guna telefon.')
  ,@('Windows Event Log service is off', 'Servis Windows Event Log (rekod sejarah Windows) mati. Malware matikan dia untuk sorok jejak.', 'Taip Y bila tool tanya: tool akan hidupkan semula. Kalau masih mati, hantar screenshot kepada orang yang bantu anda.')
  ,@('real-time protection was turned off', 'Perlindungan antivirus pernah dimatikan. Malware buat ni sebelum pasang dirinya.', 'Pastikan dia hidup semula: Windows Security > Virus & threat protection > Manage settings > Real-time protection: On. Lepas tu buat Full scan.')
  ,@('Windows activation crack \(KMS\)', 'Pengecualian ni dibuat oleh alat crack aktivasi Windows (KMS), bukan penggodam WhatsApp. Tugas crack tu (contoh \AutoKMS) letak balik setiap kali dia jalan.', 'Paling selamat: buang alat crack tu (padam tugas AutoKMS dan folder C:\Windows\AutoKMS), buang pengecualian, dan guna lesen Windows yang sah.')
  ,@('Defender exclusion added', 'Ada program suruh antivirus abaikan folder atau program ni. Malware buat ni supaya dia tak diperiksa.', 'Kalau bukan anda yang tambah: Windows Security > Virus & threat protection > Manage settings > Exclusions > Remove. Tool ni dah buang yang dia kenal sebagai jahat.')
  ,@('Ping32', 'Program kawalan jauh Ping32. Penggodam kempen VBS WhatsApp pasang dia untuk kawal dan intai PC anda.', 'Taip Y: tool akan buang dia, pada semua PC. Kalau office memang guna Ping32, minta IT pasang semula.')
  ,@('Firewall blocks', 'Firewall disuruh sekat semua sambungan keluar. Malware buat ni supaya antivirus tak dapat update atau hantar amaran, tapi benarkan dirinya sendiri.', 'Kalau bukan anda atau IT yang tetapkan: Windows Security > Firewall & network protection > Restore firewalls to default > Restore.')
  ,@('VulcanRAT', 'Fail driver sementara dalam folder driver Windows. VulcanRAT guna fail macam ni untuk matikan antivirus.', 'Hantar screenshot kepada orang IT. Kalau ada juga merah [HIGH], taip Y untuk bersihkan, kemudian restart.')
  ,@('ManageEngine UEMS', 'Program kawalan jauh. Office kadang pasang untuk urus PC staf. Kalau PC sendiri, penggodam yang pasang untuk kawal PC anda.', 'Kalau bukan office yang pasang: jalankan tool sekali lagi, pilih "PC sendiri" bila ditanya, kemudian taip Y.')
  ,@('IP-guard', 'Program pengintip IP-guard (OCular). Dia rakam skrin, apa yang ditaip, emel, browser dan internet.', 'Tanya IT office sama ada mereka yang pasang. Kalau bukan: cabut internet PC ni, backup dokumen, dan pasang semula Windows.')
  ,@('Remote-control program', 'Program kawalan jauh (contoh AnyDesk, UltraViewer). Sesiapa yang ada akses boleh guna PC anda dari jauh.', 'Kalau anda tak pasang sendiri: Settings > Apps > cari nama program tu > Uninstall.')
  ,@('Admin permission prompt', 'Tetingkap "Benarkan program ni buat perubahan?" dah dimatikan. Program boleh pasang diri tanpa tanya anda.', 'Taip Y bila ditanya: tool akan hidupkan semula tetingkap ni, kemudian restart PC. Atau buat sendiri: taip UAC dalam carian Windows > Change User Account Control settings > naikkan slider satu tingkat > OK.')
  ,@('Attacker server looked up', 'PC ni pernah cuba hubungi server penggodam baru-baru ini.', 'Anggap PC dijangkiti. Tukar kata laluan guna telefon. Paling selamat: backup dokumen dan format.')
  ,@('Windows Update is disabled', 'Windows Update dimatikan. Malware buat ni supaya Windows tak dapat pembaikan keselamatan.', 'Kalau bukan anda yang matikan: taip services.msc dalam carian > Windows Update > Startup type: Manual > OK.')
  ,@('SilentProcessExit', 'Bila program ni ditutup, Windows disuruh jalankan program lain. Alat debug boleh buat ni, tapi malware pun guna cara ni untuk jalankan dirinya.', 'Kalau anda tak tetapkan sendiri: hantar screenshot kepada orang IT untuk buang tetapan ni.')
  ,@('Debugger hijack:', 'Bila program ni dibuka, Windows disuruh jalankan program lain. Program yang betul (contoh Process Explorer) boleh buat ni, tapi malware pun guna cara ni untuk sekat atau ganti program.', 'Kalau anda tak tetapkan sendiri: hantar screenshot kepada orang IT untuk buang tetapan ni.')
  ,@('No antivirus is switched on', 'Tiada antivirus yang hidup di PC ni. Malware matikan antivirus dulu sebelum pasang dirinya.', 'Taip Y bila ditanya: tool hidupkan semula Windows Defender. Atau buat sendiri: Windows Security > Virus & threat protection > Manage settings > Real-time protection: On. Lepas tu buat Full scan.')
  ,@('switched off by policy', 'Ada tetapan (policy) yang paksa Windows Defender mati, walaupun lepas restart. Malware buat ni supaya antivirus tak hidup semula.', 'Kalau bukan IT office yang tetapkan: hantar screenshot kepada orang IT untuk buang tetapan ni, kemudian restart.')
  ,@('Blocklist is OFF', 'Perlindungan Windows yang sekat driver bahaya dimatikan.', 'Windows Security > Device security > Core isolation details > hidupkan Microsoft Vulnerable Driver Blocklist > restart.')
  ,@('DefExcl', 'Antivirus disuruh abaikan folder ni, jadi fail dalam tu tak diperiksa.', 'Kalau bukan anda yang tetapkan: Windows Security > Virus & threat protection > Manage settings > Exclusions > Remove.')
  ,@('extension|Extension', 'Browser dipaksa pasang extension, atau extension dipasang dari folder (bukan kedai rasmi). Extension boleh baca semua laman yang anda buka.', 'Biasa di PC office. Kalau PC sendiri: buang di browser > Extensions, atau jalankan tool semula dan pilih "PC sendiri".')
  ,@('Selenium|chromedriver', 'Alat untuk kawal Chrome secara automatik. Worm WhatsApp guna ni untuk hantar mesej kepada semua kenalan anda.', 'Kalau anda bukan programmer: padam fail atau folder tu.')
  ,@('VHD|virtual disk', 'Fail cakera maya. Malware ZIP WhatsApp sorok dirinya dalam fail macam ni.', 'Kalau bukan anda yang buat: padam fail tu (kalau ia sedang dibuka sebagai drive, Eject dulu).')
  ,@('driver|Driver', 'Driver lama yang ada lubang keselamatan. Penggodam guna driver macam ni untuk matikan antivirus.', 'Kalau tak kenal program yang pasang driver ni: Settings > Apps > uninstall program tu. Kalau tak pasti, hantar screenshot kepada orang IT.')
  ,@('rime\.dll|Hidden\+System', 'Fail yang menyamar atau tersorok dalam folder anda. Cara ni biasa diguna malware Winos.', 'Kalau tak kenal fail tu: padam. Kalau tak pasti, hantar screenshot kepada orang IT.')
  ,@('Logon script|script interpreter', 'Ada skrip yang jalan sendiri setiap kali PC hidup atau log masuk.', 'Biasa di PC office. Kalau PC sendiri dan anda tak kenal skrip tu, hantar screenshot kepada orang IT.')
  ,@('Console', 'Ada data pelik dalam registry, di tempat yang malware Winos guna untuk simpan dirinya.', 'Hantar screenshot kepada orang IT. Kalau ada juga merah [HIGH], taip Y untuk bersihkan.')
)
function Get-WarnHelp($f) {
  $txt = "$($f.Kind)|$($f.Target)|$($f.Detail)"
  foreach ($h in $WarnHelp) { if ($txt -match $h[0]) { return $h } }
}
# Plain-Malay meaning for each BAHAYA (HIGH) item. Before Dec 2026 only AMARAN had one, so a victim saw BAHAYA with just an
# English line and asked what it was (WAZ-YGELB, 22/12: a KMS crack exclusion). Specific matches first, then one per kind.
$HighHelp = @(
  ,@('cleanmgr', 'Tetapan ni buat tetingkap hitam "Administrator: cleanmgr.exe" muncul sendiri. Penggodam guna dia untuk dapat kuasa penuh di PC anda tanpa ditanya.')
  ,@('Windows activation crack \(KMS\)', 'Pengecualian ni dibuat oleh alat crack aktivasi Windows (KMS), bukan penggodam WhatsApp. Ia suruh antivirus abaikan fail crack tu.')
  ,@('UltraViewer', 'Program kawalan jauh UltraViewer. Penggodam guna dia untuk kawal PC anda dari jauh.')
  ,@('Ping32', 'Program kawalan jauh Ping32. Penggodam kempen VBS WhatsApp pasang dia untuk kawal dan intai PC anda.')
  ,@('ManageEngine', 'ManageEngine yang penggodam pasang untuk kawal PC anda dari jauh.')
  ,@('chromedriver|Selenium', 'Alat untuk kawal Chrome secara automatik. Worm WhatsApp guna ni untuk hantar mesej kepada semua kenalan anda.')
  ,@('vulnerable driver|LOLDrivers|antivirus killer', 'Driver yang penggodam guna untuk matikan antivirus.')
  ,@('^Vhd\||VHD|virtual disk', 'Fail cakera maya. Malware ZIP WhatsApp sorok dirinya dalam fail macam ni.')
  ,@('^File\|', 'Fail virus, atau fail yang virus guna.')
  ,@('^Process\|', 'Program virus yang sedang berjalan di PC ni.')
  ,@('^Service\|', 'Servis Windows yang virus pasang supaya dia jalan sendiri setiap kali PC hidup.')
  ,@('^Task\|', 'Tugas berjadual yang virus buat supaya dia jalan sendiri ikut masa atau bila PC hidup.')
  ,@('^Reg(Value|Key)\|', 'Tetapan Windows (registry) yang virus guna untuk jalan sendiri atau sorok diri.')
  ,@('^DefExcl\|', 'Antivirus disuruh abaikan tempat ni, jadi virus di situ tak diperiksa.')
  ,@('^WaSession\|', 'Login WhatsApp Web dalam browser PC ni. Penggodam boleh curi dia dan guna WhatsApp anda.')
  ,@('^Wmi\|', 'Tetapan tersorok Windows (WMI) yang jalankan virus secara automatik.')
  ,@('^WinRE\|', 'Virus sorok diri dalam folder pemulihan Windows, supaya "Reset this PC" pasang dia balik.')
  ,@('^Cert\|', 'Sijil palsu yang buat server penggodam nampak selamat di mata PC anda.')
)
function Get-HighHelp($f) {
  # Info items are varied; their AMARAN help (IP-guard, remote control, UAC, antivirus off) already fits, both lines.
  if ($f.Kind -eq 'Info') { return (Get-WarnHelp $f) }
  $txt = "$($f.Kind)|$($f.Target)|$($f.Detail)"
  $m = $null; foreach ($h in $HighHelp) { if ($txt -match $h[0]) { $m = $h[1]; break } }
  if (-not $m) { return }
  $do = if ($f.Kind -eq 'WaSession') {
    $(if ($Fix) { 'Tool log keluar WhatsApp Web di PC ni sekarang.' } else { 'Taip Y bila ditanya: tool log keluar WhatsApp Web di PC ni.' }) + ' Lepas tu di phone: WhatsApp > Peranti dipaut > log keluar semua.'
  } elseif ($Fix) { 'Tiada. Tool buang dia sekarang dan simpan backup (boleh pulih kalau perlu).' }
  else { 'Taip Y bila ditanya: tool buang dia dan simpan backup (boleh pulih kalau perlu).' }
  return ,@($null, $m, $do)
}

# Windows blue-screens when a process marked critical (BreakOnTermination) is killed.
function Test-CriticalProcess($procId) {
  try {
    if (-not ('WaZip.Nt' -as [type])) {
      Add-Type -Namespace WaZip -Name Nt -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtQueryInformationProcess(IntPtr h, int c, ref int v, int l, out int r);'
    }
    $h = (Get-Process -Id $procId -ErrorAction Stop).Handle
    $v = 0; $r = 0
    ([WaZip.Nt]::NtQueryInformationProcess($h, 29, [ref]$v, 4, [ref]$r) -eq 0) -and $v -ne 0
  } catch { $false }
}

function Test-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$SizeIndex = @{}
$NameIndex = @{}
# Size 0 means only the hash is known (Get-FileHash on a victim PC): match those by file name instead.
foreach ($k in $KnownBad + $AbusedLegit) { if ([long]$k.Size) { $SizeIndex[[long]$k.Size] = $true } elseif ($k.File) { $NameIndex[$k.File.ToLower()] = $true } }

# When the tool last cleaned this PC. A killer that stopped coming back before then is history, not active:
# WAZ-625V3 (Nov 2026) was told to reinstall Windows after the clean-up had already stopped 1,669 reinstalls.
function Get-LastFixTime {
  $t = [datetime]::MinValue
  $lf = Join-Path $QuarantineRoot 'last-fix.txt'
  if (Test-Path -LiteralPath $lf) { [void][datetime]::TryParse((Get-Content -Raw -LiteralPath $lf).Trim(), [ref]$t) }
  $t
}

# Every file under a folder, walked with a loop instead of Get-ChildItem -Recurse. Windows PowerShell 5.1
# follows folder links (junctions, symlinks), so a link that points back up the tree made it recurse until
# "call depth overflow" stopped the whole file scan (victim report, 4 Nov 2026). Links are not followed here.
function Get-TreeFiles([string]$Root) {
  $stack = New-Object System.Collections.Stack
  $stack.Push((New-Object IO.DirectoryInfo $Root))
  while ($stack.Count) {
    $d = $stack.Pop()
    $items = try { $d.GetFileSystemInfos() } catch { @() }
    if ($script:Prog.On) { $script:Prog.Files += $items.Count; Show-Prog }
    foreach ($i in $items) {
      # Windows Sandbox / container base layers hold a copied Windows (msvbvm60.dll, drivers): WAZ-955XG, Nov 2026.
      if ($i -is [IO.DirectoryInfo]) { if (-not ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $i.FullName -notmatch '(?i)\\ProgramData\\Microsoft\\Windows\\Containers$') { $stack.Push($i) } }
      else { $i }
    }
  }
}

function Get-Ioc([System.IO.FileInfo]$f) {
  if (-not $SizeIndex.ContainsKey([long]$f.Length) -and -not $NameIndex.ContainsKey($f.Name.ToLower())) { return $null }
  $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
  if (-not $h) { return $null }
  $h = $h.ToLower()
  foreach ($k in $KnownBad)    { if ($k.Sha -eq $h) { return @{ Bad = $true;  Name = $k.Name } } }
  foreach ($k in $AbusedLegit) { if ($k.Sha -eq $h) { return @{ Bad = $false; Name = $k.Name; Vendor = $k.Vendor } } }
  $null
}

function Get-UserHives {
  Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } |
    ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" }
}

# Windows tags each download with the page it came from (Zone.Identifier). web.whatsapp.com there
# ties a file to WhatsApp Web even after it was renamed or unpacked.
function Test-WaOrigin([System.IO.FileInfo]$f) {
  # The WhatsApp Desktop app keeps received files in its own Transfers folder, with no download mark
  # (WAZ-LD2EW, Nov 2026: WA-22NCC-123-112026 (2)_9433.zip in Transfers\2026-46 held the .img Defender caught).
  if ($f.FullName -match '(?i)\\5319275A\.WhatsAppDesktop_[^\\]+\\LocalState\\Sessions\\[^\\]+\\Transfers\\') { return $true }
  if ($f.FullName -notmatch '(?i)^[a-z]:\\Users\\[^\\]+\\(Downloads|Desktop|Documents)\\') { return $false }
  $z = Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
  [bool]($z | Where-Object { $_ -match '(?i)^(HostUrl|ReferrerUrl)=(blob:)?https?://web\.whatsapp\.com' })
}

# Service ImagePath (\??\C:\..., \SystemRoot\..., System32\...) to a plain file path.
function Resolve-ImagePath([string]$img) {
  $img = $img.Trim().Trim('"')
  ($img -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot -replace '^System32', "$env:SystemRoot\System32").Trim('"')
}

# The program file of a service command line: the quoted part, or the path up to its extension.
function Get-ImageFile([string]$img) {
  $img = "$img".Trim()
  if ($img.StartsWith('"')) { $e = $img.IndexOf('"', 1); if ($e -gt 0) { $img = $img.Substring(1, $e - 1) } }
  elseif ($img -match '^(.+?\.(exe|sys|dll|dat|bin|tmp|bat|cmd|vbs|vbe|js|ps1))(\s|$)') { $img = $Matches[1] }
  Resolve-ImagePath $img
}
# A service or driver file in a Winos/ValleyRAT hiding place: Public\Libraries, a folder named with symbols, or a
# driver with no file extension in the Windows drivers folder (ardrv floods and 1jlk5tbaaa, opt-in reports Nov 2026).
function Test-HideImage([string]$p) {
  if (-not $p) { return $false }
  if ($p -match '(?i)\\Users\\Public\\Libraries\\') { return $true }
  $dir = $p.Substring(0, [Math]::Max(0, $p.LastIndexOf('\')))
  foreach ($seg in @($dir -split '\\')) { if ($seg -match $SymNameRegex) { return $true } }
  # The file itself named with symbols in Temp or AppData (WAZ-RJFPZ, Dec 2026: RedCastle RCFlCtrl driver loaded
  # hundreds of times from Temp\~157453393147`~`&=!&+%4 after the attacker's ManageEngine; v133 only warned).
  if ($p -match '(?i)\\(Temp|AppData)\\' -and (Split-Path $p -Leaf) -match $SymNameRegex) { return $true }
  [bool]($p -match '(?i)\\System32\\drivers\\[^\\.]+$')
}
# The folder that is quarantined as one piece: the top folder under Public\Libraries (which normally holds no
# folders), or a symbol-named top folder under ProgramData.
function Get-HideUnit([string]$p) {
  if (-not $p) { return $null }
  foreach ($base in "$env:SystemDrive\Users\Public\Libraries\", "$env:ProgramData\", "$env:SystemDrive\Users\Public\") {
    if (-not $p.StartsWith($base, [StringComparison]::OrdinalIgnoreCase)) { continue }
    $rest = $p.Substring($base.Length)
    $top = ($rest -split '\\')[0]
    if (-not $top -or $rest -notmatch '\\') { continue }
    if ($base -like '*\Libraries\') { return (Join-Path $base.TrimEnd('\') $top) }
    if ($base -like '*\Public\' -and $top -match $PubSymRegex) { return (Join-Path $base.TrimEnd('\') $top) }
    if ($base -notlike '*\Public\' -and $top -match $SymNameRegex) { return (Join-Path $base.TrimEnd('\') $top) }
  }
  $null
}
# A random-named loader folder straight under AppData, Temp or ProgramData: {GUID}, a long hex name, or hs<hex>
# (6S85A victim, Nov 2026: RuntimeBroker.exe and Hidden+System QtsVFS.dll in AppData\Local\{GUID}\ re-dropped
# the drivers after every clean-up because only the process and the Run value were removed).
$RandDirRegex = '(?i)^(\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?|[0-9a-f]{12,20}|hs[0-9a-f]{6,10})$'
function Get-RandUnit([string]$p) {
  if (-not $p) { return $null }
  $m = [regex]::Match($p, '(?i)^([a-z]:\\(?:Users\\[^\\]+\\AppData\\(?:Local\\Temp|Local|Roaming|LocalLow)|ProgramData|Windows\\Temp))\\([^\\]+)\\')
  if (-not $m.Success) { return $null }
  $name = $m.Groups[2].Value
  if ($name -notmatch $RandDirRegex) { return $null }
  $dir = Join-Path $m.Groups[1].Value $name
  # A real program folder is large; a loader folder holds a handful of files.
  if (@(Get-TreeFiles $dir | Select-Object -First 51).Count -gt 50) { return $null }
  $dir
}
function Get-ProcCache {
  if ($null -eq $script:ProcCache) { $script:ProcCache = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) }
  $script:ProcCache
}
# The folder of a UAC-loop program goes too, or the next auto-start the malware adds starts it again.
function Add-UacLoopDir([string]$cmd) {
  $d = [regex]::Match($cmd, '(?i)[a-z]:\\[^"]*?\\AppData\\Roaming\\Microsoft\\[^\\"]+').Value
  if (-not $d -or -not (Test-Path -LiteralPath $d -PathType Container) -or $script:HideUnits -contains $d) { return }
  # One unit, like a hiding folder: files inside it already flagged move with it instead of failing on their own.
  $script:HideUnits += $d
  Add-Finding 'File' 'HIGH' $d 'Program folder hidden in AppData\Roaming\Microsoft and started at logon. Malware there asks for admin again and again until you press Yes.' @{ Unit = $true }
  foreach ($pr in Get-ProcCache) {
    $exe = [string]$pr.ExecutablePath
    if ($exe.StartsWith("$d\", [StringComparison]::OrdinalIgnoreCase)) {
      Add-Finding 'Process' 'HIGH' "$($pr.Name) (PID $($pr.ProcessId))" "Program running from a folder that asks for admin again and again: $exe" @{ Pid = $pr.ProcessId; Path = $exe }
    }
  }
}
# One finding for the whole hiding folder: every file in it goes, whatever its extension (YXP2B kept loading "3#.8"),
# and so do programs running from it.
function Add-HideUnit([string]$dir, [string]$why, [switch]$Rand) {
  if (-not $dir -or -not (Test-Path -LiteralPath $dir -PathType Container)) { return }
  if ($script:HideUnits -contains $dir) { return }
  $top = try { (New-Object IO.DirectoryInfo $dir).GetFileSystemInfos() } catch { $null }
  $files = @()
  if ($null -ne $top) {
    $files = @(Get-TreeFiles $dir | Select-Object -First 50)
    if (-not $files.Count) { return }
  }
  $script:HideUnits += $dir
  $names = if ($null -eq $top) { 'could not look inside (access blocked)' } else { (@($files | Select-Object -First 3 | ForEach-Object { $_.Name }) -join ', ') + $(if ($files.Count -gt 3) { ", ... ($($files.Count)$(if ($files.Count -ge 50) { '+' }) files)" }) }
  $det = if ($Rand) { "Random-named folder that malware runs from (ValleyRAT loader folder, re-installs the antivirus killer after every clean-up). The whole folder goes to quarantine: $names." }
         else { "Hidden folder in Public\Libraries, or a Public or ProgramData folder named with symbols (Winos/ValleyRAT hiding place). The whole folder goes to quarantine: $names." }
  if ($why) { $det += " Seen: $why." }
  Add-Finding 'File' 'HIGH' $dir $det @{ Unit = $true }
  foreach ($pr in Get-ProcCache) {
    $exe = [string]$pr.ExecutablePath; $cl = [string]$pr.CommandLine
    if ($exe.StartsWith("$dir\", [StringComparison]::OrdinalIgnoreCase) -or $cl.IndexOf("$dir\", [StringComparison]::OrdinalIgnoreCase) -ge 0) {
      Add-Finding 'Process' 'HIGH' "$($pr.Name) (PID $($pr.ProcessId))" "Program running from a malware hiding folder: $exe" @{ Pid = $pr.ProcessId; Path = $exe }
    }
  }
}
# Scheduled tasks as one list. In Safe Mode the Task Scheduler does not answer, so the task files are read instead
# (two Safe Mode reports, Nov 2026, listed no tasks and left the ManageEngine tasks behind).
# Loads the token and registry helpers. Remove-RegKeyAdmin used them before Grant-RegAdmin had loaded them, so the
# ManageEngine and AdventNet key clean-up failed with "Unable to find type [WazTokPriv]" (7M72Y, SQ9VE, Nov 2026).
function Initialize-WazTokPriv {
  if (-not ('WazTokPriv' -as [type])) {
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class WazTokPriv {
  [StructLayout(LayoutKind.Sequential, Pack = 1)] struct TP { public int Count; public long Luid; public int Attr; }
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr h, int acc, out IntPtr tok);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool LookupPrivilegeValue(string sys, string name, out long luid);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr tok, bool all, ref TP n, int len, IntPtr p, IntPtr r);
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegOpenKeyEx(IntPtr k, string sub, int opt, int sam, out IntPtr res);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegDeleteKeyEx(IntPtr k, string sub, int sam, int res);
  [DllImport("advapi32.dll")] static extern int RegCloseKey(IntPtr k);
  // Deleting a key needs DELETE on the key itself, not write access to its parent.
  public static int DeleteKey(string parent, string name) {
    IntPtr h; int r = RegOpenKeyEx(new IntPtr(unchecked((int)0x80000002)), parent, 0, 0x20119, out h);
    if (r != 0) return r;
    r = RegDeleteKeyEx(h, name, 0x100, 0); RegCloseKey(h); return r;
  }
  public static void Enable(string name) {
    IntPtr tok; if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) return;
    TP tp = new TP(); tp.Count = 1; tp.Attr = 2; LookupPrivilegeValue(null, name, out tp.Luid);
    AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
  }
}
'@
  }
}
function Grant-RegAdmin([string]$psPath) {
  # Turn on the take-ownership and restore rights the admin token already holds, then give
  # Administrators full control of an HKLM key and its subkeys.
  Initialize-WazTokPriv
  [WazTokPriv]::Enable('SeTakeOwnershipPrivilege'); [WazTokPriv]::Enable('SeRestorePrivilege')
  $sub = $psPath -replace '^HKLM:\\', ''
  $adm = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
  $todo = @($sub)
  while ($todo.Count) {
    $k = $todo[0]; $todo = @($todo | Select-Object -Skip 1)
    $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($k, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::TakeOwnership)
    if (-not $rk) { continue }
    $acl = New-Object System.Security.AccessControl.RegistrySecurity; $acl.SetOwner($adm); $rk.SetAccessControl($acl); $rk.Close()
    $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($k, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::ChangePermissions -bor [System.Security.AccessControl.RegistryRights]::ReadKey)
    $acl = $rk.GetAccessControl()
    $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($adm, 'FullControl', 'ContainerInherit', 'None', 'Allow')))
    $rk.SetAccessControl($acl)
    $todo += @($rk.GetSubKeyNames() | ForEach-Object { "$k\$_" }); $rk.Close()
  }
}

function Remove-RegKeyAdmin([string]$psPath) {
  # Delete an HKLM key and its subkeys, deepest first, without write access to the parent.
  Initialize-WazTokPriv
  $sub = $psPath -replace '^HKLM:\\', ''
  $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sub)
  if (-not $rk) { return }
  $kids = @($rk.GetSubKeyNames()); $rk.Close()
  foreach ($c in $kids) { Remove-RegKeyAdmin "$psPath\$c" }
  $i = $sub.LastIndexOf('\')
  $r = [WazTokPriv]::DeleteKey($sub.Substring(0, $i), $sub.Substring($i + 1))
  if ($r -ne 0) { throw "registry key could not be deleted (error $r): $sub" }
}

function Get-WazTasks {
  $list = @()
  if (-not $env:WAZIP_TEST_TASKFILES) { $list = @(Get-ScheduledTask -ErrorAction SilentlyContinue) }
  if ($list.Count) {
    return @($list | ForEach-Object {
      [pscustomobject]@{ TaskPath = $_.TaskPath; TaskName = $_.TaskName; Author = $_.Author; Date = $_.Date
        Txt = ((@($_.Actions) | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; ')
        Exec = @(@($_.Actions) | Where-Object { $_.Execute } | ForEach-Object { [Environment]::ExpandEnvironmentVariables(([string]$_.Execute).Trim().Trim('"')) }) }
    })
  }
  $root = Join-Path $env:SystemRoot 'System32\Tasks'
  @(foreach ($f in Get-TreeFiles $root) {
    $x = try { [xml](Get-Content -Raw -LiteralPath $f.FullName -ErrorAction Stop) } catch { $null }
    if (-not $x -or -not $x.Task) { continue }
    $rel = $f.FullName.Substring($root.Length)
    $tp = $rel.Substring(0, $rel.LastIndexOf('\') + 1)
    $acts = @($x.Task.Actions.Exec | Where-Object { $_ })
    [pscustomobject]@{ TaskPath = $tp; TaskName = $f.Name; Author = [string]$x.Task.RegistrationInfo.Author; Date = [string]$x.Task.RegistrationInfo.Date
      Txt = ((@($acts) | ForEach-Object { "$($_.Command) $($_.Arguments)" }) -join ' ; ')
      Exec = @($acts | Where-Object { $_.Command } | ForEach-Object { [Environment]::ExpandEnvironmentVariables(([string]$_.Command).Trim().Trim('"')) }) }
  })
}

# Vulnerable and malicious Windows drivers from LOLDrivers (loldrivers.io). Refresh with tools/update-loldrivers.py.
function Get-LolDrivers {
  $src = if ($env:WAZIP_TEST_LOLDRIVERS) { $env:WAZIP_TEST_LOLDRIVERS } else { Join-Path $PSScriptRoot 'data\loldrivers.csv' }
  if (-not (Test-Path -LiteralPath $src)) {
    $src = Join-Path $env:TEMP 'wazip-loldrivers.csv'
    try {
      [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
      Invoke-WebRequest -UseBasicParsing -TimeoutSec 30 -Uri 'https://raw.githubusercontent.com/afu-it/wa-zip-cleaner/main/data/loldrivers.csv' -OutFile $src -ErrorAction Stop
    } catch { return $null }
  }
  $idx = @{}
  foreach ($row in Import-Csv -LiteralPath $src) { $idx[$row.sha256.ToLower()] = $row }
  $idx
}

function Get-LolMatch([string]$path) {
  if (-not $LolDrivers -or -not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
  $h = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
  if (-not $h) { return $null }
  $lol = $LolDrivers[$h.ToLower()]
  # Defender's own KslD.sys is on the list as vulnerable, yet Defender installs and loads it from these two
  # folders on every up-to-date PC (WAZ-TN9AR, Dec 2026). A signed Microsoft copy there is not the user's to remove.
  if ($lol -and $lol.kind -ne 'malicious' -and $path -match '(?i)\\(System32\\drivers\\wd|ProgramData\\Microsoft\\Windows Defender\\Platform\\[^\\]+\\Drivers)\\[^\\]+\.sys$' -and (Test-MicrosoftSigned $path)) { return $null }
  $lol
}

# HWiNFO (hardware monitor) loads its own signed driver from Temp as HWiNFO64A_<n>.SYS, service HWiNFO_<n>.
# WAZ-N5DZS (Nov 2026) had it removed as an antivirus killer. A LOLDrivers-listed or unsigned file never counts.
# A random mixed-case name such as AtvUzFrZevJtTrD: letters only, 12-24 long, case flips at least three times.
function Test-RandomFolderName([string]$n) {
  $n -cmatch '^[A-Za-z]{12,24}$' -and [regex]::Matches($n, '[a-z][A-Z]').Count -ge 3 -and [regex]::Matches($n, '[A-Z]').Count -ge 4
}
# Core of a driver file name: 360FsFlt_win10.sys and 360FsFlt.sys -> 360fsflt, DsArk64_win10.sys -> dsark.
function Get-DriverStem([string]$name) {
  $s = ([IO.Path]::GetFileNameWithoutExtension($name).ToLower() -replace '_?win\d*$', '') -replace '[^a-z0-9]', ''
  $s -replace '(x64|x86|64|32)?\d*$', ''
}
# True when a file keeps the LOLDrivers name or the same maker prefix. 360 Total Security's installer
# unpacks 360Box64_win10.sys and 360FsFlt.sys in Temp; LOLDrivers calls that driver 360fsflt_win10.sys (WAZ-L9XTM, Nov 2026).
function Test-SameDriverName([string]$file, [string]$lolName) {
  $a = Get-DriverStem $file; $b = Get-DriverStem $lolName
  if ($a.Length -lt 3 -or $b.Length -lt 3) { return $false }
  if ($a.Contains($b) -or $b.Contains($a)) { return $true }
  $p = $b.Substring(0, 3)
  $a.StartsWith($p) -and $p -notmatch '^(win|sys|drv|dri|mic|net|int|ser|upd|ker|nvi|amd)$'
}
function Test-ToolDriver([string]$img, [string]$svcName) {
  $p = ($img.Trim().Trim('"') -replace '^\\\?\?\\', '')
  # HWiNFO and GPU-Z unpack their own driver to Temp each run: HWiNFO64A_216.SYS, HWiNFO_x64_216.sys, GPU-Z-v8.sys
  # (WAZ-8PVNC, Nov 2026). Only a validly signed copy that LOLDrivers does not list is let through.
  if ((Split-Path $p -Leaf) -notmatch '(?i)^(HWiNFO(32|64)[A-Z]?_\d+|HWiNFO_x(64|86)_\d+|GPU-Z-v\d+)\.SYS$') { return $false }
  # HWiNFO deletes its driver when it closes but leaves the service entry. With no file and nothing loaded there is
  # nothing to judge or remove; it was shown as HIGH and the victim hunted for a file that is not there (Nov 2026).
  if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
    if (-not $svcName) { return $false }
    # sc.exe reports kernel drivers too; state 1 is STOPPED in every Windows language.
    return [bool](@(& sc.exe query $svcName 2>$null) -match '^\s*STATE\s+:\s+1\s')
  }
  if (Get-LolMatch $p) { return $false }
  (Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue).Status -eq 'Valid'
}

function ConvertTo-RegExePath([string]$psPath) {
  $p = $psPath -replace '^Registry::', '' -replace '^Microsoft\.PowerShell\.Core\\Registry::', ''
  $p = $p -replace '^HKEY_USERS', 'HKU' -replace '^HKEY_LOCAL_MACHINE', 'HKLM' -replace '^HKEY_CURRENT_USER', 'HKCU'
  $p -replace '^HKLM:', 'HKLM' -replace '^HKCU:', 'HKCU'
}

# --------------------------------------------------------------- scans ---
function Scan-Registry {
  foreach ($hive in Get-UserHives) {
    foreach ($sub in '0', '1') {
      $k = "$hive\Console\$sub"
      if (Test-Path -LiteralPath $k) {
        $item = Get-Item -LiteralPath $k
        $sizes = foreach ($n in $item.GetValueNames()) {
          $v = $item.GetValue($n); if ($v -is [byte[]]) { $v.Length } }
        $big = @($sizes | Where-Object { $_ -gt 1024 }).Count
        # A 32-hex value name under Console is a strong Winos4.0 marker, whatever the blob size.
        $hex32 = [bool]($item.GetValueNames() | Where-Object { $_ -match '^[0-9a-fA-F]{32}$' })
        $sev = if ($big -gt 0 -or $hex32) { 'HIGH' } else { 'WARN' }
        $why = if ($hex32) { "32-hex value name + $big blob(s) > 1 KB" } else { "$big binary blob(s) > 1 KB" }
        Add-Finding 'RegKey' $sev $k "Console\$sub key ($why). Winos4.0 stores its module here."
      }
    }
    $c = "$hive\Console"
    if (Test-Path -LiteralPath $c) {
      $cnames = (Get-Item -LiteralPath $c).GetValueNames()
      foreach ($marker in 'IpDate', 'IpDates_sun', 'Magisk', 'FaCai2024') {
        if ($cnames -contains $marker) { Add-Finding 'RegValue' 'HIGH' "$c|$marker" "Winos4.0 C2/config marker (Console\$marker)." }
      }
    }
    foreach ($k in "$hive\Software\IpDates_info", "$hive\Software\IpDates_sun", "$hive\Software\Magisk", "$hive\Software\FaCai2024") {
      if (Test-Path -LiteralPath $k) { Add-Finding 'RegKey' 'HIGH' $k "Winos4.0 config marker ($(Split-Path $k -Leaf))." }
    }
  }
  foreach ($k in 'HKLM:\SOFTWARE\IpDates_info', 'HKLM:\SOFTWARE\WOW6432Node\IpDates_info') {
    if (Test-Path -LiteralPath $k) { Add-Finding 'RegKey' 'HIGH' $k 'Winos4.0 final-stage config (IpDates_info).' }
  }
  # ThreatBook / Huorong (2026): Silver Fox keeps its settings in these keys.
  foreach ($k in 'HKLM:\SOFTWARE\JDBCC', 'HKLM:\SOFTWARE\WOW6432Node\JDBCC', 'HKLM:\SOFTWARE\SysConfigDate', 'HKLM:\SOFTWARE\WOW6432Node\SysConfigDate') {
    if (Test-Path -LiteralPath $k) { Add-Finding 'RegKey' 'HIGH' $k 'Silver Fox settings key (Chinese security reports, 2026).' }
  }
}

function Scan-Services {
  $root = 'HKLM:\SYSTEM\CurrentControlSet\Services'
  foreach ($svc in Get-ChildItem $root -ErrorAction SilentlyContinue) {
    $p = Get-ItemProperty -LiteralPath $svc.PSPath -ErrorAction SilentlyContinue
    $img = [string]$p.ImagePath
    $name = $svc.PSChildName
    $hit = $null
    if ($name -match '^(ZyArk|ZyArkFilter)$' -or $img -match 'zyark') { $hit = 'ZyArk driver (abused Baidu anti-rootkit, kills antivirus).' }
    elseif (($name -eq 'ardrv' -or $img -match '\\ardrv\.sys') -and $img -notmatch 'OPSWAT') { $hit = 'ardrv.sys outside OPSWAT folder (abused to kill antivirus).' }
    elseif ($img -match $PersistRegex -and $img -notmatch 'OPSWAT') { $hit = "Service points at malware path: $img" }
    # Triage (Oct 2026, SSM/SOA lures): a driver loaded straight out of a Temp folder is the antivirus killer.
    elseif (($name -eq 'EmbeddedDriverService' -or $img -match '(?i)\\Temp\\[^\\]+\.sys"?$') -and -not (Test-ToolDriver $img $name)) { $hit = "Driver loaded from a Temp folder (antivirus killer): $img" }
    # Opt-in report (Nov 2026, MicroPoint chain renamed Virtual_Linux): service MSDRIVER1005 loads ProgramData\<folder>\Security_Module.dat.
    # OpenHardwareMonitor / LibreHardwareMonitor (temperature and fan programs) load WinRing0 as WinRing0_1_2_0 from
    # a Temp\tmpXXXX.tmp file (.NET GetTempFileName); WAZ-6PG72 (Dec 2026) had it removed as an antivirus killer.
    # LOLDrivers still lists WinRing0 as vulnerable, so it stays a warning there.
    elseif ($img -match '(?i)\\(ProgramData|Users|AppData)\\[^"]*\.(dat|bin|tmp|log|jpg|png|txt)"?$' -and
            -not ($name -eq 'WinRing0_1_2_0' -and $img -match '(?i)\\Temp\\tmp[0-9a-f]{1,8}\.tmp"?$')) { $hit = "Service or driver loaded from a data file (antivirus killer, ValleyRAT MicroPoint chain): $img" }
    elseif ($img.IndexOf("$QuarantineRoot\", [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = "Service runs a program from this tool's quarantine (it was moved while running and came back): $img" }
    elseif ($name -match '^(TCLService|Cndom6)$' -and $img -notmatch '(?i)\\Program Files') { $hit = "Silver Fox service (Chinese security reports): $img" }
    elseif ($img -and $img -notmatch 'OPSWAT' -and (Test-HideImage ($imf = Get-ImageFile $img)) -and -not ((Test-Path -LiteralPath $imf -PathType Leaf) -and (Test-MicrosoftSigned $imf))) {
      $hit = "Service or driver loaded from a malware hiding place (Public\Libraries, a folder named with symbols, or a driver file with no extension): $img" }
    if ($hit) {
      Add-Finding 'Service' 'HIGH' $name $hit @{ RegPath = $svc.PSPath; Image = $img }
      $u = Get-HideUnit (Get-ImageFile $img); if ($u) { Add-HideUnit $u "service $name loads it" }
    }
    # A service that launches a script interpreter from a user-writable folder is a common persistence trick.
    elseif ($img -match '(?i)\b(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32)\b' -and
            $img -match '(?i)\\(Users|ProgramData|AppData|Temp|Public)\\') {
      Add-Finding 'Service' 'WARN' $name "Service runs a script interpreter from a user folder: $img" @{ RegPath = $svc.PSPath; Image = $img }
    }
    elseif ($p.Type -in 1, 2 -and ($lol = Get-LolMatch (Resolve-ImagePath $img))) {
      if ($lol.kind -eq 'malicious') {
        Add-Finding 'Service' 'HIGH' $name "Malicious driver listed by LOLDrivers: $($lol.name)" @{ RegPath = $svc.PSPath; Image = $img }
      } else {
        Add-Finding 'Service' 'WARN' $name "Known-vulnerable driver ($($lol.name), LOLDrivers). Attackers load drivers like this to switch off antivirus. If you do not know which program installed it, uninstall that program." @{ RegPath = $svc.PSPath; Image = $img }
      }
    }
  }
  # Microsoft's blocklist stops known-bad drivers from loading. Malware or tweak tools may switch it off.
  $ci = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -ErrorAction SilentlyContinue
  if ($ci -and $null -ne $ci.VulnerableDriverBlocklistEnable -and $ci.VulnerableDriverBlocklistEnable -eq 0) {
    Add-Finding 'Info' 'WARN' 'Microsoft Vulnerable Driver Blocklist is OFF' 'Turn it on: Windows Security > Device security > Core isolation details > Microsoft Vulnerable Driver Blocklist, then restart.'
  }
  Scan-ServiceHistory
  $drv = Join-Path $env:SystemRoot 'System32\drivers\ZyArk.dat'
  if (Test-Path -LiteralPath $drv) { Add-Finding 'File' 'HIGH' $drv 'ZyArk driver data file.' }
  # VulcanRAT (Morphisec, Oct 2026) drops its driver as drivers\tp_<tick>.tmp.
  foreach ($t in Get-ChildItem -LiteralPath "$env:SystemRoot\System32\drivers" -Filter 'tp_*.tmp' -File -Force -ErrorAction SilentlyContinue) {
    Add-Finding 'File' 'WARN' $t.FullName 'Temporary driver file in the Windows drivers folder (VulcanRAT uses this name).'
  }
  # Huorong (2026): the AV killer sets the firewall to block everything going out, then allows itself.
  foreach ($fp in Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { [string]$_.DefaultOutboundAction -eq 'Block' }) {
    Add-Finding 'Info' 'WARN' "Firewall blocks all outgoing connections ($($fp.Name))" 'Silver Fox does this so antivirus cannot update. Unless you or your IT set it, restore the firewall defaults: Windows Security > Firewall & network protection > Restore firewalls to default.' @{ FwProfile = [string]$fp.Name }
  }
}

# Windows logs every service install (System event 7045). The antivirus killer is installed from a hiding place
# hundreds of times and deleted again, so it is missing from the live service list (63WYJ, RA477, YXP2B, PZUKK,
# 94V6P and UYRPQ opt-in reports, Nov 2026). Any program still on disk goes; a gone one is listed as a warning.
function Scan-ServiceHistory {
  $since = (Get-Date).AddDays(-60)
  $rx = '(?i)ManageEngine|UEMS|DesktopCentral|Endpoint Central'
  $ev = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $since } -MaxEvents 5000 -ErrorAction Stop } catch {
    if ("$($_.FullyQualifiedErrorId)" -notmatch 'NoMatchingEventsFound') { Add-StepError "service-install history: $($_.Exception.Message)" } })
  $ev = @(foreach ($e in $ev) { [pscustomobject]@{ Name = [string]$e.Properties[0].Value; Img = [string]$e.Properties[1].Value; Time = $e.TimeCreated } })
  if ($env:WAZIP_TEST_SVCEVT) {
    foreach ($x in $env:WAZIP_TEST_SVCEVT -split "`n") { $tt, $tn, $ti = $x -split '\|', 3; $ev += [pscustomobject]@{ Name = $tn; Img = $ti; Time = [datetime]$tt } }
  }
  # A Windows feature update writes every service again in the same second, the attacker's ManageEngine included, so
  # Steam, NVIDIA and game anti-cheat services looked installed together with it (WAZ-2VBFB, Dec 2026: 24 false
  # warnings). A second with 10 or more installs, at least 5 of them not ManageEngine, is that rewrite, not an install.
  $burst = @{}
  foreach ($g in $ev | Group-Object { $_.Time.ToString('yyyy-MM-dd HH:mm:ss') }) {
    if ($g.Count -ge 10 -and @($g.Group | Where-Object { "$($_.Name) $($_.Img)" -notmatch $rx }).Count -ge 5) { $burst[$g.Name] = $true }
  }
  $ev = @($ev | Where-Object { -not $burst[$_.Time.ToString('yyyy-MM-dd HH:mm:ss')] })
  $meTimes = @(); $bad = [ordered]@{}
  foreach ($e in $ev) {
    $nm = $e.Name; $img = $e.Img
    if ("$nm $img" -match $rx) { $meTimes += $e.Time; continue }
    $p = Get-ImageFile $img
    if (-not (Test-HideImage $p) -or $img -match 'OPSWAT') { continue }
    $k = $p.ToLower()
    if (-not $bad.Contains($k)) { $bad[$k] = @{ Path = $p; Name = $nm; N = 0; First = $e.Time; Last = $e.Time } }
    $b = $bad[$k]; $b.N++
    if ($e.Time -lt $b.First) { $b.First = $e.Time }
    if ($e.Time -gt $b.Last) { $b.Last = $e.Time }
  }
  foreach ($e in @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; Id = 1033, 11707; StartTime = $since } -MaxEvents 500 -ErrorAction Stop } catch {})) {
    if ("$($e.Message)" -match $rx) { $meTimes += $e.TimeCreated }
  }
  $script:MeTimes = $meTimes
  $script:SvcEvents = @($ev | Where-Object { "$($_.Name) $($_.Img)" -notmatch $rx })
  foreach ($b in $bad.Values) {
    $p = $b.Path
    if ((Test-Path -LiteralPath $p -PathType Leaf) -and (Test-MicrosoftSigned $p)) { continue }
    $when = "$($b.N) time(s), $($b.First.ToString('yyyy-MM-dd HH:mm'))..$($b.Last.ToString('yyyy-MM-dd HH:mm'))"
    $script:BadSvcHist += [pscustomobject]@{ Path = $p; Name = $b.Name; N = $b.N; First = $b.First; Last = $b.Last }
    $u = Get-HideUnit $p
    if ($u -and (Test-Path -LiteralPath $u)) { Add-HideUnit $u "installed as service $($b.Name) $when"; if ($script:HideUnits -contains $u) { continue } }
    if (Test-Path -LiteralPath $p -PathType Leaf) {
      Add-Finding 'File' 'HIGH' $p "Program installed as a service ($($b.Name), $when) from a malware hiding place (Public\Libraries, a folder named with symbols, or a driver with no file extension): antivirus killer."
    } elseif ($b.Last -ge (Get-Date).AddHours(-48) -and $b.Last -gt (Get-LastFixTime)) {
      # Still being reinstalled in waves while its folder is gone at scan time: the program that drops it is on this
      # PC and was not found (WAZ-SHR9Y, Nov 2026: four waves in two days, the last six minutes before the scan).
      $script:ActiveKiller = $true
      # Reinstalled again and again in the last hours: the loader is running now (LLW58, Nov 2026: 1,191 installs in
      # under two hours, the last one a minute before the scan). Only Safe Mode stops it before it re-drops everything.
      if ($b.N -ge 5 -and $b.Last -ge (Get-Date).AddHours(-6)) { $script:KillerWaves = $true }
      Add-Finding 'Info' 'HIGH' "Antivirus killer still active: $($b.Name)" "Windows records show $p was installed as a service $when, last on $($b.Last.ToString('yyyy-MM-dd HH:mm')). It deletes itself after each run, and the program that brings it back is still on this PC (not found by this tool). Disconnect the internet, change bank and email passwords from your phone, back up your documents and reinstall Windows. Send the report (type Y) so the program can be found."
    } elseif ($b.Last -le (Get-LastFixTime)) {
      # Before the last clean-up by this tool: history only, nothing left to remove (AFU, Nov 2026: a cleaned PC kept
      # a yellow warning that could never go away, and the victim scanned again five times).
      Add-Finding 'Info' 'OLD' "Service installed from a malware hiding place: $($b.Name)" "Windows records show $p was installed as a service $when, before the last clean-up by this tool. The file and the service are gone; this is history only."
    } else {
      Add-Finding 'Info' 'WARN' "Service installed from a malware hiding place: $($b.Name)" "Windows records show $p was installed as a service $when (the antivirus killer of Winos/ValleyRAT). The file is gone now; treat this PC as infected."
    }
  }
  # Other services installed within a day of the antivirus killer: kept as suspects for the opt-in sample upload
  # (a driver rewdmaca.sys appeared mid-infection on the WAJJE report PC, Nov 2026, and nothing looked at it).
  if ($script:BadSvcHist.Count) {
    foreach ($e in $script:SvcEvents) {
      $p = Get-ImageFile $e.Img
      if (-not $p -or $bad.Contains($p.ToLower())) { continue }
      foreach ($b in $script:BadSvcHist) {
        if ($e.Time -ge $b.First.AddHours(-24) -and $e.Time -le $b.Last.AddHours(24)) {
          $script:Suspects.Add([pscustomobject]@{ Path = $p; Prio = 2; When = $e.Time }); break
        }
      }
    }
  }
  # ManageEngine installed within an hour of that service: the attacker's (94V6P, 2F44T/UYRPQ reports, Nov 2026).
  foreach ($b in $script:BadSvcHist) {
    foreach ($t in $meTimes) {
      if ($t -ge $b.First.AddMinutes(-60) -and $t -le $b.Last.AddMinutes(60)) { $script:MeNearBad = "$($b.Name) at $($b.First.ToString('yyyy-MM-dd HH:mm'))"; break }
    }
    if ($script:MeNearBad) { break }
  }
}

function Scan-Processes {
  foreach ($p in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) {
    $cl = [string]$p.CommandLine; $exe = [string]$p.ExecutablePath
    if ($cl -match '_vmclientcore@16' -or $cl -match '(?i)-m\s+appclient\b' -or $p.Name -eq 'KafanInputService.exe' -or $exe -match '\\H\d{8,}\.exe$' -or $exe -match $StageRegex -or $exe -match $OverlordRegex -or $exe -match '(?i)\\AppData\\Roaming\\Microsoft\\Krita\\' -or
        # TankRAT hollows a RuntimeBroker it starts itself; Windows always starts the real one with -Embedding.
        ($p.Name -ieq 'RuntimeBroker.exe' -and $cl -and $cl -notmatch '(?i)-Embedding')) {
      Add-Finding 'Process' 'HIGH' "$($p.Name) (PID $($p.ProcessId))" "Malware process: $cl" @{ Pid = $p.ProcessId; Path = $exe }
    }
  }
  foreach ($c in Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $C2Ips -contains $_.RemoteAddress }) {
    $pp = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
    Add-Finding 'Process' 'HIGH' "$($pp.ProcessName) (PID $($c.OwningProcess))" "Connected to known attacker server $($c.RemoteAddress):$($c.RemotePort)" @{ Pid = $c.OwningProcess; Path = $pp.Path }
  }
  # The DNS cache shows which servers this PC looked up recently.
  foreach ($d in Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Entry -match $C2Domains } | Select-Object -ExpandProperty Entry -Unique) {
    Add-Finding 'Info' 'WARN' "Attacker server looked up: $d" 'This PC contacted a Silver Fox server recently (Kaspersky list). Treat the PC as infected: change passwords from your phone and consider reinstalling Windows.'
  }
  foreach ($d in Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Entry -match $RmmC2Domains } | Select-Object -ExpandProperty Entry -Unique) {
    Add-Finding 'Info' 'WARN' "Attacker server looked up: $d" 'This PC contacted a remote-control server used by phishing e-mails (Microsoft, Sep 2026). Treat the PC as controlled by someone else: uninstall ScreenConnect/MSP360 unless your IT installed them, and change passwords from your phone.'
  }
  foreach ($proc in Get-Process -ErrorAction SilentlyContinue) {
    try { $mods = $proc.Modules } catch { continue }
    foreach ($m in $mods) {
      if ($m.ModuleName -ieq 'rime.dll' -and $m.FileName -notmatch '\\Program Files( \(x86\))?\\') {
        Add-Finding 'Process' 'HIGH' "$($proc.ProcessName) (PID $($proc.Id))" "Loaded fake rime.dll from $($m.FileName)" @{ Pid = $proc.Id; Path = $m.FileName }
      }
      if ($m.ModuleName -match '(?i)^(libvlc|arphaDump|CRClient)\.dll$' -and $m.FileName -notmatch '(?i)\\(Program Files( \(x86\))?|Windows)\\' -and $proc.ProcessName -notmatch '(?i)^vlc$') {
        Add-Finding 'Process' 'HIGH' "$($proc.ProcessName) (PID $($proc.Id))" "Renamed program running $($m.ModuleName) from $($m.FileName) (DLL sideloading, MyCERT MA-1493)" @{ Pid = $proc.Id; Path = $proc.Path }
      }
      if ($m.ModuleName -ieq 'VSPMsg.dll' -and $m.FileName -notmatch '(?i)\\(Program Files( \(x86\))?|Windows)\\') {
        Add-Finding 'Process' 'HIGH' "$($proc.ProcessName) (PID $($proc.Id))" "Renamed Microsoft program running fake VSPMsg.dll from $($m.FileName) (ISO lure, Dec 2026)" @{ Pid = $proc.Id; Path = $proc.Path }
      }
      if ($m.ModuleName -match '(?i)^(tedutil|badata_x64)\.dll$' -and $m.FileName -notmatch '(?i)\\(Program Files( \(x86\))?|Windows)\\') {
        Add-Finding 'Process' 'HIGH' "$($proc.ProcessName) (PID $($proc.Id))" "Renamed program running fake $($m.ModuleName) from $($m.FileName) (TankRAT LHDN lure)" @{ Pid = $proc.Id; Path = $proc.Path }
      }
      if ($m.ModuleName -ieq 'msvbvm60.dll' -and $m.FileName -match '(?i)\\(AppData|ProgramData|Users\\Public)\\') {
        Add-Finding 'Process' 'HIGH' "$($proc.ProcessName) (PID $($proc.Id))" "Program running a fake msvbvm60.dll from $($m.FileName) (UltraViewer backdoor, MyCERT MA-1493)" @{ Pid = $proc.Id; Path = $proc.Path }
      }
      if ($m.ModuleName -ieq 'libcef.dll' -and $m.FileName -match '(?i)^[a-z]:\\ProgramData\\[^\\]+\\libcef\.dll$') {
        Add-Finding 'Process' 'HIGH' "$($proc.ProcessName) (PID $($proc.Id))" "Renamed program running fake libcef.dll from $($m.FileName) (Oct 2026 VHDX lure)" @{ Pid = $proc.Id; Path = $proc.Path }
      }
    }
  }
}

function Scan-Persistence {
  $runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
               'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
  foreach ($hive in Get-UserHives) {
    $runKeys += "$hive\Software\Microsoft\Windows\CurrentVersion\Run", "$hive\Software\Microsoft\Windows\CurrentVersion\RunOnce"
  }
  foreach ($k in $runKeys) {
    if (-not (Test-Path -LiteralPath $k)) { continue }
    $item = Get-Item -LiteralPath $k
    foreach ($n in $item.GetValueNames()) {
      $v = [string]$item.GetValue($n)
      if ($n -match '^OverlordAgent(-[0-9a-f]{8})?$' -or ($n -match '^WindowsUpdate_\w{4}$' -and $v -notmatch '(?i)\\Windows\\(System32|SysWOW64)\\')) {
        Add-Finding 'RegValue' 'HIGH' "$k|$n" "Auto-start of the Overlord / TankRAT remote-control trojan: $v"; continue }
      if ($v -match $UacLoopRegex) { Add-Finding 'RegValue' 'HIGH' "$k|$n" "Auto-start of a program hidden in AppData\Roaming\Microsoft (asks for admin again and again): $v"; Add-UacLoopDir $v; continue }
      if ($v -match $PersistRegex) { Add-Finding 'RegValue' 'HIGH' "$k|$n" "Auto-start: $v"; continue }
      # A Run entry whose target file is Hidden+System is a strong sign, even with an unknown name.
      # rundll32 / regsvr32 lines name the real file after the Windows program, so check every path in the line.
      foreach ($target in @(Get-CmdPaths $v)) {
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { continue }
        $a = (Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue).Attributes
        if (($a -band [IO.FileAttributes]::Hidden) -and ($a -band [IO.FileAttributes]::System)) {
          Add-Finding 'RegValue' 'HIGH' "$k|$n" "Auto-start points at a Hidden+System file: $target"
          # The file and its running copy go too: with only the Run value removed, the running program wrote it
          # straight back (WAZ-UU3YY -> P48UF, Nov 2026: c:\windows\resources\themes\explorer.exe and \resources\svchost.exe).
          $hsDetail = "Hidden+System program started by the auto-start entry $n."
          Add-Finding 'File' 'HIGH' $target $hsDetail
          foreach ($pf in @($Findings | Where-Object { $_.Kind -eq 'File' -and "$($_.Target)" -ieq $target -and $_.Severity -ne 'HIGH' })) { $pf.Severity = 'HIGH'; $pf.Detail = $hsDetail }
          foreach ($pr in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { "$($_.Path)" -ieq $target })) {
            Add-Finding 'Process' 'HIGH' "$($pr.ProcessName) (PID $($pr.Id))" "Program running from the Hidden+System file $target (auto-start entry $n)" @{ Pid = $pr.Id; Path = $pr.Path }
          }
          break
        }
      }
    }
  }
  foreach ($t in Get-WazTasks) {
    $txt = $t.Txt
    # Victim PC (Nov 2026): a root task named like Windows Update starts the Toolkit.exe sideload from AppData\Local.
    if ($t.TaskName -ieq 'WindowsUpdateSync' -and $t.TaskPath -eq '\' -and $txt -match '(?i)\\AppData\\Local\\|%LOCALAPPDATA%') {
      Add-Finding 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Fake Windows Update task that starts malware from AppData\Local: $txt" @{ Path = $t.TaskPath; Name = $t.TaskName } }
    # rundll32 / regsvr32 loading a DLL from a user or data folder (WAZ-EU5BG, Nov 2026: task \MicrosoftTokenBroker ran
    # rundll32 <AppData\Local\{GUID}>\QtsVFS.dll,VFS_Initialize and brought the loader back after every clean-up).
    if ($txt -notmatch $PersistRegex -and $txt -notmatch '(?i)ManageEngine|IP-guard' -and $txt -match '(?i)\b(rundll32|regsvr32)(\.exe)?\b') {
      $dlls = @(Get-CmdPaths $txt | Where-Object { $_ -match '(?i)\.(dll|ocx|cpl|dat|tmp)$' -and $_ -match '(?i)\\(AppData|Temp|ProgramData|Users\\Public)\\' })
      $bad = @($dlls | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) -or -not (Test-MicrosoftSigned $_) })
      if ($bad.Count) {
        Add-Finding 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Scheduled task loads a DLL from a user or data folder with rundll32/regsvr32 (ValleyRAT loader that comes back after clean-up): $txt" @{ Path = $t.TaskPath; Name = $t.TaskName }
      }
    }
    if ($t.TaskName -match '^ovd_[0-9a-f]{8}$' -and $txt -notmatch $PersistRegex) { Add-Finding 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Overlord RAT task: $txt" @{ Path = $t.TaskPath; Name = $t.TaskName } }
    if ($txt -match $UacLoopRegex) { Add-Finding 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Scheduled task runs a program hidden in AppData\Roaming\Microsoft (asks for admin again and again): $txt" @{ Path = $t.TaskPath; Name = $t.TaskName }; Add-UacLoopDir $txt }
    if ($txt -match $PersistRegex) { Add-Finding 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Scheduled task: $txt" @{ Path = $t.TaskPath; Name = $t.TaskName } }
    # VulcanRAT (Morphisec via 2-Spyware, Oct 2026) hides as a fake Windows update task that runs vulkaninfo.
    # Chinese reports (2026) and Elastic TCLBANKER: task names that copy Edge, WMI or runtime updaters.
    if ($txt -notmatch $PersistRegex -and (($t.TaskPath -match '(?i)\\Microsoft\\Windows\\AppID\\$' -and $t.TaskName -match '^MicrosoftEdgeUpdateTaskUA') -or $t.TaskName -match '^(WindowsPowerShell\.WbemScripting\.WindowsData|RuntimeOptimizeService)$')) {
      Add-Finding 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Fake system task (Silver Fox): $txt" @{ Path = $t.TaskPath; Name = $t.TaskName } }
    if ($txt -notmatch $PersistRegex -and ($t.TaskName -match '^USOPrivate( Kit)?$' -or $txt -match '(?i)\\Common Files\\vulkaninfo')) { Add-Finding 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Fake Windows update task (VulcanRAT): $txt" @{ Path = $t.TaskPath; Name = $t.TaskName } }
  }
  # Overlord RAT can also start through WMI when explorer.exe starts.
  foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue)) {
    $cmd = "$($c.ExecutablePath) $($c.CommandLineTemplate)"
    if ($c.Name -match '^ovd_c[0-9a-f]{8}$' -or $cmd -match $PersistRegex) {
      Add-Finding 'Wmi' 'HIGH' "WMI consumer $($c.Name)" "Starts malware through WMI (Overlord RAT): $cmd" @{ Name = $c.Name } }
  }
  # Overlord's WinRE hook puts the RAT back after "Reset this PC" (C:\Recovery\OEM, ResetConfig.xml).
  $oem = Join-Path $env:SystemDrive 'Recovery\OEM'
  $hook = @(Get-ChildItem -LiteralPath $oem -Filter *.bat -File -Force -ErrorAction SilentlyContinue | Where-Object {
    $b = Get-Content -Raw -LiteralPath $_.FullName -ErrorAction SilentlyContinue; $b -match '(?i)reg load HKLM\\' -and $b -match '(?i)RecoveryEnvironment' })
  if ($hook -or (Test-Path -LiteralPath (Join-Path $oem 'XRSBackupData'))) {
    Add-Finding 'WinRE' 'HIGH' $oem 'Overlord RAT hook in the recovery folder: "Reset this PC" would reinstall the RAT.' @{ Bats = @($hook | ForEach-Object { $_.Name }) }
  }
  # Microsoft (Mar 2026): the WhatsApp VBS dropper's reg add leaves a junk key that Windows never creates.
  if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Win') { Add-Finding 'RegKey' 'HIGH' 'HKLM:\SOFTWARE\Microsoft\Win' 'Junk registry key left by the WhatsApp VBS dropper (Microsoft, Mar 2026).' }
  foreach ($v in 'vulkaninfo-64.exe', 'vulkan-1.bin', 'vulkan-1.dll') {
    $p = Join-Path $env:CommonProgramFiles $v
    if (Test-Path -LiteralPath $p) { Add-Finding 'File' 'HIGH' $p 'VulcanRAT sideloading file in Common Files (WhatsApp Statement.exe lure).' }
  }
  # CloudSEK (Dec 2025): the loader switches off Windows Update so the PC stops getting fixes.
  if ((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv' -ErrorAction SilentlyContinue).Start -eq 4) {
    Add-Finding 'Info' 'WARN' 'Windows Update is disabled' 'Silver Fox switches off Windows Update. Unless you did this yourself, turn it back on: services.msc > Windows Update > Startup type Manual.'
    $script:WuOff = $true
  }
  Scan-AntivirusOff
  # ABCDoor (Kaspersky, Apr 2026) runs at logon through UserInitMprLogonScript and keeps settings in Software\CarEmu.
  foreach ($hive in Get-UserHives) {
    $logon = [string](Get-ItemProperty -LiteralPath "$hive\Environment" -ErrorAction SilentlyContinue).UserInitMprLogonScript
    if ($logon) {
      # A script in Public, ProgramData, Temp or AppData is not something an IT team sets up (WAZ-DYTEK, Nov 2026:
      # C:\Users\Public\Documents\1.bat, the WhatsApp VBS campaign's folder).
      $userDir = $logon -match '(?i)\\Users\\Public\\|\\ProgramData\\|\\Temp\\|\\AppData\\'
      $sev = if ($logon -match $PersistRegex -or $userDir) { 'HIGH' } else { 'WARN' }
      Add-Finding 'RegValue' $sev "$hive\Environment|UserInitMprLogonScript" "Logon script runs at every sign-in: $logon"
      $lf = Get-ImageFile $logon
      # cmd.exe /c start "" "<AppData>\x.exe" (WAZ-V8NC2, Nov 2026): the program it starts is the target, never cmd.exe.
      if ($lf -and $lf.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)) {
        $lf = @([regex]::Matches($logon, '(?i)[A-Z]:\\[^"*?<>|]+?\.(exe|bat|cmd|vbs|vbe|js|ps1|dll)\b') | ForEach-Object { $_.Value } |
          Where-Object { -not $_.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1)[0]
      }
      if ($userDir -and $lf -and (Test-Path -LiteralPath $lf -PathType Leaf)) {
        Add-Finding 'File' 'HIGH' $lf 'Script started at every sign-in from a user or data folder (logon script).'
        # Kept now: -Fix moves the file before the report is written.
        $script:LogonScripts += ,@($lf, @(Get-Content -LiteralPath $lf -TotalCount 20 -ErrorAction SilentlyContinue))
      }
    }
    if (Test-Path -LiteralPath "$hive\Software\CarEmu") { Add-Finding 'RegKey' 'HIGH' "$hive\Software\CarEmu" 'ABCDoor backdoor settings (Silver Fox).' }
    # Triage (Oct 2026, MicroPoint chain): a per-user CLSID with Shell\Manage\command runs the malware elevated
    # through explorer.exe shell:::{GUID}, skipping the admin prompt.
    foreach ($c in Get-ChildItem -LiteralPath "$hive\Software\Classes\CLSID" -ErrorAction SilentlyContinue) {
      $cmd = Get-Item -LiteralPath "$($c.PSPath)\Shell\Manage\command" -ErrorAction SilentlyContinue
      if (-not $cmd) { continue }
      $v = [string]$cmd.GetValue('')
      if ($v -match $PersistRegex -or $v -match '(?i)\\(ProgramData|Users|AppData|Temp)\\') {
        Add-Finding 'RegKey' 'HIGH' ($c.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'Registry::') "Hidden admin-prompt bypass runs: $v"
      }
    }
  }
  # Fixed paths from Triage, Kaspersky, Sekoia and Chinese reports (Oct 2026).
  $fixed = [ordered]@{
    "$env:ProgramData\MicroPoint" = 'ValleyRAT install folder (LHDN/tax lures, Oct 2026).'
    "$env:ProgramData\WindowsData" = 'Silver Fox work folder (ThreatBook / QiAnXin reports).'
    "$env:ProgramFiles\QNWallpaper" = 'Fake wallpaper program that carries ValleyRAT (Kaspersky, Aug 2026).'
    "$env:SystemRoot\System32\CRClient.dll" = 'Fake CRClient.dll in System32 (ValleyRAT, SENARAIDOKUMEN lure).'
    "$env:SystemDrive\XiaoH.sys" = 'Silver Fox antivirus-killer driver.'
    "$env:SystemRoot\Temp\ranchserv.jpg" = 'Silver Fox payload disguised as a picture.'
    "$env:SystemDrive\Users\Public\Download\bb.jpg" = 'ValleyRAT payload disguised as a picture (Sekoia, Malaysia).'
    "$env:SystemDrive\WhatsAppBackup\WhatsAppData.zip" = 'Stolen WhatsApp data packed for upload (Sekoia, Malaysia).'
  }
  foreach ($p in $fixed.Keys) { if (Test-Path -LiteralPath $p) { Add-Finding 'File' 'HIGH' $p $fixed[$p] } }
  # The MicroPoint chain also installs under other ProgramData names (Virtual_Linux, opt-in report Nov 2026): match its files instead.
  foreach ($d in Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -ErrorAction SilentlyContinue) {
    if ($d.FullName -eq "$env:ProgramData\MicroPoint") { continue }
    $marks = @('WinCombo.exe', 'Security_Module.dat', 'EraseCode.dat', 'magic_xe_core.dll' | Where-Object { Test-Path -LiteralPath (Join-Path $d.FullName $_) })
    if ($marks.Count) { Add-Finding 'File' 'HIGH' $d.FullName "ValleyRAT install folder (MicroPoint chain under another name): $($marks -join ', ')." }
  }
  foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
    $ac = Join-Path $u.FullName 'AppData\Local\appclient'
    if ((Test-Path -LiteralPath "$ac\python\pythonw.exe") -or (Test-Path -LiteralPath "$ac\update.bat")) {
      Add-Finding 'File' 'HIGH' $ac 'ABCDoor backdoor folder (Python remote-control malware, Silver Fox).'
    }
    $el = Join-Path $u.FullName 'AppData\Local\applogs\exception_logs.zip'
    if (Test-Path -LiteralPath $el) { Add-Finding 'File' 'HIGH' $el 'ABCDoor error log.' }
    $wh = Join-Path $u.FullName 'AppData\Local\Toolkit\winhttp.dll'
    if (Test-Path -LiteralPath $wh) { Add-Finding 'File' 'HIGH' $wh 'Fake winhttp.dll (ValleyRAT, LHDN/Open_to_view ISO lures).' }
    # Victim PC (Nov 2026): the attacker's ManageEngine installer kit hidden in Windows' own Caches folder,
    # which normally holds only cversions*.db files. DCAgentServerInfo.json names the attacker's server.
    $cache = Join-Path $u.FullName 'AppData\Local\Microsoft\Windows\Caches'
    foreach ($kit in @(Get-ChildItem -LiteralPath $cache -Recurse -Depth 1 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^(UEMSAgent\.msi|DCAgentServerInfo\.json)$' })) {
      $tgt = if ($kit.DirectoryName -ieq $cache) { $kit.FullName } else { $kit.DirectoryName }
      $srv = ''
      $js = Join-Path $kit.DirectoryName 'DCAgentServerInfo.json'
      try { $ip = [string](Get-Content -Raw -LiteralPath $js -ErrorAction Stop | ConvertFrom-Json).ServerInfoProps.SERVERIPADDRESS; if ($ip) { $srv = " Its server: $ip." } } catch {}
      Add-Finding 'File' 'HIGH' $tgt "ManageEngine installer kit hidden in the Windows Caches folder (WhatsApp ManageEngine campaign).$srv"
    }
    # WAZ-D5JY2/WLSQP/MHLSA (Dec 2026): Winos hid iexplorer.exe, winlogin.exe and a Hidden+System acrotrays.exe in a fake
    # Kaspersky folder in Roaming. Real Kaspersky installs under Program Files and ProgramData, never in a user's Roaming.
    $fk = Join-Path $u.FullName 'AppData\Roaming\Kaspersky Total Security'
    if (Test-Path -LiteralPath $fk) { Add-Finding 'File' 'HIGH' $fk 'Fake Kaspersky folder in AppData\Roaming where Winos hides its programs (real Kaspersky never installs here).' }
    # Victim photos (Dec 2026): signed Krita (K Desktop Environment e.V.) in AppData\Roaming\Microsoft\Krita asks for admin
    # again and again until the user presses Yes. Real Krita installs under Program Files, never here.
    $kr = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Krita'
    if (Test-Path -LiteralPath $kr) { Add-Finding 'File' 'HIGH' $kr 'Fake Krita folder in AppData\Roaming\Microsoft: malware uses this signed drawing program to ask for admin again and again (real Krita installs in Program Files).' }
    $wl = Join-Path $u.FullName 'AppData\Local\Temp\whatsapp_backup.lock'
    if (Test-Path -LiteralPath $wl) { Add-Finding 'File' 'HIGH' $wl 'Marker left while stealing WhatsApp data (Sekoia, Malaysia).' }
  }
  # Public\Libraries holds only library shortcuts; any folder with files in it, and any ProgramData folder named
  # with symbols, is the Winos/ValleyRAT hiding place (PZUKK, 94V6P, 63WYJ, RA477, YXP2B reports, Nov 2026).
  foreach ($d in @(Get-ChildItem -LiteralPath "$env:SystemDrive\Users\Public\Libraries" -Directory -Force -ErrorAction SilentlyContinue) +
                 @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $SymNameRegex }) +
                 @(Get-ChildItem -LiteralPath "$env:SystemDrive\Users\Public" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $PubSymRegex })) {
    Add-HideUnit $d.FullName ''
  }
  Scan-DefenderExclusions
  Scan-DefenderHistory
  Scan-LeftLoaders
  Scan-RanPrograms
  Scan-WindowsResources
  $startups = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
  $startups += Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue |
    ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
  foreach ($s in $startups) {
    Get-ChildItem -LiteralPath $s -File -ErrorAction SilentlyContinue | ForEach-Object {
      $body = ''
      if ($_.Extension -match '\.(bat|cmd|vbs|js|ps1|lnk)$') { $body = [IO.File]::ReadAllText($_.FullName) -replace "`0", '' }
      if ("$($_.Name) $body" -match $PersistRegex) { Add-Finding 'File' 'HIGH' $_.FullName 'Startup folder entry pointing at malware.' }
      # SORVEPOTEL's startup .bat builds a hidden PowerShell command out of for-loops plus base64.
      elseif ($body -match '(?i)for\s+%{1,2}\w+\s+in' -and $body -match '[A-Za-z0-9+/]{40,}') { Add-Finding 'File' 'HIGH' $_.FullName 'Startup script that hides a PowerShell command (SORVEPOTEL WhatsApp worm).' }
    }
  }
}

# C:\Windows\Resources holds themes only. A hidden program there, or one named like a Windows program, is a dropper
# copy that a Run value starts (WAZ-UU3YY -> NTANF, Nov 2026: themes\explorer.exe and svchost.exe stayed after the
# Run values were cleaned). Add-Finding already skips Microsoft-signed files under Windows.
function Scan-WindowsResources {
  $root = Join-Path $env:SystemRoot 'Resources'
  foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(exe|dll|scr|com|pif)$' })) {
    $hidden = ($f.Attributes -band [IO.FileAttributes]::Hidden) -or ($f.Attributes -band [IO.FileAttributes]::System)
    if (-not $hidden -and $f.Name -notmatch '(?i)^(explorer|svchost|spoolsv|lsass|csrss|winlogon|services|smss|taskhost\w*|conhost|dllhost|rundll32)\.exe$') { continue }
    Add-Finding 'File' 'HIGH' $f.FullName 'Program hidden in C:\Windows\Resources (only themes belong there): a copy of malware that starts itself again.'
    foreach ($pr in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { "$($_.Path)" -ieq $f.FullName })) {
      Add-Finding 'Process' 'HIGH' "$($pr.ProcessName) (PID $($pr.Id))" "Program running from C:\Windows\Resources: $($f.FullName)" @{ Pid = $pr.Id; Path = $pr.Path }
    }
  }
}

# No antivirus switched on (WAZ-LD2EW, Nov 2026: Defender was off and nothing else was registered). Security Center
# lists every antivirus with a state; bits 12-15 of productState are 1 when real-time protection is on. Windows Server
# has no Security Center, and Safe Mode does not start it, so both skip the check. AFU (WAZ-YCZFN, Dec 2026): on a
# personal PC Y switches Defender's real-time protection back on (HIGH Tidy, like the admin prompt); office PCs keep
# a warning, since company IT may run another antivirus. A PC without the Defender service gets the repair instead.
# Windows Server stays a warning too (Server 2025 reports Defender off through Security Center; servers often run so).
function Scan-AntivirusOff {
  Scan-DefenderPolicyOff
  Scan-IfeoHijack
  Scan-CleanmgrHijack
  if ($SafeAuto) { return }
  # $av stays $null when Security Center cannot be read; an empty list means it answered with no antivirus at all.
  $av = $null
  if ($env:WAZIP_TEST_AVSTATE) {
    $av = @($env:WAZIP_TEST_AVSTATE -split ';' | Where-Object { $_ -and $_ -ne 'none' } | ForEach-Object { $n, $st = $_ -split '=', 2; [pscustomobject]@{ displayName = $n; productState = [int]$st } })
  } else {
    try { $av = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop) } catch {}
  }
  # WAZ-LD2EW screenshot: Windows Security said "No action needed" while the Defender service was not running
  # (last scan and last update "Not available"). Security Center still counted it as on, so check the service too.
  $wdState = if ($env:WAZIP_TEST_WINDEFEND) { $env:WAZIP_TEST_WINDEFEND -replace '^missing$', '' } else { [string](Get-Service -Name WinDefend -ErrorAction SilentlyContinue).Status }
  $wdDead = $wdState -ne 'Running'
  $on = @($av | Where-Object { $_ -and (([int]$_.productState -shr 12) -band 0xF) -eq 1 -and -not ($wdDead -and $_.displayName -match '(?i)Windows Defender|Microsoft Defender') })
  if ($null -ne $av -and -not $on.Count) {
    $names = (@($av | ForEach-Object { $_.displayName }) | Select-Object -Unique) -join ', '
    if (-not $names) { $names = 'none' }
    $avWhy = "Windows Security reports no antivirus with real-time protection on (installed: $names; Defender service: $(if ($wdState) { $wdState } else { 'missing' })). Malware switches antivirus off before installing itself."
    $client = $env:WAZIP_TEST_AVSTATE -or [int](Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).ProductType -eq 1
    if ($wdState -and $Owner -ne 'Office' -and $client) {
      Add-Finding 'Info' 'HIGH' 'No antivirus is switched on' "$avWhy This tool switches Windows Defender back on: type Y." @{ Tidy = $true; DefOn = $true }
    } else {
      Add-Finding 'Info' 'WARN' 'No antivirus is switched on' "$avWhy Turn it back on: Windows Security > Virus & threat protection > Manage settings > Real-time protection: On, then run a Full scan."
    }
    # No Defender service at all (WAZ-EM38E, Nov 2026: Windows 10 1703 with Update off): nothing to switch on.
    # The end of the run offers a Windows repair that puts Defender back.
    if (-not $wdState) { $script:DefMissing = $true }
  }
}

# WAZ-LD2EW (Nov 2026): Image File Execution Options gave MsMpEng.exe, SecurityHealthService.exe and
# SecurityHealthSystray.exe a "Debugger" of systray.exe, so Windows ran systray.exe instead and Defender never started
# (sc start WinDefend: error 577). A debugger on a security program is never legitimate: HIGH, removed by -Fix.
# On other programs it can be a real tool (Process Explorer replaces Task Manager this way), so only a warning.
$IfeoSecurity = @('MsMpEng.exe', 'MpCmdRun.exe', 'NisSrv.exe', 'MpDefenderCoreService.exe', 'MsSense.exe', 'SecurityHealthService.exe',
  'SecurityHealthSystray.exe', 'SecHealthUI.exe', 'smartscreen.exe', 'MRT.exe')
# Windows shares this key between the 64-bit and 32-bit views, so the WOW6432Node path lists the same entries again.
# Report each once: the second copy failed to remove with "Property Debugger does not exist" (WAZ-7A6VM, WAZ-69ZDX Dec 2026).
function Scan-IfeoHijack {
  $seen = @{}
  foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
    foreach ($k in Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue) {
      $dbg = [string]$k.GetValue('Debugger')
      if (-not $dbg -or $seen["$($k.PSChildName)|$dbg"]) { continue }
      $seen["$($k.PSChildName)|$dbg"] = $true
      $key = "$root\$($k.PSChildName)"
      if ($IfeoSecurity -contains $k.PSChildName) {
        Add-Finding 'RegValue' 'HIGH' "$key|Debugger" "Debugger hijack on a security program: Windows runs $dbg instead of $($k.PSChildName), so it never starts (malware switching antivirus off)."
      } elseif ($k.PSChildName -eq 'cleanmgr.exe') {
        Add-Finding 'RegValue' 'HIGH' "$key|Debugger" "Debugger hijack on cleanmgr.exe: Windows' SilentCleanup task starts cleanmgr.exe with full admin rights, so it runs $dbg as Administrator instead (a black 'Administrator: cleanmgr.exe' window, or a hidden program). Never set up by Windows or IT."
      } else {
        Add-Finding 'RegValue' 'WARN' "$key|Debugger" "Debugger hijack: Windows runs $dbg whenever $($k.PSChildName) is started. Fine if you set this up (for example Process Explorer replacing Task Manager); otherwise malware uses it to block or replace a program."
      }
    }
  }
}

# AFU (24/12/2026): a victim kept getting a black 'Administrator: C:\WINDOWS\system32\cleanmgr.exe' window after clean-up.
# Windows' SilentCleanup task runs %windir%\system32\cleanmgr.exe as admin without asking. Malware takes it over two more
# ways besides the IFEO debugger: a 'windir' or 'systemroot' value in the user's own environment (the task then starts
# whatever that value names) and a SilentProcessExit monitor (a program started every time cleanmgr.exe closes).
# Windows never puts windir or systemroot in a user's environment, so both are HIGH and removed by -Fix.
function Scan-CleanmgrHijack {
  foreach ($hive in Get-UserHives) {
    $env1 = Get-ItemProperty -LiteralPath "$hive\Environment" -ErrorAction SilentlyContinue
    foreach ($n in 'windir', 'systemroot') {
      $v = [string]$env1.$n
      if ($v) { Add-Finding 'RegValue' 'HIGH' "$hive\Environment|$n" "User setting '$n' is changed to: $v. Windows' SilentCleanup task (cleanmgr.exe) then runs that as Administrator without asking (a black 'Administrator: cleanmgr.exe' window, or a hidden program). Windows never sets this for a user." }
    }
  }
  $seen = @{}
  foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\SilentProcessExit') {
    foreach ($k in Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue) {
      $mon = [string]$k.GetValue('MonitorProcess')
      if (-not $mon -or $seen["$($k.PSChildName)|$mon"]) { continue }
      $seen["$($k.PSChildName)|$mon"] = $true
      if ($k.PSChildName -eq 'cleanmgr.exe') {
        Add-Finding 'RegValue' 'HIGH' "$root\$($k.PSChildName)|MonitorProcess" "Exit hijack on cleanmgr.exe: every time Windows' SilentCleanup task closes cleanmgr.exe, Windows starts $mon (with admin rights). Never set up by Windows or IT."
      } else {
        Add-Finding 'RegValue' 'WARN' "$root\$($k.PSChildName)|MonitorProcess" "Exit monitor (SilentProcessExit): Windows starts $mon every time $($k.PSChildName) closes. Debugging tools can set this up; malware uses it to start itself."
      }
    }
  }
}

function Scan-DefenderPolicyOff {
  # WAZ-LD2EW (Nov 2026): DisableAntiSpyware plus five Real-Time Protection "Disable*" policies kept Defender's
  # service stopped, so a full scan sat at 0 files. AFU: -Fix removes them (a .reg copy lets -Restore put them back).
  # Office PCs keep them as a warning, since company IT may set them for another antivirus.
  $pk = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
  $off = @()
  foreach ($k in $pk, "$pk\Real-Time Protection") {
    $item = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
    if (-not $item) { continue }
    foreach ($n in $item.GetValueNames()) {
      $ok = if ($k -eq $pk) { $n -in 'DisableAntiSpyware', 'DisableAntiVirus' } else { $n -like 'Disable*' }
      if ($ok -and "$($item.GetValue($n))" -eq '1') { $off += "$k|$n" }
    }
  }
  if (-not $off.Count) { return }
  if ($Owner -eq 'Office') {
    Add-Finding 'Info' 'WARN' 'Windows Defender is switched off by policy' "Policies under $pk switch Defender off ($(@($off | ForEach-Object { ($_ -split '\|')[1] }) -join ', ')). Malware sets these so Defender stays off after a restart. Ask your IT whether they set them."
    return
  }
  foreach ($t in $off) {
    Add-Finding 'RegValue' 'HIGH' $t 'Windows Defender is switched off by policy. Malware sets this so Defender stays off after a restart; this tool removes it (restart afterwards).' @{ Tidy = $true }
  }
}

# The malware tells Windows Defender to ignore svchost.exe/QtsUpdater.exe, so antivirus scans come back clean.
function Scan-DefenderExclusions {
  $policy = @{}
  $mp = if ($env:WAZIP_TEST_MPFAIL) { $null } else { try { Get-MpPreference -ErrorAction Stop } catch { $null } }
  # Get-MpPreference fails on some PCs (0x800106ba in 5 of 7 opt-in reports, Nov 2026): read the exclusions from the registry.
  if (-not $mp) {
    $ek = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions'
    try {
      $ep = @(if (Test-Path -LiteralPath "$ek\Paths") { (Get-Item -LiteralPath "$ek\Paths" -ErrorAction Stop).GetValueNames() })
      $ex = @(if (Test-Path -LiteralPath "$ek\Processes") { (Get-Item -LiteralPath "$ek\Processes" -ErrorAction Stop).GetValueNames() })
      $mp = [pscustomobject]@{ ExclusionPath = $ep; ExclusionProcess = $ex }
    } catch { Add-StepError "Windows Defender exclusions: $($_.Exception.Message)" }
  }
  # Huorong (2026): the AV killer excludes every drive. Build machines often skip C:\ and D:\, so it takes three
  # drives, or the system drive together with cmd/powershell/wscript, before it counts.
  $driveRx = '^[A-Za-z]:\\?$'
  # Test runners keep their own exclusions (whole drives), or every later scan would be slowed by Defender.
  $keepExcl = @("$env:WAZIP_TEST_KEEP_EXCL" -split ';' | Where-Object { $_ })
  $pk = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths'
  $pnames = if (Test-Path -LiteralPath $pk) { @((Get-Item -LiteralPath $pk).GetValueNames()) } else { @() }
  $roots = @(@($pnames) + @($mp.ExclusionPath) | Where-Object { $_ -match $driveRx } | ForEach-Object { $_.Substring(0, 1).ToUpper() } | Sort-Object -Unique)
  $lolExcl = @($mp.ExclusionProcess) | Where-Object { $_ -and (Split-Path $_ -Leaf) -match '(?i)^(cmd|powershell|wscript|cscript|mshta)\.exe$' }
  $badRoot = { param($v) $v -match $driveRx -and ($roots.Count -ge 3 -or ($lolExcl -and $v.Substring(0, 1) -ieq $env:SystemDrive.Substring(0, 1))) }
  foreach ($kind in 'Processes', 'Paths') {
    $k = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\$kind"
    if (-not (Test-Path -LiteralPath $k)) { continue }
    foreach ($n in (Get-Item -LiteralPath $k).GetValueNames()) {
      $policy[$n] = $true
      $bad = if ($kind -eq 'Processes') { Test-ExclProcBad $n } else { $n -match '(?i)\\AppData\\Roaming\\Microsoft\\Update' -or $n -match $PersistRegex -or $n -match $ExclPathBadRegex -or (& $badRoot $n) }
      if ($bad) { Add-Finding 'RegValue' 'HIGH' "$k|$n" 'Windows Defender policy told to ignore this (malware hiding from antivirus).' }
      elseif ($Owner -ne 'Office' -and $keepExcl -notcontains $n) {
        Add-Finding 'RegValue' 'HIGH' "$k|$n" 'Windows Defender policy told to skip this. This tool removes every exclusion so Defender checks the whole PC again.' @{ Tidy = $true; Sweep = $true }
      }
    }
  }
  if (-not $mp) { return }
  foreach ($v in @($mp.ExclusionProcess) | Where-Object { $_ -and -not $policy[$_] }) {
    if (Test-ExclProcBad $v) {
      Add-Finding 'DefExcl' 'HIGH' "Process|$v" 'Windows Defender told to ignore this program (malware hiding from antivirus).' @{ Type = 'Process'; Value = $v }
    }
  }
  # Windows' own script runners excluded too ($lolExcl) means the user-folder exclusion is the malware's, not the owner's.
  foreach ($v in @($mp.ExclusionPath) | Where-Object { $_ -and -not $policy[$_] }) {
    if ($v -match '(?i)\\AppData\\Roaming\\Microsoft\\Update' -or $v -match $PersistRegex -or $v -match $ExclPathBadRegex) {
      Add-Finding 'DefExcl' 'HIGH' "Path|$v" 'Windows Defender told to ignore this folder (malware hiding from antivirus).' @{ Type = 'Path'; Value = $v }
    } elseif (& $badRoot $v) {
      Add-Finding 'DefExcl' 'HIGH' "Path|$v" "Windows Defender told to skip the whole $v drive (malware hiding from antivirus)." @{ Type = 'Path'; Value = $v }
    } elseif ($lolExcl -and $v -match '(?i)^[a-z]:\\Users\\|%(APPDATA|LOCALAPPDATA|TEMP|USERPROFILE)%') {
      Add-Finding 'DefExcl' 'HIGH' "Path|$v" 'Windows Defender told to skip this user folder, together with cmd/powershell/wscript (malware hiding from antivirus).' @{ Type = 'Path'; Value = $v }
    } elseif ($v -match '(?i)^[a-z]:\\Users\\|%(APPDATA|LOCALAPPDATA|TEMP|USERPROFILE)%') {
      Add-Finding 'DefExcl' 'WARN' "Path|$v" 'Windows Defender skips this user folder. Remove the exclusion unless you added it yourself.' @{ Type = 'Path'; Value = $v }
    }
  }
  # AFU (Dec 2026): every other exclusion goes too, so the PC is safe right after the clean-up: Defender checks
  # everything again. Not proof of malware (Tidy); an office PC keeps them as a warning for its IT. -Restore puts them back.
  $sweepSev = if ($Owner -eq 'Office') { 'WARN' } else { 'HIGH' }
  foreach ($pair in @(@('Process', $mp.ExclusionProcess), @('Path', $mp.ExclusionPath), @('Extension', $mp.ExclusionExtension), @('IpAddress', $mp.ExclusionIpAddress))) {
    foreach ($v in @($pair[1]) | Where-Object { $_ -and -not $policy[$_] -and $keepExcl -notcontains $_ }) {
      $t = "$($pair[0])|$v"
      $old = $Findings | Where-Object { $_.Kind -eq 'DefExcl' -and $_.Target -eq $t } | Select-Object -First 1
      if ($old) { if ($old.Severity -eq 'WARN' -and $sweepSev -eq 'HIGH') { $old.Severity = 'HIGH'; $old.Extra.Tidy = $true }; continue }
      $crack = if ($v -match $CrackRx) { ' Made by a Windows activation crack (KMS).' } else { '' }
      Add-Finding 'DefExcl' $sweepSev $t "Windows Defender told to skip this $($pair[0].ToLower()).$crack This tool removes every exclusion so Defender checks the whole PC again (-Restore puts it back)." @{ Type = $pair[0]; Value = $v; Tidy = $true; Sweep = $true }
    }
  }
  # Look inside every excluded folder (victim report, Nov 2026: AppData\Local\Microsoft\Windows\Caches and
  # AppData\Local\Toolkit were excluded). Known malware anywhere is HIGH; in a user folder, an unsigned
  # program or any script is HIGH too and goes to quarantine with -Fix. Drive roots and Windows are skipped.
  # Wildcards (C:\DeviceHub_*, ...\Local\*_*\Rainmeter.dll) and Windows\Temp or the SYSTEM profile are checked too:
  # the BCMF9 kit hid there (Nov 2026). Only Windows itself, System32, SysWOW64 and WinSxS are too big and are skipped.
  $winBig = '(?i)^' + [regex]::Escape($env:windir) + '(\\(System32|SysWOW64|WinSxS))?$'
  foreach ($v in @($mp.ExclusionPath) + @($pnames) | Where-Object { $_ } | Sort-Object -Unique) {
    $dir = [Environment]::ExpandEnvironmentVariables($v).TrimEnd('\')
    if ($dir -match $driveRx -or $dir -match $winBig) { continue }
    $hits = @(if ($dir -match '[*?]') { Get-Item -Path $dir -Force -ErrorAction SilentlyContinue } elseif (Test-Path -LiteralPath $dir) { Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue })
    if (-not $hits) { continue }
    $files = @($(foreach ($h in $hits) {
        if ($h.PSIsContainer) { if ($h.FullName -notmatch $winBig -and $h.FullName -notmatch $driveRx) { Get-TreeFiles $h.FullName } } else { $h }
      }) | Where-Object { $_.Extension -match '(?i)^\.(exe|dll|scr|vbs|vbe|js|jse|wsf|ps1|bat|cmd|hta|lnk|msi|sys)$' } | Select-Object -First 2001)
    $user = $dir -match '(?i)^[a-z]:\\Users\\' -or $v -match $ExclPathBadRegex
    $f0 = $Findings | Where-Object { $_.Kind -eq 'DefExcl' -and $_.Target -eq "Path|$v" } | Select-Object -First 1
    if ($files.Count -gt 2000) {
      if ($f0) { $f0.Detail += ' It holds over 2000 program files; they were not checked one by one.' }
      continue
    }
    $sus = @()
    foreach ($f in $files) {
      $ioc = Get-Ioc $f
      if ($ioc -and $ioc.Bad) { Add-Finding 'File' 'HIGH' $f.FullName "Known malware ($($ioc.Name)) in a folder Windows Defender was told to ignore."; $sus += $f; continue }
      if (-not $user) { continue }
      # This tool itself: run.ps1 saves it as Temp\waz-<8 hex>.ps1 and never deletes it, so a Temp exclusion made it
      # quarantine its own running copy (WAZ-D25G9). Skipped only when it carries the tool's own header.
      if ($f.Extension -eq '.ps1' -and ($f.FullName -eq $PSCommandPath -or $f.Name -match '(?i)^waz-[0-9a-f]{8}\.ps1$') -and
        ((@(Get-Content -LiteralPath $f.FullName -TotalCount 4 -ErrorAction SilentlyContinue) -join ' ') -match 'WA-ZIP Cleaner: scan and clean')) { continue }
      $script = $f.Extension -match '(?i)^\.(vbs|vbe|js|jse|wsf|ps1|bat|cmd|hta)$'
      $bin = $f.Extension -match '(?i)^\.(exe|dll|scr|sys)$'
      if ($script -or ($bin -and (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Status -ne 'Valid')) {
        Add-Finding 'File' 'HIGH' $f.FullName 'Unsigned program or script in a folder Windows Defender was told to ignore.'; $sus += $f
      }
    }
    $names = (@($sus | Select-Object -First 5 | ForEach-Object { $_.Name }) -join ', ')
    if ($sus.Count -and $user -and -not $policy[$v]) {
      $d = "Antivirus told to ignore a folder that holds programs: $names$(if ($sus.Count -gt 5) { ', ...' }). Malware hides here so Windows Defender skips it."
      if ($f0) { $f0.Severity = 'HIGH'; $f0.Detail = $d; $f0.Extra.Tidy = $false; $f0.Extra.Sweep = $false } else { Add-Finding 'DefExcl' 'HIGH' "Path|$v" $d @{ Type = 'Path'; Value = $v } }
    } elseif ($f0 -and $files.Count) {
      $f0.Detail += " It holds $($files.Count) program file(s), none flagged."
    }
  }
  # Programs Defender ignores by name: a running copy that is not signed and sits in a user-writable folder, or carries
  # a kit name, is checked here because Defender will not look at it.
  $exNames = @(@($mp.ExclusionProcess) | Where-Object { $_ } | Sort-Object -Unique)
  if ($exNames) {
    foreach ($pr in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
      $exe = [string]$pr.ExecutablePath; if (-not $exe) { continue }
      # Store apps (WindowsApps) are signed by their package, not the file, so they read as unsigned.
      if ($exe -match '(?i)^[a-z]:\\Program Files\\WindowsApps\\') { continue }
      $leaf = Split-Path $exe -Leaf
      $m = $exNames | Where-Object { if ($_ -match '\\') { $exe -like $_ } else { $leaf -like $_ } } | Select-Object -First 1
      if (-not $m -or (Test-MicrosoftSigned $exe)) { continue }
      $fi = Get-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue
      $ioc = if ($fi) { Get-Ioc $fi }
      # A wildcard alone is not a kit name: "*" or "<folder>\*" matches every program (WAZ-WTM7R).
      $kitName = ((Split-Path $m -Leaf) -notmatch '[*?]' -and (Split-Path $m -Leaf) -match $ExclProcBadRegex) -or $leaf -match $ExclProcBadRegex
      $userDir = $exe -match '(?i)\\(Users|ProgramData|Temp)\\|\\systemprofile\\'
      $unsigned = (Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction SilentlyContinue).Status -ne 'Valid'
      if (($ioc -and $ioc.Bad) -or ($unsigned -and ($userDir -or $kitName))) {
        $why = "Program Windows Defender was told to ignore by name ($m), not signed: $exe"
        Add-Finding 'Process' 'HIGH' "$($pr.Name) (PID $($pr.ProcessId))" $why @{ Pid = $pr.ProcessId; Path = $exe }
        Add-Finding 'File' 'HIGH' $exe $why
      }
    }
  }
}

# Defender often catches the disk image inside a lure ZIP while Explorer unpacks it to Temp
# (<guid>_<name>.zip.<n>\4.img), so the ZIP itself stays behind in Downloads or WhatsApp's folder.
# Find that ZIP by name so -Fix quarantines it and the opt-in report carries its hash (report, Nov 2026).
function Find-DefenderLureZip($pairs) {
  $want = [ordered]@{}
  foreach ($pr in $pairs) {
    foreach ($pp in (("$($pr[1])" -split ';') -replace '^\w+:_', '')) {
      if ($pp -match '(?i)\\[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_([^\\]+\.zip)\.[0-9a-f]+\\') { $want[$Matches[1]] = $pr[0] }
      elseif ($pp -match '(?i)^([A-Z]:\\[^>]+?\.zip)->') { $want[$Matches[1]] = $pr[0] }
    }
  }
  if (-not $want.Count) { return }
  $roots = @(foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue) {
    foreach ($sub in 'Downloads', 'Desktop', 'Documents') { Join-Path $u.FullName $sub }
    Get-ChildItem -LiteralPath (Join-Path $u.FullName 'AppData\Local\Packages') -Directory -Filter '*WhatsApp*' -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }
  }) | Where-Object { Test-Path -LiteralPath $_ }
  foreach ($k in $want.Keys) {
    $hits = if ($k -match '^[A-Za-z]:\\') { @(Get-Item -LiteralPath $k -Force -ErrorAction SilentlyContinue) } else {
      @(foreach ($r in $roots) { Get-ChildItem -LiteralPath $r -Recurse -Depth 8 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $k } }) }
    foreach ($h in $hits) {
      Add-Finding 'File' 'HIGH' $h.FullName "ZIP that held a file Windows Defender flagged as $($want[$k]). WhatsApp lure: do not open it."
    }
  }
}

# Defender's own log keeps what it found, when it was switched off and which exclusions were added,
# even after the malware removed its exclusions again. Only events since the last clean-up count.
# A program started at logon from C:\Users\Public, or from the folder of a file Defender caught. WAZ-HC5MR (Dec 2026):
# Defender removed C:\Users\Public\Qt5Core.dll, but the loader svchostsr.exe and its Run value RunApp stayed, and
# "Qt5Core.dll was not found" popped up after every restart. 69ZDX and 7A6VM had the same Run value and it was missed.
function Scan-LeftLoaders {
  $starts = @()
  $keys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
  foreach ($h in Get-UserHives) { $keys += "$h\Software\Microsoft\Windows\CurrentVersion\Run", "$h\Software\Microsoft\Windows\CurrentVersion\RunOnce" }
  foreach ($k in $keys) {
    $it = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
    if (-not $it) { continue }
    foreach ($n in $it.GetValueNames()) { $starts += [pscustomobject]@{ Kind = 'RegValue'; Target = "$k|$n"; Label = "auto-start $n"; Cmd = [string]$it.GetValue($n); Extra = $null } }
  }
  foreach ($t in Get-WazTasks) {
    $starts += [pscustomobject]@{ Kind = 'Task'; Target = "$($t.TaskPath)$($t.TaskName)"; Label = "scheduled task $($t.TaskName)"; Cmd = "$($t.Txt)"; Extra = @{ Path = $t.TaskPath; Name = $t.TaskName } }
  }
  $pub = "$env:SystemDrive\Users\Public\"
  foreach ($st in $starts) {
    foreach ($p in @(Get-CmdPaths $st.Cmd)) {
      # 69ZDX: the value was written as C:\\Users\Public\svchostsr.exe.
      $p = $p -replace '\\{2,}', '\'
      if ($p -notmatch '(?i)\.(exe|dll|scr|bat|cmd|vbs|js|ps1|com)$' -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
      $why = $null
      if ($p.StartsWith($pub, [StringComparison]::OrdinalIgnoreCase)) {
        $why = "Program in C:\Users\Public started by $($st.Label). Real programs never start from the shared Public folder; the WhatsApp malware does (svchostsr.exe, WAZ-HC5MR)."
      } elseif ($script:DefDirs -contains (Split-Path $p -Parent) -and $p -match '(?i)\\(Users|ProgramData)\\' -and $p -notmatch '(?i)\\(Program Files( \(x86\))?|Windows)\\' -and -not (Test-MicrosoftSigned $p)) {
        $why = "Program started by $($st.Label), in the same folder as a file Windows Defender caught: the loader Defender left behind."
      }
      if (-not $why) { continue }
      Add-Finding $st.Kind 'HIGH' $st.Target "$why Command: $($st.Cmd)" $st.Extra
      Add-Finding 'File' 'HIGH' $p $why
      foreach ($pr in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { "$($_.Path)" -ieq $p })) {
        Add-Finding 'Process' 'HIGH' "$($pr.ProcessName) (PID $($pr.Id))" "Program running from $p ($($st.Label))" @{ Pid = $pr.Id; Path = $pr.Path }
      }
      break
    }
  }
}
function Scan-DefenderHistory {
  $ev = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 5001, 5007; StartTime = $HistorySince } -MaxEvents 500 -ErrorAction Stop } catch { })
  $det = [ordered]@{}; $rtp = @(); $defPaths = @()
  if ($env:WAZIP_TEST_DEFDET) { $tt, $tp = $env:WAZIP_TEST_DEFDET -split '\|', 2; $defPaths += ,@($tt, $tp) }
  $recs = @(foreach ($e in $ev) {
    $d = @{}
    try { foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[[string]$n.Name] = [string]$n.'#text' } } catch { continue }
    [pscustomobject]@{ Id = $e.Id; When = $e.TimeCreated.ToString('yyyy-MM-dd'); D = $d }
  })
  if ($env:WAZIP_TEST_DEFEVT) {
    foreach ($x in $env:WAZIP_TEST_DEFEVT -split "`n") {
      $tt, $tp = $x -split '\|', 2
      $recs += [pscustomobject]@{ Id = 1116; When = (Get-Date).ToString('yyyy-MM-dd'); D = @{ 'Threat Name' = $tt; 'Path' = $tp } }
    }
  }
  foreach ($r in $recs) {
    $d = $r.D; $when = $r.When
    if ($r.Id -in 1116, 1117) {
      $t = $d['Threat Name']; if (-not $t) { continue }
      # Defender flagging this tool's own quarantine copy is not a new infection. It kept a cleaned PC showing a red
      # trojan warning, and the victim scanned again five times (WAZ-74CAK, Nov 2026). The same event can also list a
      # live copy elsewhere (D:\CtxMUi.dll, WAZ-2JS5E), so drop only the quarantine copy and paths already gone.
      if ($d['Path'] -and $d['Path'].IndexOf("$QuarantineRoot\", [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $live = @(foreach ($one in @($d['Path'] -split ';')) {
          $lp = $one.Trim() -replace '^\w+:_', ''
          if ($lp -and $lp.IndexOf("$QuarantineRoot\", [StringComparison]::OrdinalIgnoreCase) -lt 0 -and (Test-Path -LiteralPath $lp)) { "file:_$lp" }
        })
        if (-not $live.Count) { continue }
        $d['Path'] = $live -join '; '
      }
      if (-not $det.Contains($t)) { $det[$t] = @{ Count = 0; Last = $when; Path = ($d['Path'] -replace '^\w+:_', ''); LureOnly = $true } }
      # Only the lure itself (a disk image, or a file still inside a ZIP/RAR): Defender stopped it before it opened.
      $lp = @("$($d['Path'])" -split ';' | ForEach-Object { ($_.Trim() -replace '^\w+:_', '') } | Where-Object { $_ })
      if (-not $lp.Count -or @($lp | Where-Object { -not ($_ -match '(?i)\.(vhdx?|iso|img)$' -or $_ -match '(?i)\.(zip|rar|7z)->') }).Count) { $det[$t].LureOnly = $false }
      $det[$t].Count++
      $defPaths += ,@($t, $d['Path'])
    } elseif ($r.Id -eq 5001) { $rtp += $when }
    elseif ($r.Id -eq 5007 -and -not $d['Old Value'] -and $d['New Value'] -match '(?i)\\Exclusions\\(Paths|Processes|Extensions)\\(.+?) = ') {
      $ex = $Matches[2]  # read before the -match below replaces $Matches
      $why = if ($ex -match $CrackRx) { ' Made by a Windows activation crack (KMS), not by the WhatsApp malware; its task puts it back each time it runs.' } else { '' }
      Add-Finding 'Info' 'WARN' "Defender exclusion added: $ex" "Added on $when. If it is no longer in the exclusion list, it was removed since.$why"
    }
  }
  foreach ($t in $det.Keys) {
    # History, not a warning: the red "format the PC" advice sent one user back to scan four times (WAZ-TYM3F, Nov 2026).
    if ($det[$t].LureOnly) {
      Add-Finding 'Info' 'OLD' "Windows Defender blocked a WhatsApp lure file before it opened ($t, $($det[$t].Last))" "Nothing ran: Defender removed $($det[$t].Path)"
      continue
    }
    Add-Finding 'Info' 'WARN' "Defender detected: $t" "Windows Defender found this $($det[$t].Count) time(s), last on $($det[$t].Last): $($det[$t].Path)"
  }
  Find-DefenderLureZip $defPaths
  # Folders Defender caught a file in, for Scan-LeftLoaders.
  $script:DefDirs = @(foreach ($dp in $defPaths) { foreach ($one in @(([string]$dp[1]) -split ';')) {
    $one = $one.Trim() -replace '^\w+:_', ''
    if ($one -match '^[A-Za-z]:\\' -and $one -notmatch '->') { Split-Path $one -Parent }
  } })
  foreach ($dp in $defPaths) {
    foreach ($one in @(([string]$dp[1]) -split ';')) {
      $one = $one.Trim() -replace '^\w+:_', ''
      if ($one -match '^[A-Za-z]:\\') { $script:Suspects.Add([pscustomobject]@{ Path = $one; Prio = 0; When = (Get-Date) }) }
    }
  }
  if ($rtp) { Add-Finding 'Info' 'WARN' 'Defender real-time protection was turned off' "Last on $($rtp[0]) ($($rtp.Count) time(s) since $($HistorySince.ToString('yyyy-MM-dd')))." }
}

# Windows remembers which programs ran (Program Compatibility Assistant list on Windows 11, and
# Prefetch), even when the file is gone. A known malware name there means it ran on this PC.
function Test-MalwareRun([string]$path) {
  $leaf = Split-Path $path -Leaf
  $path -match $PersistRegex -or $path -match $StageRegex -or $leaf -match $ExeLureRegex -or $leaf -match $LureRegex -or
  $path -match '(?i)\\Common Files\\vulkaninfo' -or
  $path -match '(?i)\\5319275A\.WhatsAppDesktop_[^\\]+\\LocalState\\Sessions\\[^\\]+\\Transfers\\[^\\]+\.(exe|scr)$'
}
function Scan-RanPrograms {
  $pca = if ($env:WAZIP_TEST_PCA) { $env:WAZIP_TEST_PCA } else { "$env:SystemRoot\appcompat\pca\PcaAppLaunchDic.txt" }
  foreach ($line in @(Get-Content -LiteralPath $pca -ErrorAction SilentlyContinue)) {
    $path, $ts = ([string]$line).Trim() -split '\|', 2
    if (-not $path -or -not (Test-MalwareRun $path)) { continue }
    $when = [datetime]::MinValue
    # PCA times are UTC.
    if (-not [datetime]::TryParse([string]$ts, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$when)) { $when = Get-Date }
    if ($when -lt $HistorySince) { continue }
    Add-Finding 'Info' 'WARN' "Malware program ran: $path" "Windows records show it ran on $($when.ToString('yyyy-MM-dd')) (the file may already be deleted)."
  }
  # Prefetch names are PROGRAM.EXE-1A2B3C4D.pf; the file's write time is the last run.
  $pf = if ($env:WAZIP_TEST_PREFETCH) { $env:WAZIP_TEST_PREFETCH } else { "$env:SystemRoot\Prefetch" }
  foreach ($f in Get-ChildItem -LiteralPath $pf -Filter *.pf -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $HistorySince }) {
    $exe = $f.Name -replace '-[0-9A-F]{8}\.pf$', ''
    if ($exe -match '(?i)\.(exe|scr)$' -and (Test-MalwareRun "\$exe")) {
      Add-Finding 'Info' 'WARN' "Malware program ran: $exe" "Windows Prefetch shows it ran, last on $($f.LastWriteTime.ToString('yyyy-MM-dd')) (the file may already be deleted)."
    }
  }
}

function Scan-Files {
  # ProgramData is walked one level down so Docker's Windows container layers (docker\windowsfilter,
  # tens of thousands of copied Windows files) are skipped. Top-level files are still checked.
  $roots = @(Get-ChildItem -LiteralPath $env:ProgramData -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'docker' } | ForEach-Object { $_.FullName })
  $roots += "$env:ProgramData\docker\config", "$env:SystemDrive\Users\Public", "$env:SystemRoot\Temp", "$env:SystemRoot\Tasks"
  foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
    $roots += 'Downloads', 'Desktop', 'Documents', 'AppData\Roaming', 'AppData\Local\Temp', 'AppData\Local\Packages', 'AppData\Local\Toolkit',
                 'AppData\Local\Microsoft\Windows\Explorer', 'AppData\Local\Overlord' |
      ForEach-Object { Join-Path $u.FullName $_ }
    # Victim report (2 Nov 2026): a sideload pair hidden in AppData\Local\<16 random hex characters>.
    $roots += @(Get-ChildItem -LiteralPath (Join-Path $u.FullName 'AppData\Local') -Directory -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -cmatch '^[0-9A-F]{16}$' -or $_.Name -match '(?i)^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$' } | ForEach-Object { $_.FullName })
  }
  $exts = '\.(zip|rar|7z|vhd|vhdx|img|iso|dll|exe|scr|dat|cnf|sys|tar|vbs|vbe|js|wsf|lnk|msi|mst|key)$|^DCAgentServerInfo\.json$|^UX64$'
  $wsh = New-Object -ComObject WScript.Shell
  # WAZIP_TIMING=1 prints how long each folder takes (used to find slow folders on CI and real PCs).
  $live = @($roots | Where-Object { Test-Path -LiteralPath $_ }); $ri = 0
  foreach ($r in $live) {
    Set-Prog ($ri / [Math]::Max(1, $live.Count)) ($r -replace '^[A-Za-z]:\\Users\\[^\\]+\\', '' -replace '^[A-Za-z]:\\', ''); $ri++
    $sw = [Diagnostics.Stopwatch]::StartNew(); $tn = 0
    Get-TreeFiles $r |
      Where-Object { $_.Name -match $exts } | ForEach-Object {
        $f = $_
        $tn++
        $ioc = Get-Ioc $f
        if ($ioc -and $ioc.Bad) { Add-Finding 'File' 'HIGH' $f.FullName "Known malware: $($ioc.Name)"; return }
        if ($ioc -and -not $ioc.Bad -and $f.FullName -notmatch [regex]::Escape($ioc.Vendor)) {
          Add-Finding 'File' 'HIGH' $f.FullName "Legit file abused by malware, in wrong place: $($ioc.Name)"; return }
        # SORVEPOTEL (Trend Micro, Oct 2025): a shortcut named like a document that runs hidden
        # cmd/PowerShell to download the next stage.
        if ($f.Extension -ieq '.lnk') {
          $l = try { $wsh.CreateShortcut($f.FullName) } catch { $null }
          if ($l -and $l.TargetPath -match '(?i)\\(cmd|powershell|pwsh|mshta|wscript|cscript)\.exe$' -and
              $l.Arguments -match '(?i)(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|for\s+%{1,2}\w+\s+in|DownloadString|\bIEX\b|https?://(?!(localhost|127\.0\.0\.1)[:/]))') {
            # A link to this PC's own address (V-Ray Swarm UI: start http://localhost:24267) downloads nothing (WAZ-WTM7R).
            Add-Finding 'File' 'HIGH' $f.FullName "Shortcut disguised as a document runs hidden commands (SORVEPOTEL WhatsApp worm): $(Split-Path $l.TargetPath -Leaf) $($l.Arguments.Substring(0, [Math]::Min(80, $l.Arguments.Length)))"
          } elseif ($f.Name -match $LureRegex) { Add-Finding 'File' 'HIGH' $f.FullName 'WhatsApp lure file name.' }
          elseif (Test-WaOrigin $f) { Add-Finding 'File' 'HIGH' $f.FullName 'Shortcut downloaded from WhatsApp Web. Real documents are never shortcuts.' }
          return
        }
        if ($f.Name -match $LureRegex) { Add-Finding 'File' 'HIGH' $f.FullName 'WhatsApp lure file name.'; return }
        # Victim PC (Nov 2026): a signed game program renamed Toolkit.exe loads a fake unityplayer.dll from its own
        # folder, with the payload in UX64. A task named WindowsUpdateSync starts it at every logon.
        if ($f.DirectoryName -match '(?i)\\AppData\\Local\\Toolkit$' -and $f.Name -match '(?i)^(unityplayer\.dll|UX64)$' -and
            (Test-Path -LiteralPath (Join-Path $f.DirectoryName 'Toolkit.exe')) -and (Test-Path -LiteralPath (Join-Path $f.DirectoryName 'unityplayer.dll'))) {
          Add-Finding 'File' 'HIGH' $f.FullName 'Fake unityplayer.dll / UX64 payload loaded by a signed program renamed Toolkit.exe (DLL sideloading, victim PC Nov 2026).'; return }
        if ($f.FullName -match $OverlordRegex) {
          Add-Finding 'File' 'HIGH' $f.FullName 'Overlord / TankRAT remote-control trojan file (hidden thumbcache_, DeviceSync or Overlord folder).'; return }
        # ISO lure (member lab report, Dec 2026): real VSPMsg.dll only ships with Visual Studio under Program Files.
        if ($f.Name -ieq 'VSPMsg.dll' -and $f.DirectoryName -notmatch '(?i)\\(Program Files( \(x86\))?|Windows)(\\|$)' -and
            (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Status -ne 'Valid') {
          Add-Finding 'File' 'HIGH' $f.FullName 'Fake VSPMsg.dll beside a renamed Microsoft program (ISO lure that downloads a remote-control trojan, Dec 2026).'; return }
        if ($f.Name -match '(?i)^(tedutil|badata_x64)\.dll$' -and $f.DirectoryName -notmatch '(?i)\\(Program Files( \(x86\))?|Windows)(\\|$)') {
          Add-Finding 'File' 'HIGH' $f.FullName 'Fake tedutil.dll / badata_x64.dll beside a signed program renamed as a document (TankRAT LHDN lure).'; return }
        if ($f.Name -ieq 'event.dll' -and $f.FullName -match '(?i)^[a-z]:\\Users\\' -and
            (Get-ChildItem -LiteralPath $f.DirectoryName -Filter *.exe -File -ErrorAction SilentlyContinue) -and
            (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Status -ne 'Valid') {
          Add-Finding 'File' 'HIGH' $f.FullName 'Unsigned event.dll beside a program in a user folder (Overlord DonutLoader lure).'; return }
        if ($f.Extension -match '(?i)^\.(exe|dll)$' -and $f.Directory.Name -cmatch '^[0-9A-F]{16}$' -and $f.Directory.Parent.FullName -match '(?i)\\AppData\\Local$') {
          Add-Finding 'File' 'HIGH' $f.FullName 'Program in a random-named AppData\Local folder (sideload pair; Defender found CrashHunter_PC3.dll like this, Nov 2026).'; return }
        # Victim report (Malwarebytes, 30 Oct 2026): client.exe and keylogger.exe in this made-up folder, started by Run values named WindowsUpdate.
        if ($f.FullName -match '(?i)\\AppData\\Roaming\\Microsoft\\Windows\\System\\[^\\]+\.(exe|dll)$') {
          Add-Finding 'File' 'HIGH' $f.FullName 'Malware in a fake Windows\System folder under AppData (downloader / keylogger seen on a victim PC).'; return }
        if ($f.FullName -match $StageRegex -or $f.Name -ieq 'active_desktop_render_x64.dll' -or $f.Name -ieq 'desk_compositor_x64.dll') {
          Add-Finding 'File' 'HIGH' $f.FullName 'SilverFox loader DLL (fake Microsoft\Update folder or KuGou/desk_compositor variant).'; return }
        if ($f.Name -match '(?i)\.(iso|img)$' -and $f.FullName -match $TempZipRegex) {
          Add-Finding 'File' 'HIGH' $f.FullName 'Disk image opened straight from a ZIP or other archive. This is how the WhatsApp ZIP lure starts.'; return }
        if ($f.Name -match '(?i)\.vhdx?$' -and $f.Name -ine 'ext4.vhdx' -and
            $f.FullName -match '(?i)^[a-z]:\\Users\\' -and
            $f.FullName -notmatch '(?i)\\AppData\\Local\\(Docker\\|Packages\\(?!5319275A\.WhatsAppDesktop))') {
          if (Test-WaOrigin $f) { Add-Finding 'File' 'HIGH' $f.FullName 'Virtual disk (VHD) downloaded from WhatsApp Web. The WhatsApp ZIP hides its payload in a VHD.'; return }
          # Explorer unpacks a file opened straight from a ZIP to Temp\<guid>_<zip name>.zip.<n>\ (Notis Denda.zip report, Nov 2026)
          # or Temp\<guid>_<name>.zip.<name>.zip\ (MYS2026C*.zip report, Nov 2026).
          if ($f.FullName -match $TempZipRegex) { Add-Finding 'File' 'HIGH' $f.FullName 'Virtual disk (VHD) opened straight from a ZIP or other archive. This is how the WhatsApp ZIP lure starts.'; return }
          Add-Finding 'File' 'WARN' $f.FullName 'Virtual disk (VHD) in a user folder. The WhatsApp ZIP hides its payload in a VHD; delete it unless you made it.'; return }
        # Victim sample (4 Nov 2026, TBK20261104_9635.zip): renamed Edge notification_helper.exe loads a fake dbghelp.dll from its own folder.
        if ($f.Name -ieq 'dbghelp.dll' -and $f.FullName -match '(?i)^[a-z]:\\Users\\' -and
            (Get-ChildItem -LiteralPath $f.DirectoryName -Filter *.exe -File -ErrorAction SilentlyContinue) -and
            (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Status -ne 'Valid') {
          Add-Finding 'File' 'HIGH' $f.FullName 'Unsigned dbghelp.dll beside a program in a user folder (DLL sideloading, TBK lure).'; return }
        # CloudSEK (Dec 2025): signed Xunlei Thunder.exe dropped next to a fake libexpat.dll.
        if ($f.Name -ieq 'libexpat.dll' -and $f.DirectoryName -notmatch '\\Program Files( \(x86\))?\\' -and
            (Test-Path -LiteralPath (Join-Path $f.DirectoryName 'Thunder.exe'))) {
          Add-Finding 'File' 'HIGH' $f.FullName 'Fake libexpat.dll next to Thunder.exe (DLL sideloading, Silver Fox).'; return }
        # Trend Micro: the worm drops Selenium (WebDriver.dll) and chromedriver.exe in the user's Temp folder.
        if ($f.Name -ieq 'chromedriver.exe' -and $f.FullName -match '(?i)\\AppData\\Local\\Temp\\') {
          $sev = if (Get-ChildItem -LiteralPath $f.DirectoryName -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^(WebDriver\.dll|wppconnect(-wa)?\.js)$' }) { 'HIGH' } else { 'WARN' }
          Add-Finding 'File' $sev $f.FullName 'chromedriver in the Temp folder: the WhatsApp worm uses it to control Chrome and message your contacts.'; return }
        if ($f.Name -match '(?i)^wppconnect(-wa)?\.js$') { Add-Finding 'File' 'HIGH' $f.FullName 'WhatsApp automation script the worm uses to message all your contacts.'; return }
        if ($f.Name -match $ExeLureRegex) { Add-Finding 'File' 'HIGH' $f.FullName 'Fake document program (Silver Fox tax/statement lure).'; return }
        # Securelist (Jun 2026, 80% of victims in Malaysia): scripts sent over WhatsApp install a ManageEngine agent.
        if ($f.Extension -match '(?i)^\.(vbs|vbe|wsf)$' -and $f.FullName -match '(?i)\\5319275A\.WhatsAppDesktop_[^\\]+\\LocalState\\Sessions\\[^\\]+\\Transfers\\') {
          Add-Finding 'File' 'HIGH' $f.FullName 'Script file received through WhatsApp. Real documents are never scripts (WhatsApp VBS campaign).'; return }
        if ($f.FullName -match '(?i)(\\Users\\Public\\Documents\\[^\\]+|\\Windows\\Tasks)\\' -and $f.Name -match '(?i)(\.(vbs|vbe)|^UEMSAgent\.(msi|mst)|^DCAgentServerInfo\.json)$') {
          Add-Finding 'File' 'HIGH' $f.FullName 'Hidden script or ManageEngine installer kit from the WhatsApp VBS campaign.'; return }
        # Oct 2026 reports: Triage (encrashRep chain), C1BAS (ExceptCatch.dll), Netresec (Ping32 CoreShield.msi),
        # Sekoia (SyncFuture <ip>ClientSetup.exe), Elastic (TCLBANKER hostfxr.exe), Chinese reports (drivers and tools).
        if ($f.FullName -match '(?i)\\Users\\Public\\Libraries\\' -and $f.Name -match '(?i)^(webview2_integration\.exe|encrashrep\.dll)$') { Add-Finding 'File' 'HIGH' $f.FullName 'ValleyRAT loader hidden in Public\Libraries (INVOIS/Memeriksa VHD lures).'; return }
        # Victim report (2 Nov 2026): hidden SyncEngineDatabase.db.exe in Public\Libraries\<folder named with symbols>.
        # Public\Libraries normally holds only library shortcuts, never programs.
        if ($f.Extension -match '(?i)^\.(exe|dll|scr)$' -and ($f.FullName -match '(?i)\\Users\\Public\\Libraries\\' -or $f.Directory.Name -match '[{}()\[\]@#!%&+=~,][^\\]*[{}()\[\]@#!%&+=~,][^\\]*[{}()\[\]@#!%&+=~,][^\\]*[{}()\[\]@#!%&+=~,]')) {
          Add-Finding 'File' 'HIGH' $f.FullName 'Program hidden in Public\Libraries or in a folder named with symbols (Winos/ValleyRAT hiding place).'; return }
        if ($f.Name -ieq 'ExceptCatch.dll') { Add-Finding 'File' 'HIGH' $f.FullName 'Silver Fox loader DLL (ExceptCatch.dll).'; return }
        if ($f.Name -ieq 'CoreShield.msi' -and $f.FullName -match '(?i)^[a-z]:\\Users\\') { Add-Finding 'File' 'HIGH' $f.FullName 'Ping32 remote-control installer from the WhatsApp VBS campaign (Netresec).'; return }
        if ($f.Name -match '^\d{1,3}(\.\d{1,3}){3}ClientSetup\.exe$') { Add-Finding 'File' 'HIGH' $f.FullName 'SyncFuture remote-control installer named after the attacker server (Sekoia).'; return }
        if ($f.FullName -match '(?i)\\msvc-rt14\\bin\\hostfxr\.exe$') { Add-Finding 'File' 'HIGH' $f.FullName 'TCLBANKER loader (Elastic).'; return }
        if ($f.Name -match '(?i)^(rwdriver|kabuto|XiaoH)\.sys$') { Add-Finding 'File' 'HIGH' $f.FullName 'Silver Fox antivirus-killer driver.'; return }
        if ($f.FullName -match '(?i)\\Users\\Public\\Documents\\' -and $f.Name -match '(?i)^((funzip|men|KANG|kail|NtHandleCallback)\.exe|(edr|me)\.key)$') { Add-Finding 'File' 'HIGH' $f.FullName 'Silver Fox tool dropped in Public\Documents (Chinese security reports).'; return }
        if ($f.FullName -match '(?i)\\ProgramData\\EDS\d{4}\\') { Add-Finding 'File' 'HIGH' $f.FullName 'Hidden work folder of the WhatsApp VBS dropper (Microsoft, Mar 2026).'; return }
        # Reading version info opens the file, so only try DLLs (and sc.exe) the size of curl or bitsadmin.
        if (($f.Extension -ieq '.dll' -or $f.Name -ieq 'sc.exe') -and $f.Length -gt 150KB -and $f.Length -lt 1MB -and $f.FullName -match '(?i)\\(ProgramData|Users\\Public)\\' -and [string]$f.VersionInfo.OriginalFilename -match '(?i)^(curl|bitsadmin)\.exe') {
          Add-Finding 'File' 'HIGH' $f.FullName 'curl or bitsadmin renamed to a Windows DLL name (WhatsApp VBS campaign downloader).'; return }
        if (Test-ScriptLure $f) { Add-Finding 'File' 'HIGH' $f.FullName 'Script disguised as a document (WhatsApp VBS campaign).'; return }
        # Antivirus-killer drivers dropped in Temp as KV<8 hex>.sys (WAZ-AZVRM, Nov 2026; KV37F60000.sys in IOCS.md).
        if ($f.Name -match '^KV[0-9A-F]{8}\.sys$' -and $f.FullName -match '(?i)\\Temp\\') {
          Add-Finding 'File' 'HIGH' $f.FullName 'Antivirus-killer driver left in the Temp folder by the WhatsApp malware.'; return }
        if ($f.Extension -ieq '.sys' -and ($lol = Get-LolMatch $f.FullName)) {
          $sev = if ($lol.kind -eq 'malicious') { 'HIGH' } else { 'WARN' }
          # Renamed vulnerable driver left in Temp: stprocessmonitor.sys as EmbeddedDriverService.sys (WAZ-P9WPT, Nov 2026).
          if ($sev -eq 'WARN' -and $f.FullName -match '(?i)\\Temp\\' -and -not (Test-SameDriverName $f.Name ([string]$lol.name)) -and (Get-DriverStem ([string]$lol.name)).Length -ge 3 -and -not (Test-ToolDriver $f.FullName)) {
            Add-Finding 'File' 'HIGH' $f.FullName "Renamed vulnerable driver ($($lol.name), LOLDrivers) left in a Temp folder by the WhatsApp malware to switch off antivirus."; return }
          # No program keeps its driver loose in AppData\Roaming\Microsoft: WinRing0x64.sys there came with a task
          # MyApp running AppData\Roaming\service.exe that Defender caught 46 times (WAZ-7CDG8/KTKVU, Nov 2026).
          if ($sev -eq 'WARN' -and $f.DirectoryName -match '(?i)\\AppData\\Roaming\\Microsoft$') {
            Add-Finding 'File' 'HIGH' $f.FullName "Vulnerable driver ($($lol.name), LOLDrivers) hidden in the AppData\Roaming\Microsoft folder. Malware drops it there to switch off antivirus or run a crypto-miner."; return }
          Add-Finding 'File' $sev $f.FullName "Driver listed by LOLDrivers ($($lol.kind)): $($lol.name). Attackers use these to switch off antivirus."; return }
        if ($f.Name -match '(?i)^(eneio64|plcc3a)\.dat$') { Add-Finding 'File' 'HIGH' $f.FullName 'Encrypted payload from the October 2026 WhatsApp ZIP wave.'; return }
        if ($f.Name -match '^dd_vcredist_x86_.*_vcRuntimeMinimum_x86\.exe$') { Add-Finding 'File' 'HIGH' $f.FullName 'Fake Visual C++ installer (Winos4.0 next stage).'; return }
        if ($f.Name -ieq 'rime.dll' -and $f.DirectoryName -notmatch '\\Program Files( \(x86\))?\\') {
          $sev = if (Get-ChildItem -LiteralPath $f.DirectoryName -Filter *.exe -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(KafanInputService|H\d{8,})\.exe$' }) { 'HIGH' } else { 'WARN' }
          Add-Finding 'File' $sev $f.FullName 'rime.dll outside Program Files (DLL sideloading).'
        }
        # MyCERT MA-1493: signed VLC / ArphaSDK / UltraViewer programs renamed as documents load these DLLs from their own folder.
        # Needs a program beside it to load it; WeChat's own video player plugin ships libvlc.dll (WAZ-4DX9C, Nov 2026).
        if ($f.Name -ieq 'libvlc.dll' -and $f.DirectoryName -notmatch '\\Program Files( \(x86\))?\\' -and
            $f.DirectoryName -notmatch '(?i)\\Tencent\\(xwechat|WeChat)[^\\]*\\XPlugin\\' -and
            -not (Test-Path -LiteralPath (Join-Path $f.DirectoryName 'vlc.exe')) -and
            @(Get-ChildItem -LiteralPath $f.DirectoryName -Filter *.exe -File -Force -ErrorAction SilentlyContinue).Count) {
          Add-Finding 'File' 'HIGH' $f.FullName 'libvlc.dll next to a renamed program instead of vlc.exe (DLL sideloading, MyCERT MA-1493).'; return }
        if ($f.Name -ieq 'arphaDump.dll' -and $f.DirectoryName -notmatch '\\Program Files( \(x86\))?\\') {
          Add-Finding 'File' 'HIGH' $f.FullName 'ARPHADUMP.DLL outside Program Files (installs the attacker ManageEngine agent, MyCERT MA-1491/1493).'; return }
        if ($f.Name -ieq 'msvbvm60.dll') {
          $sev = if ($f.FullName -match '(?i)\\AppData\\Local\\Toolkit\\' -or ($f.Attributes -band [IO.FileAttributes]::Hidden)) { 'HIGH' } else { 'WARN' }
          Add-Finding 'File' $sev $f.FullName 'msvbvm60.dll outside Windows (UltraViewer backdoor, MyCERT MA-1493). The real one lives in System32.'; return }
        if ($f.Name -ieq 'libcef.dll' -and (($f.Attributes -band [IO.FileAttributes]::Hidden) -or $f.FullName -match '(?i)^[a-z]:\\ProgramData\\[^\\]+\\libcef\.dll$')) {
          Add-Finding 'File' 'HIGH' $f.FullName 'Hidden libcef.dll: a renamed signed program next to it loads this malware (Oct 2026 VHDX lure).'; return }
        if ($f.Name -ieq 'hidserv.dll' -and $f.DirectoryName -notmatch '(?i)\\Windows\\(System32|SysWOW64|WinSxS)(\\|$)') {
          Add-Finding 'File' 'HIGH' $f.FullName 'hidserv.dll outside System32 (fake HID service for persistence).'; return }
        if ($f.Name -match '(?i)\.(exe|dll|sys)$' -and
            ($f.Attributes -band [IO.FileAttributes]::Hidden) -and ($f.Attributes -band [IO.FileAttributes]::System)) {
          # Opt-in report (Nov 2026): hs_rt32_<hex>.dll stayed in Temp through two clean-ups while it was only a warning.
          # Real programs do not hide themselves as system files in Temp.
          if ($f.Name -match '(?i)^hs_rt(32|64)_' -or $f.FullName -match '(?i)\\AppData\\Local\\Temp\\' -or
              $f.FullName -match '(?i)\\AppData\\(Local|Roaming|LocalLow)\\\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?\\') {
            Add-Finding 'File' 'HIGH' $f.FullName 'Hidden+System program in the Temp folder (Winos4.0 / ValleyRAT payload left by the WhatsApp ZIP).'; return }
          Add-Finding 'File' 'WARN' $f.FullName 'Hidden+System program in a user folder (common Winos4.0 hiding trick).'; return }
        if ($f.Extension -match '(?i)^\.(exe|scr|vbs|vbe|js|wsf|msi|img|iso)$' -and (Test-WaOrigin $f)) {
          Add-Finding 'File' 'HIGH' $f.FullName 'Program, script or disk image downloaded from WhatsApp Web. Real documents are never programs.'; return }
        # Only an archive with a program, script or disk image inside is the lure. 9ENRG, THY3F and HXCEB reports
        # (Nov 2026) had ordinary document zips quarantined for coming from WhatsApp Web alone.
        if ($f.Extension -match '(?i)^\.(zip|rar|7z)$' -and (Test-WaOrigin $f)) {
          $ar = Get-ArchiveRisk $f
          if ($ar.Listed -and $ar.Risky.Count) {
            Add-Finding 'File' 'HIGH' $f.FullName "Archive downloaded from WhatsApp Web with a program, script or disk image inside ($(@($ar.Risky | Select-Object -First 3) -join ', ')). The WhatsApp malware arrives like this, so it is moved to quarantine (it can be restored)." @{ Tidy = $true }
          } elseif ($ar.Listed -and -not $ar.Count) {
            Add-Finding 'File' 'WARN' $f.FullName 'Archive downloaded from WhatsApp Web with no files inside (empty or only folders), so it is left in place.'
          } elseif ($ar.Listed) {
            # Nothing to act on: a note, so a clean PC still ends "PC BERSIH" (AFU, Nov 2026, WAZ-8DEY6 CamScanner zip).
            Add-Finding 'File' 'OLD' $f.FullName "Archive downloaded from WhatsApp Web. Only documents inside ($($ar.Count) file(s)), so it is left in place." @{ Note = "ZIP dari WhatsApp, dokumen sahaja ($($ar.Count) fail): selamat" }
          } else {
            Add-Finding 'File' 'WARN' $f.FullName "Archive downloaded from WhatsApp Web that this tool cannot look inside ($($f.Extension), damaged or locked). It is left in place; do not open a program, .vhd or .iso file from it."
          } }
      }
    if ($env:WAZIP_TIMING) { if ($script:MidLine) { Write-Host ''; $script:MidLine = $false }; Write-Host "[timing] $r : $tn files checked, $([int]$sw.Elapsed.TotalSeconds)s" }
  }
}

# What is inside a zip, by entry name only (nothing is unpacked). .rar and .7z cannot be listed without extra tools.
function Get-ArchiveRisk([IO.FileInfo]$f) {
  if ($f.Extension -ine '.zip') { return @{ Listed = $false } }
  try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    $z = [IO.Compression.ZipFile]::OpenRead($f.FullName)
    try { $names = @($z.Entries | ForEach-Object { $_.FullName } | Where-Object { $_ -notmatch '/$' }) } finally { $z.Dispose() }
    @{ Listed = $true; Risky = @($names | Where-Object { $_ -match $ArchRiskRegex }); Count = $names.Count }
  } catch { @{ Listed = $false } }
}

# What a mounted disk image holds: a known bad file, a lure name, or a hidden DLL beside a program (DLL sideloading).
function Get-ImageThreat([string[]]$Letters) {
  foreach ($l in $Letters) {
    $files = @(Get-TreeFiles "$($l):\" |
      Where-Object { $_.Name -match '(?i)\.(exe|dll|scr|lnk|vbs|vbe|js|wsf|msi)$' } | Select-Object -First 500)
    foreach ($f in $files) {
      if ($ioc = Get-Ioc $f) { return "$($f.Name): $($ioc.Name)" }
      if ($f.Name -match $LureRegex -or $f.Name -match $ExeLureRegex -or (Test-ScriptLure $f)) { return "$($f.Name): lure name" }
    }
    $hidDll = $files | Where-Object { $_.Extension -ieq '.dll' -and ($_.Attributes -band [IO.FileAttributes]::Hidden) } | Select-Object -First 1
    if ($hidDll -and ($files | Where-Object { $_.Extension -ieq '.exe' -and $_.DirectoryName -eq $hidDll.DirectoryName })) {
      return "$($hidDll.Name): hidden DLL next to a program (DLL sideloading)" }
  }
}

function Scan-Vhd {
  foreach ($d in Get-Disk -ErrorAction SilentlyContinue | Where-Object { $_.BusType -eq 'File Backed Virtual' }) {
    $loc = [string]$d.Location
    $bad = Get-ImageThreat @($d | Get-Partition -ErrorAction SilentlyContinue | Where-Object DriveLetter | ForEach-Object { [string]$_.DriveLetter })
    # Security programs keep their own disk under Program Files (Bitdefender BdDci4 VHD, RA477 report, Nov 2026).
    $vendor = $loc -match '(?i)^[a-z]:\\Program Files( \(x86\))?\\' -or ($env:WAZIP_TEST_VENDORVHD -and $loc -like "$env:WAZIP_TEST_VENDORVHD*")
    if ($vendor -and -not $bad -and (Split-Path $loc -Leaf) -notmatch $LureRegex) { continue }
    $sev = if ((Split-Path $loc -Leaf) -match $LureRegex -or $bad) { 'HIGH' } else { 'WARN' }
    $det = 'Mounted virtual disk. The WhatsApp ZIP opens as a VHD drive.'
    if ($bad) { $det += " Malware inside: $bad"; Add-Finding 'File' 'HIGH' $loc "Virtual disk with malware inside ($bad)." }
    Add-Finding 'Vhd' $sev $loc $det
  }
  # .img and .iso lures open as a DVD drive, which Get-Disk does not list.
  foreach ($v in Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveType -eq 'CD-ROM' -and $_.DriveLetter }) {
    $loc = [string]($v | Get-DiskImage -ErrorAction SilentlyContinue).ImagePath
    if (-not $loc) { continue }
    $fi = Get-Item -LiteralPath $loc -Force -ErrorAction SilentlyContinue
    $bad = Get-ImageThreat @([string]$v.DriveLetter)
    $sev = if ((Split-Path $loc -Leaf) -match $LureRegex -or $bad -or ($fi -and ((Get-Ioc $fi) -or (Test-WaOrigin $fi)))) { 'HIGH' } else { 'WARN' }
    $det = "Mounted disk image (drive $($v.DriveLetter):). WhatsApp .img/.iso lures open as a DVD drive."
    if ($bad) { $det += " Malware inside: $bad"; Add-Finding 'File' 'HIGH' $loc "Disk image with malware inside ($bad)." }
    Add-Finding 'Vhd' $sev $loc $det
  }
}

# When the agent was installed and which server it reports to (WAZ-5Q5UB, Nov 2026: an agent installed an hour
# before the scan, with no lure left, looked the same as a company install). Earliest of the Apps entry and folder.
function Get-MeOrigin($dirs) {
  $when = @(); $dirTime = @()
  foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
    foreach ($u in @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue | Where-Object { "$($_.DisplayName)" -match 'ManageEngine|UEMS' })) {
      $d = [datetime]::MinValue
      if ([datetime]::TryParseExact("$($u.InstallDate)", 'yyyyMMdd', $null, 'None', [ref]$d)) { $when += $d }
    }
  }
  foreach ($p in $dirs) { try { $dirTime += (Get-Item -LiteralPath $p -Force -ErrorAction Stop).CreationTime } catch {} }
  $srv = @()
  foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent', 'HKLM:\SOFTWARE\AdventNet\DesktopCentral\DCAgent') {
    $keys = @(Get-Item -LiteralPath $k -ErrorAction SilentlyContinue) + @(Get-ChildItem -LiteralPath $k -Recurse -ErrorAction SilentlyContinue)
    foreach ($rk in $keys) {
      foreach ($pr in (Get-ItemProperty -LiteralPath $rk.PSPath -ErrorAction SilentlyContinue).PSObject.Properties) {
        if ($pr.Name -match '(?i)server.*(name|ip|address|fqdn)' -and $pr.Name -notmatch '(?i)port|^PS' -and $pr.Value -is [string]) { $srv += $pr.Value.Trim() }
      }
    }
  }
  foreach ($p in $dirs) {
    foreach ($js in @(Get-ChildItem -LiteralPath $p -Recurse -File -Filter 'DCAgentServerInfo.json' -ErrorAction SilentlyContinue | Select-Object -First 3)) {
      try {
        $props = (Get-Content -Raw -LiteralPath $js.FullName -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop).ServerInfoProps
        foreach ($pr in $props.PSObject.Properties) { if ($pr.Name -match '(?i)server.*(name|ip|address|fqdn)' -and $pr.Name -notmatch '(?i)port' -and $pr.Value -is [string]) { $srv += $pr.Value.Trim() } }
      } catch {}
    }
  }
  # The Apps entry has only a date; the folder time also has the hour, so it wins unless the date is an earlier day.
  $first = $dirTime | Sort-Object | Select-Object -First 1
  $day = $when | Sort-Object | Select-Object -First 1
  if ($day -and (-not $first -or $day -lt $first.Date)) { $first = $day }
  [pscustomobject]@{
    Installed = $first
    Days      = if ($first) { [int][Math]::Floor(((Get-Date) - $first).TotalDays) } else { $null }
    Server    = (@($srv | Where-Object { $_ -and $_ -notmatch '^(127\.0\.0\.1|localhost|0\.0\.0\.0)$' -and $_ -notmatch '(?i)^dummy' } | Select-Object -Unique) -join ', ')  # dummy* = ManageEngine placeholders (dummycomputer, dummydomain.csez.zohocorpin.com)
  }
}

function Scan-ManageEngine {
  Scan-Rmm
  $hits = @()
  $svcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'ManageEngine|UEMS' })
  $pending = @($svcs | Where-Object { Test-ServicePendingDelete $_.Name })
  $hits += $svcs | Where-Object { $pending -notcontains $_ }
  if ($pending.Count) {
    Say "  ManageEngine dah dibuang ($(@($pending.Name) -join ', ')). Restart PC untuk habiskan." "  ManageEngine already removed ($(@($pending.Name) -join ', ')). Restart the PC to finish." Yellow
  }
  foreach ($p in "${env:ProgramFiles(x86)}\ManageEngine\UEMS_Agent", "$env:ProgramFiles\ManageEngine\UEMS_Agent") {
    if (Test-Path -LiteralPath $p) { $hits += $p }
  }
  # Leftovers after the folder was deleted by hand: services and settings keys still count, so -Fix clears them.
  $hits += @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match $MeSvcRegex -and -not (Test-ServicePendingDelete $_.PSChildName) } | ForEach-Object { "service $($_.PSChildName)" })
  $hits += @($MeRegKeys | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { "registry $_" })
  # Securelist (Jun 2026): the attacker's agent ships a server-info file pointing at their own servers.
  # A match means this agent is the attacker's, so it is removed even on an office PC.
  $script:MeAttacker = $false
  # The attacker's agent keeps its root certificates in the hidden Public\Documents work folder.
  foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent', 'HKLM:\SOFTWARE\AdventNet\DesktopCentral\DCAgent') {
    $vals = Get-ChildItem -LiteralPath $k -Recurse -ErrorAction SilentlyContinue | ForEach-Object { (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).PSObject.Properties.Value }
    $vals += (Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).PSObject.Properties.Value
    if ($vals | Where-Object { $_ -is [string] -and ($_ -match '(?i)\\Users\\Public\\Documents\\' -or $C2Ips -contains ($_ -replace ':\d+$', '')) }) { $script:MeAttacker = $true }
  }
  foreach ($p in $hits | Where-Object { $_ -is [string] -and $_ -match '^[a-z]:\\' }) {
    $cfg = Get-ChildItem -LiteralPath $p -Recurse -File -Include *.json, *.conf, *.ini, *.xml, *.txt, *.props -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 2MB }
    if ($cfg -and ($cfg | Select-String -SimpleMatch -Pattern $C2Ips -List -ErrorAction SilentlyContinue)) { $script:MeAttacker = $true }
  }
  Scan-Ping32
  Scan-UltraViewer
  # MyCERT MA-1491/1493: work folders the ManageEngine lures create.
  $drops = @("$env:SystemDrive\kouren", "$env:SystemDrive\cool")
  $drops += @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^Office[0-9a-f]{4,6}$' } | ForEach-Object { $_.FullName })
  foreach ($d in $drops | Where-Object { Test-Path -LiteralPath $_ }) {
    if (Get-TreeFiles $d | Where-Object { $_.Name -match '(?i)^(UEMSAgent\.(msi|mst)|DMRootCA(-Server)?\.crt|DCAgentServerInfo\.json|Agentinstalllog\.txt|setup1?\.(bat|vbs)|kouren\.zip)$' }) {
      Add-Finding 'File' 'HIGH' $d 'ManageEngine install kit left by the WhatsApp disk-image lure (MyCERT MA-1491/1493).'; $script:MeAttacker = $true
    }
  }
  # After the install-kit check: an attacker's ManageEngine on this PC makes its IP-guard the attacker's too.
  Scan-IpGuard
  # After IP-guard: its signer hits follow what Scan-IpGuard decided, and are not warned about twice.
  Scan-CnRmm
  if ($hits.Count) {
    # The Safe Mode pass after a clean-up runs with -RemoveManageEngine; the office text said "leaves it alone" while it was removed (WAZ-TPKM4).
    $d = if ($script:MeAttacker) { 'Remote-management agent connected to a known attacker server (WhatsApp VBS campaign). This tool will force-remove it.' }
    elseif ($RemoveManageEngine) { 'Remote-management agent that the clean-up before this Safe Mode run found to be the attacker''s. This tool removes it now.' } else { switch ($Owner) {
      'Office'   { 'Remote-management agent found. Company IT often installs it; ask your IT team to confirm. This tool leaves it alone on an office PC.' }
      default    { 'Remote-management agent: the WhatsApp VBS campaign uses it to control PCs remotely. This tool force-removes it on every PC; if your company IT installed it, they can install it again.' }
    } }
    $script:MeOrigin = Get-MeOrigin @($hits | Where-Object { $_ -is [string] -and $_ -match '^[a-z]:\\' })
    if ($script:MeOrigin.Installed) { $d += " Installed $($script:MeOrigin.Installed.ToString('yyyy-MM-dd HH:mm')) ($($script:MeOrigin.Days) days ago)." }
    if ($script:MeOrigin.Server) { $d += " Its server: $($script:MeOrigin.Server)." }
    Add-Finding 'Info' 'WARN' 'ManageEngine UEMS Agent' $d
  }
}

# IP-guard / OCular (TEC Solutions) monitoring agent. On a Malaysian victim's PC (Nov 2026) the attacker's
# ManageEngine pushed it three days after itself: screen, typing, mail, browser and network capture, plus
# about 18 kernel drivers that protect it. While Windows runs it undoes every change within seconds and adds
# itself to the Safe Mode start list, so -Fix only blocks its server and unhooks it from Safe Mode; the files
# and drivers go in the automatic Safe Mode pass. That order cleaned the victim PC without a reinstall.
# Product files, taken from that PC. They are only touched when IP-guard is found, and never when signed by
# Microsoft (the kit also carries Windows Update Agent installers).
$IpgFileNames = @{
  S32 = ('DocTraverser64.dll DtActionFrame64.dll DtComFrame64.dll dtframe64.dll dtsframe64.dll enumiacc264.dll Fm_GzipDLL64.dll' +
          ' funcextv64.dll ifocmsdll64.dll ippcap.dll OBtEmulator64.dll ocpframe64.dll OnacAgent.exe orcshk364.dll outlka23.dll' +
          ' PathCvrt64.dll SaveAsFileCheck64.dll SD7z64.dll SD7zArchive64.dll sdagent64.dll sdcontext64.dll SDEncryptionAPI64.dll' +
          ' sdfattr64.dll sdfileicon64.dll SDGuarder64.exe sdiskcontext64.dll sdviewer64.exe snapb2p64.dll SoftwareIdentify64.dll' +
          ' TAuxMod64.dll TFloatTip64.dll TFollowWnd64.dll thooksv364.dll TIjtDrvd64.dll TMailHook64.dll TnfcapInst64.dll' +
          ' tpdfium64.dll TPDFViewer.exe TPLRFrame64.dll trmenushl64.dll tsafedoc64.dll TSafeETAddin64.dll TSafeExcelAddin64.dll' +
          ' TSafeFileFollow64.dll TSafePPTAddin64.dll TSafeVisioAddin64.dll TSafeWordAddin64.dll TSafeWPPAddin64.dll' +
          ' TSafeWPSAddin64.dll TSecBxCore64.dll TSecBxHk64.dll TSecBxMain64.dll TSenceMod64.dll TWaterMask64.dll winahdcore64.dll' +
          ' winahframe64.dll winbrohca64.dll winbrosqlite3_64.dll windlgctl64.dll winencyx64.dll winhelpv364.dll winimhc364.dll' +
          ' winimhca64.dll winimhcd64.dll winimhs364.dll winncap364.dll winoauv364.dll winoauve364.dll winronce64.exe winscap64.dll' +
          ' winusrmd64.dll winwdgv364.dll wrdlv4.exe')
  W64 = ('Agt3Tool.exe bakdevctrl64.sys bakrdgv3.sys bakstec3.sys cpuidsdk.dll DocTraverser32.dll DtActionFrame32.dll' +
          ' DtComFrame32.dll dtframe32.dll dtsframe32.dll DtSSLFrame32.dll enumiacc2.dll EnumProcessModule.exe FileUpDownArchive.dll' +
          ' Fm_GzipDLL.dll funcextv.dll ifocmsdll.dll ipddraw.dll IPGFlashSDK.dll IPGuDll.dll ippacket.dll ippcap.dll IPWPacket.dll' +
          ' ITEuDllvMgr.dll LBXWebService.dll msowcnv3.dll notesoa.dll notice.wav NWHelper.dll OAgentInfoEx.exe OAgentTray.dll' +
          ' OBtEmulator32.dll ocpframe32.dll orcs3dll.dll orcshk3.dll OsdexPacket.exe OsdexViewer.exe outlka23.dll outlka2k.dll' +
          ' PathCvrt32.dll PerformanceTool.exe SanyWSProxy.dll SaveAsFileCheck2.dll ScreenCaptureDX32.dll SD7z.dll SD7zArchive.dll' +
          ' sdagent.dll sdcenter.dll sdconsole.exe sdcontext2.dll SDEncryptionAPI.dll sdfattr.dll sdfileicon2.dll SDGuarder.exe' +
          ' sdhelper2.exe sdiskcontext2.dll SDPicViewer.exe SDTransformer.dll SDTransformReader.dll sdviewer.exe SMIuDll.dll' +
          ' snapb2p.dll snapdos.dll SoftwareIdentify.dll SSLServer.dll TAppAccess.dll TAuxMod32.dll TFloatTip.dll TFollowWnd32.dll' +
          ' TFsdFrameCore32.dll THlpDrvd32.dll thooksv3.dll THttpServer.exe TIjtDrvd32.dll TMailGateway.dll TMailHook.dll' +
          ' TnfcapInst.dll ToaChk32.dll tpacket.vxd tpacketd.dll tpdfium32.dll TPDFViewer.exe TPLRFrame32.dll trmenushl.dll' +
          ' tsafedoc2.dll TSafeETAddin.dll TSafeExcelAddin.dll TSafeFileFollow32.dll tsafenet.dll tsafenetx.dll TSafePPTAddin.dll' +
          ' tsaferar.exe tsafetszc.dll TSafeVisioAddin.dll TSafeWordAddin.dll TSafeWPPAddin.dll TSafeWPSAddin.dll TSDFmt32.dll' +
          ' TSDMnt32.dll TSecBxCore32.dll TSecBxHk32.dll TSecBxMain32.dll TSecuDesktopReceiver.exe TSenceMod32.dll' +
          ' TTPAntivirusExt.dll TUserSystem32.dll tvdmount.dll TWaterMask32.dll TWfpFrame.dll TydExt.dll UDiskIDDLL.dll' +
          ' uihelper32.exe WFirewallV.dll winahdcore32.dll winahframe32.dll winbrohca.dll winbrosqlite3.dll windlgctl32.dll' +
          ' windlgctrl32.exe WindowsUpdateAgent20-x86.exe WindowsUpdateAgent30-x64.exe winencyx.dll winhad9k.dll winhad9u.dll' +
          ' winhaf9k.dll winhaf9u.dll winhelpv3.dll winimhc3.dll winimhca.dll winimhcd.dll winimhs3.dll winncap3.dll winncap332.dll' +
          ' winncap3x.dll winoacnac.dll winoacsgw.dll winoactasc.dll winoaEDI32.dll winoaIEWndhlp32.dll winoatmm.dll winoatmm2.dll' +
          ' winoauv3.dll winoauve3.dll winoav3.dll winronce.exe winscap32.dll winsciter32.dll WinTransfer.exe winusrmd.dll' +
          ' winwdgv3.dll wlfunc.dll wrdlv4.exe')
  DRV = ('ipnpf.sys TFsdframe.sys tfsfltdrv.sys THlpDrv64.sys TIjtDrv64.sys tnfcap.cat tnfcap.sys TNullFilter.sys TPacket7.sys' +
          ' tpacketv.sys TProbeDrv.sys TSDDrv64.sys TsdEncrypt.sys TsdEncryptMF.sys TsdLogDrv.sys TSecBxFltMF.sys tvdisk.sys' +
          ' TWfpFrame.sys')
  CFS = ('Agt3Tool.exe PolicyImportTool.exe systecv3.exe windevctrl64.exe winrdgv3.exe winwdgsvr.exe')
}
$IpgSvcNames = '.Winhlpsvr', 'TFsdframe', 'TFsfltdrv', 'THlpDrv', 'TIjtdrv', 'tnfcap', 'TNullFilter', 'TPacket7', 'TSafeDisk', 'TsdEncrypt', 'TsdEncryptMF', 'TVDisk'
# Network filters: removing the driver while it is still bound would cut the network, so netcfg unbinds them
# first (in normal Windows). One that is still installed in Safe Mode is left alone.
$IpgNetSvc = @{ 'tnfcap' = 'tnfcap.sys tnfcap.cat'; 'TPacket7' = 'TPacket7.sys' }
$IpgNetComp = @{ 'tnfcap' = 'TNFCAP'; 'TPacket7' = 'tpacket7' }
$IpgHigh = $false
$IpgNoAuto = $false
$IpgPending = $false
$IpgParts = $null
$IpgSip = $null
$IpgNetLeft = @()
$IpgWasRunning = $false
$IpgFail = @()
$IpgAgain = $false
$IpgBlocked = $false
$IpgSysSvc = @{}

# A file or folder still locked after the clean-up is deleted by Windows at the next restart, before anything can
# lock it again. WAZ-4b940f (Dec 2026): the Ping32 NSEC folder failed three times, Safe Mode included.
function Register-DeleteOnRestart([string]$p) {
  # Never a file a service still starts: Windows could fail to boot without its driver.
  foreach ($svc in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $img = [string](Get-ItemProperty -LiteralPath $svc.PSPath -ErrorAction SilentlyContinue).ImagePath
    if ($img -and (Get-ImageFile $img) -and (Get-ImageFile $img).StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { return $false }
  }
  try {
    if (-not ('WaZip.MoveFile' -as [type])) {
      Add-Type -Namespace WaZip -Name MoveFile -MemberDefinition '[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern bool MoveFileEx(string a, string b, int f);'
    }
    $all = @()
    if (Test-Path -LiteralPath $p -PathType Container) {
      $all += @(Get-ChildItem -LiteralPath $p -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
      $all += @(Get-ChildItem -LiteralPath $p -Recurse -Force -Directory -ErrorAction SilentlyContinue | Sort-Object { $_.FullName.Length } -Descending | ForEach-Object { $_.FullName })
    }
    $all += $p
    $ok = 0
    # [NullString]: PowerShell passes a plain $null to a string parameter as "", and MoveFileEx then fails.
    foreach ($x in $all) { if ([WaZip.MoveFile]::MoveFileEx($x, [NullString]::Value, 4)) { $ok++ } }  # 4 = MOVEFILE_DELAY_UNTIL_REBOOT
    return ($ok -eq $all.Count)
  } catch { return $false }
}
function Test-MicrosoftSigned([string]$p) {
  $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue
  [bool]($s -and $s.Status -eq 'Valid' -and [string]$s.SignerCertificate.Subject -match 'O=Microsoft Corporation')
}
function Get-IpgSafeBootKeys($names) {
  foreach ($m in 'Minimal', 'Network') {
    foreach ($k in Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$m" -ErrorAction SilentlyContinue) {
      if ($IpgSvcNames -contains $k.PSChildName -or $names -contains $k.PSChildName) { "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$m\$($k.PSChildName)" }
    }
  }
}
# What IP-guard left on this PC: listed files that exist, its services, its Safe Mode entries, and any of its
# drivers that sit in a device's filter list (removing one of those can stop a disk or keyboard from working).
function Get-IpGuardParts {
  $sys = $env:SystemRoot
  $cfs = if (${env:CommonProgramFiles(x86)}) { "${env:CommonProgramFiles(x86)}\System" } else { "$env:CommonProgramFiles\System" }
  $dirs = @{ S32 = "$sys\System32"; W64 = "$sys\SysWOW64"; DRV = "$sys\System32\drivers"; CFS = $cfs }
  $leaf = @{}
  $files = New-Object System.Collections.Generic.List[string]
  foreach ($k in $IpgFileNames.Keys) {
    foreach ($n in $IpgFileNames[$k] -split ' ' | Where-Object { $_ }) {
      $leaf[$n.ToLower()] = $true
      $p = Join-Path $dirs[$k] $n
      if ((Test-Path -LiteralPath $p -PathType Leaf) -and -not (Test-MicrosoftSigned $p)) { $files.Add($p) }
    }
  }
  foreach ($d in "$sys\SysWOW64\Ocular", "$sys\System32\Ocular", "$env:ProgramData\Ocular") { if (Test-Path -LiteralPath $d) { $files.Add($d) } }
  $svcs = @()
  foreach ($s in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $pr = Get-ItemProperty -LiteralPath $s.PSPath -ErrorAction SilentlyContinue
    if ($pr.DeleteFlag -eq 1) { continue }
    $img = if ($pr.ImagePath) { Resolve-ImagePath ([string]$pr.ImagePath) } else { '' }
    $byImg = $img -and $leaf.ContainsKey(([string]($img -split '\\')[-1]).ToLower())
    if (-not ($IpgSvcNames -contains $s.PSChildName -or $byImg)) { continue }
    if ($img -and (Test-Path -LiteralPath $img -PathType Leaf) -and (Test-MicrosoftSigned $img)) { continue }
    $svcs += @{ Name = $s.PSChildName; RegPath = $s.PSPath }
  }
  $names = @($svcs | ForEach-Object { $_.Name })
  $filt = @()
  foreach ($c in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class' -ErrorAction SilentlyContinue) {
    $cp = Get-ItemProperty -LiteralPath $c.PSPath -ErrorAction SilentlyContinue
    $filt += @(@($cp.UpperFilters) + @($cp.LowerFilters) | Where-Object { $_ -and $names -contains $_ })
  }
  @{ Files = @($files); Services = $svcs; Filters = @($filt | Select-Object -Unique); SafeBoot = @(Get-IpgSafeBootKeys $names) }
}

function Scan-IpGuard {
  $sys = $env:SystemRoot
  $hits = @(@("$sys\SysWOW64\Ocular", "$sys\System32\Ocular", "$env:ProgramData\Ocular") | Where-Object { Test-Path -LiteralPath $_ })
  $hits += @('IPGuDll.dll', 'OAgentInfoEx.exe', 'SDGuarder.exe', 'wrdlv4.exe') | ForEach-Object { "$sys\SysWOW64\$_" } | Where-Object { Test-Path -LiteralPath $_ }
  $hits += @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { [string]$_.ExecutablePath -match '(?i)\\wrdlv4\.exe$' } | ForEach-Object { "process $($_.Name) (PID $($_.ProcessId))" })
  $drv = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\THlpDrv' -ErrorAction SilentlyContinue
  if ($drv -and [string]$drv.Group -match 'Ocular' -and $drv.DeleteFlag -ne 1) { $hits += 'driver THlpDrv' }
  if (-not $hits.Count) {
    # Leftovers once the agent itself is gone: with no IP-guard service left nothing runs them, so they go now
    # (WAZ-3NR7T, Nov 2026: winrdgv3.exe stayed after the Safe Mode pass, and later scans no longer saw IP-guard).
    $cfs = if (${env:CommonProgramFiles(x86)}) { "${env:CommonProgramFiles(x86)}\System" } else { "$env:CommonProgramFiles\System" }
    if (-not @('winrdgv3.exe', 'winwdgsvr.exe' | Where-Object { Test-Path -LiteralPath (Join-Path $cfs $_) -PathType Leaf }).Count) { return }
    $left = Get-IpGuardParts
    if ($left.Services.Count) { return }
    foreach ($f in $left.Files) { Add-Finding 'File' 'HIGH' $f 'IP-guard file left behind after its agent was removed (nothing runs it any more).' }
    return
  }
  # OAgent.ini keeps the server address as SIP=<4 bytes hex, last byte first>.
  $sip = $null
  foreach ($ini in "$sys\SysWOW64\Ocular\OAgent.ini", "$sys\System32\Ocular\OAgent.ini") {
    $line = @(Get-Content -LiteralPath $ini -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*SIP\s*=\s*[0-9A-Fa-f]{8}\s*$' })[0]
    if ($line) { $h = ($line -split '=')[1].Trim(); $sip = (6, 4, 2, 0 | ForEach-Object { [Convert]::ToInt32($h.Substring($_, 2), 16) }) -join '.'; break }
  }
  # A company runs its IP-guard server inside the office; one in the same /24 as a known attacker server is the
  # attacker's (134.122.155.188 next to .135/.148/.183 on the WAZ-4DX9C office PC, Nov 2026).
  $net = if ($sip) { $sip -replace '\.\d+$', '.' } else { $null }
  $bad = $sip -and (($C2Ips -contains $sip) -or @($C2Ips | Where-Object { $_.StartsWith($net) }).Count)
  $found = " Found: $($hits -join ', ')."
  # The attacker's ManageEngine on this PC, now or removed by an earlier clean-up here, means the attacker installed
  # this IP-guard too, whatever its server (WAZ-FHYGQ, Nov 2026: office PC, server 192.229.87.179 not on any list,
  # kept as a warning through the Safe Mode pass).
  $withMe = $script:MeAttacker -or [bool](Get-ChildItem -LiteralPath $QuarantineRoot -Recurse -Filter manifest.json -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-30) -and (Select-String -LiteralPath $_.FullName -Pattern 'ManageEngine|AdventNet' -Quiet) })
  if ($Owner -eq 'Office' -and -not $bad -and -not $withMe) {
    $srv = if ($sip) { " Its server is $sip." } else { '' }
    Add-Finding 'Info' 'WARN' 'IP-guard (OCular) monitoring agent' ("IP-guard (OCular) monitoring agent. Companies use it to watch staff PCs; ask your IT team if they installed it.$srv If they did not, an attacker installed it: disconnect the internet, back up your documents and reinstall Windows." + $found)
    return
  }
  $script:IpgHigh = $true
  if ($bad) { $script:IpgSip = $sip }
  $script:IpgParts = Get-IpGuardParts
  $script:IpgNoAuto = [bool]$script:IpgParts.Filters.Count
  $srv = if ($bad) { "Its settings point at a known attacker server ($sip). " } elseif ($sip) { "Its server is $sip. " } else { '' }
  if ($withMe -and -not $bad) { $srv += "Found on a PC where the attacker's ManageEngine was found, so the attacker installed it. " }
  $what = 'IP-guard (OCular) spy program: records the screen, typing, email, browsers and network traffic. In the WhatsApp ManageEngine campaign the attacker installs it a few days after ManageEngine.'
  if ($script:IpgNoAuto) {
    $how = " One of its drivers is attached to a device ($($script:IpgParts.Filters -join ', ')), so the tool does not remove it automatically. Disconnect the internet, back up your documents (check they open on another PC first), then reinstall Windows or ask an IT person to remove it."
  } else {
    $how = ' It fights back while Windows runs, so when you type Y the tool blocks its server, then restarts the PC into Safe Mode (sign in with your Windows PASSWORD, not PIN) and removes it there. Afterwards open a few old documents to check they still read fine.'
  }
  Add-Finding 'Info' 'HIGH' 'IP-guard (OCular) monitoring agent' ("$srv$what$how" + $found)
}

# Called after the scan when IP-guard is HIGH. In normal Windows: only unhook it from Safe Mode (the rest waits
# for the Safe Mode pass). In Safe Mode it is not running, so its services and files are removed.
function Add-IpGuardRemoval {
  $parts = $script:IpgParts
  if (-not $parts -or $script:IpgNoAuto) { return }
  foreach ($k in $parts.SafeBoot) { Add-Finding 'RegKey' 'HIGH' $k 'IP-guard added itself to the Safe Mode start list.' }
  # Tests: an earlier warning on an IP-guard file (as the "near ManageEngine" check gives winrdgv3.exe).
  if ($env:WAZIP_TEST_PREWARN) { Add-Finding 'File' 'WARN' $env:WAZIP_TEST_PREWARN 'Test warning first.' }
  if (-not ($SafeAuto -or $env:WAZIP_TEST_IPG_SAFE)) { $script:IpgPending = $true; return }
  $keep = @()
  foreach ($s in $parts.Services) {
    $img = Resolve-ImagePath ([string](Get-ItemProperty -LiteralPath $s.RegPath -ErrorAction SilentlyContinue).ImagePath)
    if ($img) { $script:IpgSysSvc[([string]($img -split '\\')[-1]).ToLower()] = $s.RegPath }
    if ($IpgNetSvc.ContainsKey($s.Name)) { $keep += $IpgNetSvc[$s.Name] -split ' '; $script:IpgNetLeft += $s.Name; continue }
    Add-Finding 'Service' 'HIGH' $s.Name 'IP-guard service' @{ RegPath = $s.RegPath; Image = ''; Disable = $true }
  }
  foreach ($p in $parts.Files) {
    if ($keep -contains (Split-Path $p -Leaf)) { continue }
    Add-Finding 'File' 'HIGH' $p 'IP-guard file'
  }
}
function Remove-IpgSafeBoot {
  foreach ($k in @(Get-IpgSafeBootKeys @($script:IpgParts.Services | ForEach-Object { $_.Name }))) { Remove-Item -LiteralPath $k -Recurse -Force -ErrorAction SilentlyContinue }
}
# Safe Mode pass: IP-guard can still be running there if it got back into the Safe Mode list (User D, Nov 2026).
# Stop its services and kill its programs before anything else, or it keeps its files locked and switches its
# services back on before the restart.
function Stop-IpGuardProcs {
  $files = @($script:IpgParts.Files)
  foreach ($try in 1..5) {
    foreach ($s in $script:IpgParts.Services) {
      $svc = Get-Service -Name $s.Name -ErrorAction SilentlyContinue
      if ($svc -and $svc.Status -eq 'Running' -and [string]$svc.ServiceType -notmatch 'Driver') { & sc.exe stop $s.Name | Out-Null; $script:IpgWasRunning = $true }
    }
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $p = [string]$_.ExecutablePath; $p -and ($files -contains $p -or $p -match '(?i)\\Ocular\\') })
    if (-not $procs.Count) { break }
    $script:IpgWasRunning = $true
    foreach ($p in $procs) {
      try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; Say "  OK  IP-guard dihentikan: $($p.Name) (PID $($p.ProcessId))" "  OK  IP-guard stopped: $($p.Name) (PID $($p.ProcessId))" Green }
      catch { Say "  GAGAL hentikan IP-guard $($p.Name) (PID $($p.ProcessId)): $($_.Exception.Message)" "  FAILED to stop IP-guard $($p.Name)" Red }
    }
    Start-Sleep -Milliseconds 300
  }
}

# Netresec (Jun 2026): a WhatsApp VBS variant installs the Ping32 monitoring agent (NSecRTS.exe) instead of ManageEngine.
# AFU, Dec 2026 (WAZ-BAQKX: Ping32 next to the attacker's ManageEngine and IP-guard on a clinic PC): removed on every PC,
# like UltraViewer. The install folder is also looked up on its own, so leftovers go after the service is deleted.
$Ping32Why = 'Ping32 remote-control program. The WhatsApp VBS campaign uses it to control and watch PCs, so this tool removes it on every PC. If your company really uses Ping32, ask IT to reinstall it.'
function Scan-Ping32 {
  # WAZ-FBXDX (Dec 2026): NSecRTS gone, but the NSecRTX2 service from NSEC\plugins stayed; match the whole NSEC folder.
  $rx = '(?i)\\Common Files\\NSEC\\|\\NSecRT[A-Z]\d*\.exe|\\Ping32\\'
  $why = $Ping32Why
  $dirs = @()
  foreach ($svc in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $pr = Get-ItemProperty -LiteralPath $svc.PSPath -ErrorAction SilentlyContinue
    $img = [string]$pr.ImagePath
    if ($img -notmatch $rx -or $pr.DeleteFlag -eq 1) { continue }
    Add-Finding 'Service' 'HIGH' $svc.PSChildName "Ping32 remote-control service ($img). $why" @{ RegPath = $svc.PSPath; Image = '' }
    $dirs += Split-Path (Resolve-ImagePath ($img -replace '^"([^"]+)".*', '$1' -replace '(?i)(\.exe)\s.*$', '$1'))
  }
  foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { [string]$_.ExecutablePath -match $rx })) {
    Add-Finding 'Process' 'HIGH' "$($p.Name) (PID $($p.ProcessId))" $why @{ Pid = $p.ProcessId; Path = $p.ExecutablePath }
    $dirs += Split-Path $p.ExecutablePath
  }
  foreach ($root in @(${env:CommonProgramFiles(x86)}, $env:CommonProgramFiles, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData)) {
    if (-not $root) { continue }
    foreach ($d in (Join-Path $root 'NSEC'), (Join-Path $root 'Ping32')) {
      if (Get-ChildItem -LiteralPath $d -Recurse -Force -Filter 'NSec*.exe' -ErrorAction SilentlyContinue | Select-Object -First 1) { $dirs += $d }
    }
  }
  $dirs = @($dirs | Where-Object { $_ } | Sort-Object -Unique)
  # A subfolder (NSEC\plugins\NSecUI) goes with its parent NSEC folder; listing both makes the second move fail.
  foreach ($d in $dirs | Where-Object { $c = $_; -not ($dirs | Where-Object { $c.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }) }) {
    if ($d -notmatch '(?i)^[a-z]:\\Windows(\\|$)' -and (Test-Path -LiteralPath $d)) { Add-Finding 'File' 'HIGH' $d "Ping32 program folder. $why" }
  }
  foreach ($u in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue) {
    $pr = Get-ItemProperty -LiteralPath $u.PSPath -ErrorAction SilentlyContinue
    if ([string]$pr.DisplayName -match '(?i)Ping32|NSecRTS' -or [string]$pr.UninstallString -match '(?i)\\NSEC\\|NSecRTS') {
      Add-Finding 'RegKey' 'HIGH' ($u.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'Registry::') 'Ping32 entry in Settings > Apps'
    }
  }
}

# AFU, Nov 2026: UltraViewer is always removed, on every PC. MyCERT MA-1493 lures sideload a fake
# msvbvm60.dll into it, and victims rarely install it themselves. AnyDesk and TeamViewer stay a warning.
$UltraViewerWhy = 'UltraViewer remote-control program. MyCERT MA-1493: attackers hide a backdoor inside it, so this tool removes it on every PC. Reinstall it from ultraviewer.net later if you really need it.'
function Scan-UltraViewer {
  $rx = '(?i)\\UltraViewer[^\\]*\.exe$|\\UltraViewer\\'
  $why = $UltraViewerWhy
  $dirs = @()
  foreach ($svc in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $pr = Get-ItemProperty -LiteralPath $svc.PSPath -ErrorAction SilentlyContinue
    $img = [string]$pr.ImagePath
    if ($img -notmatch '(?i)UltraViewer' -or $pr.DeleteFlag -eq 1) { continue }
    Add-Finding 'Service' 'HIGH' $svc.PSChildName "$why ($img)" @{ RegPath = $svc.PSPath; Image = '' }
    $dirs += Split-Path (Resolve-ImagePath ($img -replace '^"([^"]+)".*', '$1' -replace '(?i)(\.exe)\s.*$', '$1'))
  }
  foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { [string]$_.ExecutablePath -match $rx })) {
    Add-Finding 'Process' 'HIGH' "$($p.Name) (PID $($p.ProcessId))" $why @{ Pid = $p.ProcessId; Path = $p.ExecutablePath }
    $dirs += Split-Path $p.ExecutablePath
  }
  foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) { if ($root) { $dirs += Join-Path $root 'UltraViewer' } }
  foreach ($d in $dirs | Where-Object { $_ } | Sort-Object -Unique) {
    if ($d -notmatch '(?i)^[a-z]:\\Windows(\\|$)' -and (Test-Path -LiteralPath $d)) { Add-Finding 'File' 'HIGH' $d "UltraViewer program folder. $why" }
  }
  foreach ($u in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue) {
    if ([string](Get-ItemProperty -LiteralPath $u.PSPath -ErrorAction SilentlyContinue).DisplayName -match '(?i)^UltraViewer') {
      Add-Finding 'RegKey' 'HIGH' ($u.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'Registry::') 'UltraViewer entry in Settings > Apps'
    }
  }
}

function Scan-Rmm {
  $paths = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.ExecutablePath })
  $paths += Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
    $pn = [string]$_.PathName
    if ($pn -match '^"([^"]+)"') { $Matches[1] } elseif ($pn -match '^(\S+\.exe)') { $Matches[1] } else { $pn } }
  foreach ($tool in $RmmTools.Keys) {
    if ($tool -eq 'UltraViewer') { continue }  # Scan-UltraViewer removes it
    $hit = $paths | Where-Object { $_ -and (($_ -split '\\')[-1] -match $RmmTools[$tool] -or $_ -match $RmmTools[$tool]) } | Select-Object -First 1
    if (-not $hit) { continue }
    $d = if ($Owner -eq 'Office') { "Remote-control program ($hit). Ask your IT team if they installed it." }
         else { "Remote-control program ($hit). Fine if you installed it yourself. If not, someone may be controlling this PC: uninstall it (Bulk Crap Uninstaller can force-remove it) and change your passwords from your phone." }
    Add-Finding 'Info' 'WARN' "Remote-control program: $tool" $d
  }
}

# AFU, Dec 2026 (WAZ-FBXDX: Ping32's NSecRTX2.exe slipped past the name checks): programs this tool always
# removes are removed whatever their files are called. Anything their company signed gets the same removal.
# IP-guard lives in Windows' own folders and in Common Files\System, so only its files go, never a folder.
function Add-SignedRemoval([string]$tool, [string[]]$paths, [string]$why) {
  foreach ($svc in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $pr = Get-ItemProperty -LiteralPath $svc.PSPath -ErrorAction SilentlyContinue
    $img = [string]$pr.ImagePath
    if (-not $img -or $pr.DeleteFlag -eq 1) { continue }
    if (-not ($paths | Where-Object { $img.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })) { continue }
    Add-Finding 'Service' 'HIGH' $svc.PSChildName "$tool service ($img), found by its code-signing company. $why" @{ RegPath = $svc.PSPath; Image = '' }
  }
  foreach ($pc in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $paths -contains [string]$_.ExecutablePath })) {
    Add-Finding 'Process' 'HIGH' "$($pc.Name) (PID $($pc.ProcessId))" "$tool program, found by its code-signing company. $why" @{ Pid = $pc.ProcessId; Path = $pc.ExecutablePath }
  }
  foreach ($p in $paths | Sort-Object -Unique) {
    # Its own folder under Program Files, Common Files or ProgramData goes whole; shared folders and anywhere else only the file.
    $m = [regex]::Match($p, '(?i)^[a-z]:\\(Program Files( \(x86\))?\\Common Files|Program Files( \(x86\))?|ProgramData)\\[^\\]+(?=\\)')
    $t = if ($tool -ne 'IP-guard' -and $m.Success -and $m.Value -notmatch '(?i)\\(System|Microsoft Shared|Services|Microsoft|Windows[^\\]*|Common Files)$') { $m.Value } else { $p }
    if (-not (Test-Path -LiteralPath $t)) { continue }
    if ($Findings | Where-Object { $_.Kind -eq 'File' -and ($t -ieq $_.Target -or $t.StartsWith("$($_.Target)\", [StringComparison]::OrdinalIgnoreCase)) }) { continue }
    Add-Finding 'File' 'HIGH' $t "$tool program, found by its code-signing company. $why"
  }
}

# Same programs as Scan-Rmm, found by who signed them instead of by file name. Microsoft programs and files
# over 200 MB are skipped and at most 250 files are checked, so this adds a few seconds at most.
function Scan-CnRmm {
  $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath })
  $paths = @($procs | ForEach-Object { [string]$_.ExecutablePath })
  $paths += Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
    $pn = [string]$_.PathName
    # Unquoted paths can hold spaces (C:\Program Files\...): read up to the first .exe, not the first space.
    if ($pn -match '^"([^"]+)"') { $Matches[1] } elseif ($pn -match '(?i)^(.+?\.exe)(\s|$)') { $Matches[1] } }
  $c2 = @{}
  foreach ($c in Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $C2Ips -contains $_.RemoteAddress }) { $c2[[int]$c.OwningProcess] = "$($c.RemoteAddress):$($c.RemotePort)" }
  $hits = [ordered]@{}
  $sig = @{}
  $n = 0
  foreach ($p in $paths | Where-Object { $_ } | Sort-Object -Unique) {
    if ($n -ge 250) { break }
    $fi = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
    if (-not $fi -or $fi.PSIsContainer -or $fi.Length -gt 200MB -or [string]$fi.VersionInfo.CompanyName -match 'Microsoft') { continue }
    $n++
    # Read the signer straight from the file: no chain or revocation check, so no network wait per file.
    $subj = try { [string][Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($p).Subject } catch { '' }
    if (-not $subj) { continue }
    foreach ($v in $CnRmmSigners.Keys) {
      if ($subj -notmatch $CnRmmSigners[$v]) { continue }
      if (-not $sig.Contains($v)) { $sig[$v] = @() }; $sig[$v] += $p
      $srv = ($procs | Where-Object { $_.ExecutablePath -eq $p -and $c2.ContainsKey([int]$_.ProcessId) } | ForEach-Object { $c2[[int]$_.ProcessId] } | Select-Object -First 1)
      if (-not $hits.Contains($v)) { $hits[$v] = @{ Path = $p; Signer = ($subj -replace '^CN=("?)([^",]+).*$', '$2'); Srv = $srv } }
      elseif ($srv -and -not $hits[$v].Srv) { $hits[$v].Srv = $srv; $hits[$v].Path = $p }
    }
  }
  # Ping32 and UltraViewer go on every PC. IP-guard goes when Scan-IpGuard judged it the attacker's, or when it
  # found nothing by name and the PC is personal or has the attacker's ManageEngine; never past its device-driver stop.
  if ($sig['Ping32']) { Add-SignedRemoval 'Ping32' $sig['Ping32'] $Ping32Why }
  if ($sig['UltraViewer']) { Add-SignedRemoval 'UltraViewer' $sig['UltraViewer'] $UltraViewerWhy }
  $ipgSeen = [bool]($Findings | Where-Object { $_.Target -eq 'IP-guard (OCular) monitoring agent' })
  if ($sig['IP-guard'] -and -not $script:IpgNoAuto -and ($script:IpgHigh -or (-not $ipgSeen -and ($Owner -ne 'Office' -or $script:MeAttacker)))) {
    Add-SignedRemoval 'IP-guard' $sig['IP-guard'] 'IP-guard (OCular) spy program installed by the attacker of the WhatsApp ManageEngine campaign: records the screen, typing, email and browsers.'
  }
  foreach ($v in $hits.Keys) {
    $h = $hits[$v]
    # The IP-guard and Ping32 checks already explain these with their own advice; one warning is enough.
    if ($v -eq 'IP-guard' -and ($Findings | Where-Object { $_.Target -eq 'IP-guard (OCular) monitoring agent' })) { continue }
    if ($v -eq 'Ping32' -and ($Findings | Where-Object { $_.Detail -match 'Ping32' })) { continue }
    # Already being removed (by name or by signer): no extra warning.
    if ($Findings | Where-Object { $_.Severity -eq 'HIGH' -and $_.Kind -ne 'Info' -and $_.Detail -match "^$([regex]::Escape($v))\b" }) { continue }
    $what = "Remote-control or monitoring program from $($h.Signer) ($($h.Path)), found by its code-signing company."
    if ($h.Srv) {
      Add-Finding 'Info' 'HIGH' "Remote-control program: $v" "$what It is connected to a known attacker server ($($h.Srv)). Someone is controlling this PC: uninstall it, and change your passwords from your phone."
    } elseif ($Owner -eq 'Office') {
      Add-Finding 'Info' 'WARN' "Remote-control program: $v" "$what Ask your IT team if they installed it."
    } else {
      Add-Finding 'Info' 'WARN' "Remote-control program: $v" "$what Fine if you installed it yourself. If not, someone may be controlling or watching this PC: uninstall it (Bulk Crap Uninstaller can force-remove it) and change your passwords from your phone."
    }
  }
}

function Get-BrowserProfiles {
  foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
    foreach ($b in $BrowserRoots) {
      $ud = Join-Path $u.FullName $b.Dir
      if (-not (Test-Path -LiteralPath $ud)) { continue }
      $dirs = @(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Default|Profile \d+)$' })
      if (Test-Path -LiteralPath (Join-Path $ud 'Preferences')) { $dirs += Get-Item -LiteralPath $ud }
      foreach ($d in $dirs) { [pscustomobject]@{ Browser = $b.Name; Proc = $b.Proc; Path = $d.FullName } }
    }
    foreach ($d in Get-ChildItem -LiteralPath (Join-Path $u.FullName 'AppData\Roaming\Mozilla\Firefox\Profiles') -Directory -ErrorAction SilentlyContinue) {
      [pscustomobject]@{ Browser = 'Firefox'; Proc = 'firefox'; Path = $d.FullName }
    }
  }
}

function Scan-Browsers {
  # Extensions forced in by policy. Offices do this on purpose; a personal PC never should.
  foreach ($h in @('HKLM:\SOFTWARE') + @(Get-UserHives | ForEach-Object { "$_\Software" })) {
    foreach ($b in $BrowserRoots | Where-Object { $_.Policy }) {
      $k = "$h\Policies\$($b.Policy)\ExtensionInstallForcelist"
      if (-not (Test-Path -LiteralPath $k)) { continue }
      $item = Get-Item -LiteralPath $k
      foreach ($n in $item.GetValueNames()) {
        $sev = if ($Owner -ne 'Office') { 'HIGH' } else { 'WARN' }
        Add-Finding 'RegValue' $sev "$k|$n" "$($b.Name) is forced to install extension $($item.GetValue($n)). Fine if your office IT set it; on a personal PC this is malware."
      }
    }
  }
  # Browser shortcuts that quietly load an extension from a folder.
  $sh = New-Object -ComObject WScript.Shell
  $lnkDirs = @("$env:PUBLIC\Desktop", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs")
  foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
    $lnkDirs += 'Desktop', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs', 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch' |
      ForEach-Object { Join-Path $u.FullName $_ }
  }
  foreach ($d in $lnkDirs | Where-Object { Test-Path -LiteralPath $_ }) {
    Get-TreeFiles $d | Where-Object { $_.Extension -ieq '.lnk' } | ForEach-Object {
      $l = try { $sh.CreateShortcut($_.FullName) } catch { $null }
      if ($l -and $l.TargetPath -match '(?i)\\(chrome|msedge|brave|opera|launcher)\.exe$' -and $l.Arguments -match '(?i)--load-extension') {
        Add-Finding 'File' 'HIGH' $_.FullName "Browser shortcut loads a hidden extension: $($l.Arguments)"
      }
    }
  }
  # SORVEPOTEL stage 2 (Brazil): copies the Chrome profile to C:\temp\ChromeWpp and drives
  # WhatsApp Web with Selenium + wppconnect to message every contact and upload the contact list.
  foreach ($d in "$env:SystemDrive\temp", "$env:SystemDrive\tmp" | Where-Object { Test-Path -LiteralPath $_ }) {
    $wpp = Test-Path -LiteralPath "$d\wppconnect-wa.js"
    if (Test-Path -LiteralPath "$d\ChromeWpp") { Add-Finding 'File' 'HIGH' "$d\ChromeWpp" 'Copy of your Chrome profile (with the WhatsApp login) made by the WhatsApp worm to send messages as you.' }
    if ($wpp) { Add-Finding 'File' 'HIGH' "$d\wppconnect-wa.js" 'WhatsApp automation script the worm uses to message all your contacts.' }
    if ($wpp -and (Test-Path -LiteralPath "$d\chromedriver.exe")) { Add-Finding 'File' 'HIGH' "$d\chromedriver.exe" 'Browser-control program used by the WhatsApp worm.' }
  }
  foreach ($p in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(chrome|chromedriver)\.exe$' -and [string]$_.CommandLine -match '(?i)ChromeWpp|wppconnect' }) {
    Add-Finding 'Process' 'HIGH' "$($p.Name) (PID $($p.ProcessId))" 'Chrome driven by the WhatsApp worm.' @{ Pid = $p.ProcessId; Path = $p.ExecutablePath }
  }
  foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
    $m = Join-Path $u.FullName 'Documents\WindowsPowerShell\Modules\Selenium'
    if (Test-Path -LiteralPath $m) { Add-Finding 'Info' 'WARN' "Selenium PowerShell module: $m" 'The WhatsApp worm installs this to control Chrome. Remove that folder unless you use Selenium yourself.' }
  }
  # Extensions loaded from a folder instead of the web store. One in a random mixed-case folder straight under
  # AppData\Local (AtvUzFrZevJtTrD on WAZ-AU7MZ, Dec 2026, next to the attacker's ManageEngine) is also listed as
  # a folder; it becomes HIGH and is quarantined when the PC shows other signs of attack.
  $extSeen = @{}
  $addExt = {
    param($browser, $id, $path)
    Add-Finding 'Info' 'WARN' "$browser extension $id" "Extension loaded from a folder, not the web store: $path. Remove it in $browser > Extensions unless you added it yourself."
    $dir = ([string]$path).TrimEnd('\')
    if (-not $extSeen[$dir] -and $dir -match '(?i)^[A-Z]:\\Users\\[^\\]+\\AppData\\Local\\([^\\]+)$' -and (Test-RandomFolderName $Matches[1]) -and (Test-Path -LiteralPath $dir -PathType Container)) {
      $extSeen[$dir] = $true
      Add-Finding 'File' 'WARN' $dir "Browser extension loaded from a random-named folder ($browser). Fine if you added it yourself." @{ RandExt = $true }
    }
  }
  foreach ($p in Get-BrowserProfiles | Where-Object { $_.Browser -ne 'Firefox' }) {
    foreach ($pf in 'Secure Preferences', 'Preferences') {
      $file = Join-Path $p.Path $pf
      if (-not (Test-Path -LiteralPath $file)) { continue }
      $raw = try { [IO.File]::ReadAllText($file) } catch { $null }
      if (-not $raw) { continue }
      $json = try { $raw | ConvertFrom-Json -ErrorAction Stop } catch { $null }
      if (-not $json) {
        # Windows PowerShell 5.1 cannot read some large Chrome Preferences files (Y5JSV report, Nov 2026: three
        # profiles skipped). Fall back to the raw text: a store extension's path is relative ("<id>/1.0_0"),
        # one loaded from a folder is a full path. Chrome's own built-in ones live under Program Files.
        foreach ($ep in @([regex]::Matches($raw, '"path"\s*:\s*"([A-Za-z]:\\\\[^"]+)"') | ForEach-Object { $_.Groups[1].Value -replace '\\\\', '\' } | Select-Object -Unique)) {
          if ($ep -match '(?i)^[A-Z]:\\Program Files' -or -not (Test-Path -LiteralPath (Join-Path $ep 'manifest.json'))) { continue }
          & $addExt $p.Browser (Split-Path $ep -Leaf) $ep
        }
        continue
      }
      if (-not $json.extensions.settings) { continue }
      foreach ($e in $json.extensions.settings.PSObject.Properties) {
        if ($e.Value.location -eq 4 -and $e.Value.path) {
          & $addExt $p.Browser $e.Name $e.Value.path
        }
      }
    }
  }
}

# On an infected PC, log WhatsApp Web out of every browser. The login lives in the site's
# IndexedDB folder, not in cookies. The attacker's stolen copy keeps working until the phone
# logs out Linked devices; this stops the PC handing it over again.
# Malware auto-starts and the files they start belong together (94V6P/PZUKK reports, Nov 2026: the task went, its
# program stayed; YXP2B: the program went, its task stayed). Programs started by a bad task or Run value, and tasks,
# services and Run values that start a file being removed, are added here.
function Get-CmdPath([string]$cmd) {
  $cmd = [Environment]::ExpandEnvironmentVariables("$cmd".Trim())
  if ($cmd -match '^"([^"]+)"') { return $Matches[1] }
  if ($cmd -match '^([A-Za-z]:\\.+?\.(exe|dll|scr|bat|cmd|vbs|js|ps1|com))(\s|$)') { return $Matches[1] }
  if ($cmd -match '^[A-Za-z]:\\') { return $cmd }
  $null
}
# Every file path in a command line: the program itself and, for rundll32 / regsvr32 / script hosts, the file they load.
function Get-CmdPaths([string]$cmd) {
  $cmd = [Environment]::ExpandEnvironmentVariables("$cmd".Trim())
  $out = @()
  $first = Get-CmdPath $cmd
  if ($first) { $out += $first }
  foreach ($m in [regex]::Matches($cmd, '(?i)([a-z]:\\[^",]+?\.(exe|dll|scr|bat|cmd|vbs|js|ps1|com|cpl|ocx|dat|tmp))(?=[",\s]|$)')) { $out += $m.Groups[1].Value }
  @($out | Select-Object -Unique)
}
function Add-LinkedFindings {
  $skip = '(?i)ManageEngine|IP-guard|UltraViewer|Ping32|Defender is switched off by policy'
  $tasks = $null
  foreach ($f in @($Findings | Where-Object { $_.Severity -eq 'HIGH' -and $_.Kind -in 'Task', 'RegValue', 'Process' -and "$($_.Detail)" -notmatch $skip })) {
    $paths = @()
    if ($f.Kind -eq 'Task') {
      if ($null -eq $tasks) { $tasks = @(Get-WazTasks) }
      $t = $tasks | Where-Object { "$($_.TaskPath)$($_.TaskName)" -eq $f.Target } | Select-Object -First 1
      if ($t) { $paths = @($t.Exec) + @(Get-CmdPaths $t.Txt) }
    } elseif ($f.Kind -eq 'Process') {
      # The process is killed; its program file and loader folder must go too, or it starts again (6S85A, Nov 2026).
      if ($f.Extra -is [hashtable] -and $f.Extra.Path) { $paths = @([string]$f.Extra.Path) }
    } else {
      $key, $val = $f.Target -split '\|', 2
      $v = [string](Get-ItemProperty -LiteralPath $key -Name $val -ErrorAction SilentlyContinue).$val
      if ($v) { $paths = @(Get-CmdPaths $v) }
    }
    foreach ($p in $paths | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -Unique) {
      $u = Get-HideUnit $p
      if ($u) { Add-HideUnit $u "started by $($f.Kind) $($f.Target)"; if ($script:HideUnits -contains $u) { continue } }
      $r = Get-RandUnit $p
      if ($r) { Add-HideUnit $r "started by $($f.Kind) $($f.Target)" -Rand; if ($script:HideUnits -contains $r) { continue } }
      if ($p -match '(?i)\\(Users|ProgramData|AppData|Temp)\\' -and $p -notmatch '(?i)\\(Program Files( \(x86\))?|Windows)\\' -and
          ($f.Kind -eq 'Process' -or -not (Test-MicrosoftSigned $p))) {
        Add-Finding 'File' 'HIGH' $p "Program started by a malware auto-start or running as malware ($($f.Kind) $($f.Target))."
      }
    }
  }
  # A bad file inside a {GUID} loader folder or a Temp\hs<hex> drop folder takes the whole folder with it.
  foreach ($f in @($Findings | Where-Object { $_.Kind -eq 'File' -and $_.Severity -eq 'HIGH' -and -not ($_.Extra -is [hashtable] -and ($_.Extra.Tidy -or $_.Extra.Unit)) -and "$($_.Detail)" -notmatch $skip })) {
    $r = Get-RandUnit ([string]$f.Target)
    if ($r -and (Split-Path $r -Leaf) -match '(?i)^(\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?|hs[0-9a-f]{6,10})$') { Add-HideUnit $r "holds $(Split-Path ([string]$f.Target) -Leaf)" -Rand }
  }
  $targets = @($Findings | Where-Object { $_.Kind -eq 'File' -and $_.Severity -eq 'HIGH' -and -not ($_.Extra -is [hashtable] -and $_.Extra.Tidy) -and
    "$($_.Detail)" -notmatch $skip -and "$($_.Target)" -match '^[A-Za-z]:\\' -and "$($_.Target)" -notmatch '(?i)\.(zip|rar|7z)$' } | ForEach-Object {
      if (Test-Path -LiteralPath $_.Target -PathType Container) { "$($_.Target)\" } else { "$($_.Target)" } } | Select-Object -Unique)
  if (-not $targets.Count) { return }
  $hit = { param($txt) foreach ($tg in $targets) { if ("$txt".IndexOf($tg, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $tg } }; $null }
  if ($null -eq $tasks) { $tasks = @(Get-WazTasks) }
  foreach ($t in $tasks) {
    $txt = [Environment]::ExpandEnvironmentVariables("$($t.Txt)")
    if ($m = & $hit $txt) { Add-Finding 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Scheduled task starts malware that is being removed ($m): $txt" @{ Path = $t.TaskPath; Name = $t.TaskName } }
  }
  foreach ($svc in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $pr = Get-ItemProperty -LiteralPath $svc.PSPath -ErrorAction SilentlyContinue
    if (-not $pr.ImagePath -or $pr.DeleteFlag -eq 1) { continue }
    $img = [string]$pr.ImagePath
    if ($m = & $hit (Get-ImageFile $img)) { Add-Finding 'Service' 'HIGH' $svc.PSChildName "Service starts malware that is being removed ($m): $img" @{ RegPath = $svc.PSPath; Image = $img } }
  }
  $runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
  foreach ($hv in Get-UserHives) { $runKeys += "$hv\Software\Microsoft\Windows\CurrentVersion\Run" }
  foreach ($k in $runKeys | Where-Object { Test-Path -LiteralPath $_ }) {
    $item = Get-Item -LiteralPath $k
    foreach ($n in $item.GetValueNames()) {
      $v = [Environment]::ExpandEnvironmentVariables([string]$item.GetValue($n))
      if ($m = & $hit $v) { Add-Finding 'RegValue' 'HIGH' "$k|$n" "Auto-start runs malware that is being removed ($m): $v" }
    }
  }
}

function Add-WhatsAppWebSessions {
  foreach ($p in Get-BrowserProfiles) {
    $dirs = if ($p.Browser -eq 'Firefox') { Join-Path $p.Path 'storage\default\https+++web.whatsapp.com' }
            else { Get-ChildItem -LiteralPath (Join-Path $p.Path 'IndexedDB') -Directory -Filter 'https_web.whatsapp.com_0*' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName } }
    foreach ($d in @($dirs) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) {
      Add-Finding 'WaSession' 'HIGH' $d "WhatsApp Web login saved in $($p.Browser). Removing it logs this PC out." @{ Proc = $p.Proc }
    }
  }
}

# Force-remove a ManageEngine UEMS agent the user did not install. Its own uninstaller asks
# for a PIN only the attacker has, so take it apart piece by piece; everything is backed up.
function Add-ManageEngineRemoval {
  $rx = '(?i)ManageEngine|UEMS|DesktopCentral|Endpoint Central'
  foreach ($p in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { [string]$_.ExecutablePath -match $rx }) {
    Add-Finding 'Process' 'HIGH' "$($p.Name) (PID $($p.ProcessId))" 'ManageEngine process' @{ Pid = $p.ProcessId; Path = $p.ExecutablePath }
  }
  foreach ($svc in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $pr = Get-ItemProperty -LiteralPath $svc.PSPath -ErrorAction SilentlyContinue
    # Its filter drivers live in System32\drivers under short names; a driver file made by Zoho/ManageEngine counts too.
    $zoho = $false
    if ($pr.Type -in 1, 2 -and $pr.ImagePath -and ($df = Resolve-ImagePath ([string]$pr.ImagePath)) -and (Test-Path -LiteralPath $df -PathType Leaf)) {
      $vi = try { (Get-Item -LiteralPath $df -Force -ErrorAction Stop).VersionInfo } catch { $null }
      $zoho = [bool]("$($vi.CompanyName) $($vi.ProductName)" -match '(?i)Zoho|ManageEngine|AdventNet')
    }
    if (("$($svc.PSChildName) $($pr.DisplayName) $($pr.ImagePath)" -match $rx -or $svc.PSChildName -match $MeSvcRegex -or $zoho) -and $pr.DeleteFlag -ne 1) {
      Add-Finding 'Service' 'HIGH' $svc.PSChildName 'ManageEngine service' @{ RegPath = $svc.PSPath; Image = '' }
    }
  }
  foreach ($t in Get-WazTasks) {
    $txt = "$($t.TaskPath)$($t.TaskName) $($t.Txt)"
    if ($txt -match $rx -or $t.TaskName -match '(?i)^(DCAgentUpdater|UEMSLogCollector)$') { Add-Finding 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" 'ManageEngine task' @{ Path = $t.TaskPath; Name = $t.TaskName } }
  }
  foreach ($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
    foreach ($u in Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue) {
      if ((Get-ItemProperty -LiteralPath $u.PSPath -ErrorAction SilentlyContinue).DisplayName -match $rx) {
        Add-Finding 'RegKey' 'HIGH' ($u.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'Registry::') 'ManageEngine uninstall entry'
      }
    }
  }
  foreach ($d in "${env:ProgramFiles(x86)}\ManageEngine\UEMS_Agent", "$env:ProgramFiles\ManageEngine\UEMS_Agent") {
    if (Test-Path -LiteralPath $d) { Add-Finding 'File' 'HIGH' $d 'ManageEngine agent folder' }
  }
  # Registry leftovers: the agent's settings (the attacker's server address), installer records and firewall openings.
  foreach ($k in $MeRegKeys) {
    if (Test-Path -LiteralPath $k) { Add-Finding 'RegKey' 'HIGH' $k 'ManageEngine settings (server address and keys)' }
  }
  foreach ($u in Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Classes\Installer\Products' -ErrorAction SilentlyContinue) {
    if ((Get-ItemProperty -LiteralPath $u.PSPath -ErrorAction SilentlyContinue).ProductName -match $rx) {
      Add-Finding 'RegKey' 'HIGH' ($u.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'Registry::') 'ManageEngine installer record'
    }
  }
  $fw = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
  $fwp = Get-ItemProperty -LiteralPath $fw -ErrorAction SilentlyContinue
  if ($fwp) {
    foreach ($pp in $fwp.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -and [string]$_.Value -match $rx }) {
      Add-Finding 'RegValue' 'HIGH' "$fw|$($pp.Name)" 'ManageEngine firewall opening'
    }
  }
}

# --------------------------------------------------------------- fixes ---
# Nothing may run from the quarantine. A program moved while it was still running keeps running from there, and its
# service can be pointed at the new place: UltraViewer was back the next day from
# C:\WAZipQuarantine\...\UltraViewer.quarantine (WAZ-WWZUM then WAZ-PCFCA, Nov 2026).
function Stop-QuarantineRunners {
  $qr = "$QuarantineRoot\"
  foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $im = [string](Get-ItemProperty -LiteralPath $k.PSPath -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
    if ($im.IndexOf($qr, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
    $n = $k.PSChildName
    & sc.exe config $n start= disabled | Out-Null
    & sc.exe failure $n reset= 0 actions= '""' | Out-Null
    & sc.exe stop $n | Out-Null
    & sc.exe delete $n | Out-Null
    $script:NeedRestart = $true
    Say "  OK  Servis yang jalan dari kuarantin dimatikan: $n" "  OK  Service running from the quarantine switched off: $n" Green
  }
  foreach ($pr in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
    $ep = [string]$pr.ExecutablePath
    if (-not $ep -or $ep.IndexOf($qr, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
    try {
      Stop-Process -Id $pr.ProcessId -Force -ErrorAction Stop
      Say "  OK  Program yang jalan dari kuarantin dimatikan: $($pr.Name) (PID $($pr.ProcessId))" "  OK  Program running from the quarantine stopped: $($pr.Name) (PID $($pr.ProcessId))" Green
    } catch {}
  }
}

function Invoke-Fix($qdir) {
  New-Item -ItemType Directory -Force -Path $qdir | Out-Null
  $log = New-Object System.Collections.Generic.List[object]
  $i = 0
  $closed = $false
  $exclScan = @()
  $j = 0
  $ipgSafe = ($SafeAuto -or $env:WAZIP_TEST_IPG_SAFE) -and $script:IpgParts -and -not $script:IpgPending -and -not $script:IpgNoAuto
  if ($ipgSafe) { Stop-IpGuardProcs }
  $ipgSwept = $false
  # A file inside a hiding folder that goes whole: if it cannot move alone (Defender locks a detected DLL), it goes
  # with its folder, so no FAILED line (WAZ-74CAK, Nov 2026: ctxmuI.dll FAILED, then its folder OK).
  $unitDirs = @($Findings | Where-Object { $_.Kind -eq 'File' -and $_.Severity -eq 'HIGH' -and $_.Extra -is [hashtable] -and $_.Extra.Unit } | ForEach-Object { [string]$_.Target })
  # Files inside a flagged folder go before the folder itself.
  foreach ($f in $Findings | Sort-Object { @('Process', 'WaSession', 'Vhd', 'Task', 'Wmi', 'DefExcl', 'RegValue', 'Service', 'RegKey', 'Cert', 'WinRE', 'File').IndexOf($_.Kind) }, { -([string]$_.Target).Length }) {
    if ($f.Severity -ne 'HIGH' -or $f.Kind -eq 'Info') { continue }
    $i++
    $done = $true
    try {
      switch ($f.Kind) {
        'Process' {
          # Overlord can mark itself critical: killing it blue-screens the PC. Remove its auto-start instead; it dies on restart.
          if ($script:IpgPending -and [string]$f.Extra.Path -match '(?i)\\wrdlv4\.exe$') {
            Say "  LANGKAU $($f.Target): IP-guard, akan dibuang dalam Safe Mode." "  SKIP $($f.Target): IP-guard, removed in the Safe Mode pass." Yellow
            $done = $false
          } elseif (Test-CriticalProcess $f.Extra.Pid) {
            $script:NeedRestart = $true
            Say "  LANGKAU $($f.Target): program ni dikunci (kalau dimatikan PC akan skrin biru). Dia akan mati bila PC restart." "  SKIP $($f.Target): critical process (killing it would blue-screen the PC). It stops after a restart." Yellow
            $done = $false
          } else {
            $gp = Get-Process -Id $f.Extra.Pid -ErrorAction SilentlyContinue
            # Two findings can name one process; the second found it already stopped and told the victim
            # "GAGAL" (WAZ-2CJLN, Nov 2026). A process that is gone is done.
            if ($gp) { Stop-Process -Id $f.Extra.Pid -Force -ErrorAction Stop }
            # Let it exit so its folder can be moved right after.
            if ($gp) { try { $gp.WaitForExit(3000) | Out-Null } catch {} }
            $log.Add(@{ Kind = 'Process'; Target = $f.Target })
          }
        }
        'Wmi' {
          $ns = 'root\subscription'; $nm = $f.Extra.Name -replace "'", "\'"
          $con = @(Get-CimInstance -Namespace $ns -ClassName CommandLineEventConsumer -Filter "Name='$nm'" -ErrorAction Stop)
          $binds = @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | Where-Object { $_.Consumer.Name -eq $f.Extra.Name })
          $filters = @($binds | ForEach-Object { $fn = $_.Filter.Name -replace "'", "\'"; Get-CimInstance -Namespace $ns -ClassName __EventFilter -Filter "Name='$fn'" -ErrorAction SilentlyContinue })
          $bak = Join-Path $qdir "wmi-$i.json"
          @{ Consumer = @($con | Select-Object Name, ExecutablePath, CommandLineTemplate); Filters = @($filters | Select-Object Name, Query, QueryLanguage, EventNamespace) } | ConvertTo-Json -Depth 4 | Out-File -Encoding UTF8 $bak
          $binds | Remove-CimInstance -ErrorAction SilentlyContinue
          $filters | Remove-CimInstance -ErrorAction SilentlyContinue
          $con | Remove-CimInstance -ErrorAction Stop
          $log.Add(@{ Kind = 'Wmi'; Target = $f.Target; Backup = $bak })
        }
        'WinRE' {
          # Move out what the hook added (listed in XRSBackupData\DELETEME), then put the original ResetConfig.xml back.
          $bk = Join-Path $f.Target 'XRSBackupData'
          $names = @($f.Extra.Bats) + @(Get-Content -LiteralPath (Join-Path $bk 'DELETEME') -ErrorAction SilentlyContinue) | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim() } | Select-Object -Unique
          foreach ($n in $names) {
            $src = Join-Path $f.Target $n
            if (-not (Test-Path -LiteralPath $src)) { continue }
            $dest = Join-Path $qdir ("winre-$i-" + (Split-Path $n -Leaf) + '.quarantine')
            Move-Item -LiteralPath $src -Destination $dest -Force -ErrorAction Stop
            $log.Add(@{ Kind = 'File'; Target = $src; Backup = $dest })
          }
          $rc = Join-Path $f.Target 'ResetConfig.xml'
          if (Test-Path -LiteralPath $rc) {
            $dest = Join-Path $qdir "winre-$i-ResetConfig.xml.quarantine"
            Move-Item -LiteralPath $rc -Destination $dest -Force -ErrorAction Stop
            $log.Add(@{ Kind = 'File'; Target = $rc; Backup = $dest })
            if (Test-Path -LiteralPath (Join-Path $bk 'configBackup')) { Copy-Item -LiteralPath (Join-Path $bk 'configBackup') -Destination $rc -Force }
          }
          if (Test-Path -LiteralPath $bk) {
            $dest = Join-Path $qdir "winre-$i-XRSBackupData"
            Move-Item -LiteralPath $bk -Destination $dest -Force -ErrorAction Stop
            $log.Add(@{ Kind = 'File'; Target = $bk; Backup = $dest })
          }
        }
        'WaSession' {
          if (-not $closed) {
            Say '  Browser ditutup untuk log keluar WhatsApp Web (buka balik lepas ni).' '  Closing browsers to log out WhatsApp Web (reopen them afterwards).' Yellow
            Stop-Process -Name chrome, msedge, brave, opera, firefox -Force -ErrorAction SilentlyContinue
            Start-Sleep 2; $closed = $true
          }
          $dest = Join-Path $qdir ("wa-$i-" + (Split-Path $f.Target -Leaf))
          Move-Item -LiteralPath $f.Target -Destination $dest -Force -ErrorAction Stop
          $log.Add(@{ Kind = 'File'; Target = $f.Target; Backup = $dest })
        }
        'Cert'    {
          $cer = Join-Path $qdir "cert-$i.cer"
          Export-Certificate -Cert (Get-Item -LiteralPath $f.Target -ErrorAction Stop) -FilePath $cer | Out-Null
          Remove-Item -LiteralPath $f.Target -Force -ErrorAction Stop
          $log.Add(@{ Kind = 'Cert'; Target = $f.Target; Backup = $cer })
        }
        'Vhd'     { Dismount-DiskImage -ImagePath $f.Target -ErrorAction Stop | Out-Null; $log.Add(@{ Kind = 'Vhd'; Target = $f.Target }) }
        'Task'    {
          $xml = Join-Path $qdir "task-$i.xml"
          $live = if ($env:WAZIP_TEST_TASKFILES) { $null } else { Get-ScheduledTask -TaskPath $f.Extra.Path -TaskName $f.Extra.Name -ErrorAction SilentlyContinue }
          if ($live) {
            Export-ScheduledTask -TaskPath $f.Extra.Path -TaskName $f.Extra.Name | Out-File -Encoding Unicode $xml
            Unregister-ScheduledTask -TaskPath $f.Extra.Path -TaskName $f.Extra.Name -Confirm:$false -ErrorAction Stop
          } else {
            # Safe Mode: no Task Scheduler, so take out the task file and its registry entries (backed up).
            $tf = Join-Path "$env:SystemRoot\System32\Tasks" ("$($f.Extra.Path)$($f.Extra.Name)".TrimStart('\'))
            if (-not (Test-Path -LiteralPath $tf)) { throw 'task file not found' }
            Copy-Item -LiteralPath $tf -Destination $xml -Force -ErrorAction Stop
            $tc = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache'
            $tree = "$tc\Tree$($f.Extra.Path)$($f.Extra.Name)"
            $id = [string](Get-ItemProperty -LiteralPath $tree -ErrorAction SilentlyContinue).Id
            foreach ($rk in @($tree) + @(if ($id) { 'Tasks', 'Plain', 'Logon', 'Boot', 'Maintenance' | ForEach-Object { "$tc\$_\$id" } })) {
              if (-not (Test-Path -LiteralPath $rk)) { continue }
              $j++; $reg = Join-Path $qdir "reg-$i-task-$j.reg"
              & reg.exe export (ConvertTo-RegExePath $rk) $reg /y | Out-Null
              try { Remove-Item -LiteralPath $rk -Recurse -Force -ErrorAction Stop }
              catch {
                # TaskCache keys only let SYSTEM delete them: take ownership as admin, then retry.
                Grant-RegAdmin $rk
                Remove-RegKeyAdmin $rk
              }
              $log.Add(@{ Kind = 'Reg'; Target = $rk; Backup = $reg })
            }
            Remove-Item -LiteralPath $tf -Force -ErrorAction Stop
          }
          $log.Add(@{ Kind = 'Task'; Target = $f.Target; Backup = $xml; Path = $f.Extra.Path; Name = $f.Extra.Name })
        }
        'DefExcl' {
          try {
            switch ($f.Extra.Type) {
              'Process' { Remove-MpPreference -ExclusionProcess $f.Extra.Value -ErrorAction Stop }
              'Extension' { Remove-MpPreference -ExclusionExtension $f.Extra.Value -ErrorAction Stop }
              'IpAddress' { Remove-MpPreference -ExclusionIpAddress $f.Extra.Value -ErrorAction Stop }
              default { Remove-MpPreference -ExclusionPath $f.Extra.Value -ErrorAction Stop }
            }
          } catch {
            # Defender sometimes refuses with "0x%1!x!"; the exclusion still lives as a plain registry value.
            $ek = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\' + $(switch ($f.Extra.Type) { 'Process' { 'Processes' } 'Extension' { 'Extensions' } 'IpAddress' { 'IpAddresses' } default { 'Paths' } })
            try { Remove-ItemProperty -LiteralPath $ek -Name $f.Extra.Value -ErrorAction Stop }
            catch {
              # "Requested registry access is not allowed" (WAZ-4RL8S, Dec 2026: 8 IP-guard process
              # exclusions survived normal and Safe Mode): take the key like the ManageEngine keys, retry.
              try { Grant-RegAdmin $ek; Remove-ItemProperty -LiteralPath $ek -Name $f.Extra.Value -ErrorAction Stop }
              catch { $script:DefExclLeft += $f.Extra.Value; throw }
            }
          }
          $log.Add(@{ Kind = 'DefExcl'; Target = $f.Target; Type = $f.Extra.Type; Value = $f.Extra.Value })
          if ($f.Extra.Type -eq 'Path') { $script:ExclRescan += $f.Extra.Value }
          if ($f.Extra.Type -eq 'Path') { $exclScan += [Environment]::ExpandEnvironmentVariables($f.Extra.Value) }
        }
        'RegValue' {
          $key, $val = $f.Target -split '\|', 2
          $reg = Join-Path $qdir "reg-$i.reg"
          & reg.exe export (ConvertTo-RegExePath $key) $reg /y | Out-Null
          # Already gone (another entry for the same key removed it) counts as done.
          if ($null -ne (Get-ItemProperty -LiteralPath $key -Name $val -ErrorAction SilentlyContinue)) { Remove-ItemProperty -LiteralPath $key -Name $val -ErrorAction Stop }
          $log.Add(@{ Kind = 'Reg'; Target = $f.Target; Backup = $reg })
        }
        'RegKey' {
          $reg = Join-Path $qdir "reg-$i.reg"
          & reg.exe export (ConvertTo-RegExePath $f.Target) $reg /y | Out-Null
          try { Remove-Item -LiteralPath $f.Target -Recurse -Force -ErrorAction Stop }
          catch {
            # WAZ-BRKSM (Nov 2026): ManageEngine and AdventNet keys refused ("subkey does not exist", "unauthorized").
            # Retry deepest first with the admin delete; done when the key is gone.
            # AdventNet stayed after "unauthorized" until it was taken over first (7M72Y, SQ9VE, Nov 2026).
            if ("$($f.Target)" -match '^HKLM:\\') { try { Grant-RegAdmin $f.Target } catch {}; try { Remove-RegKeyAdmin $f.Target } catch {} }
            if (Test-Path -LiteralPath $f.Target) { throw }
          }
          $log.Add(@{ Kind = 'Reg'; Target = $f.Target; Backup = $reg })
        }
        'Service' {
          $reg = Join-Path $qdir "reg-$i.reg"
          & reg.exe export (ConvertTo-RegExePath $f.Extra.RegPath) $reg /y | Out-Null
          # IP-guard: switch it off first, so it stays off even if the delete is refused.
          if ($f.Extra.Disable) {
            Set-ItemProperty -LiteralPath $f.Extra.RegPath -Name Start -Value 4 -Type DWord -ErrorAction Stop
            if ((Get-ItemProperty -LiteralPath $f.Extra.RegPath -ErrorAction SilentlyContinue).Start -ne 4) { throw 'could not switch it off (Start=4)' }
          }
          # Switch it off and drop its restart-on-failure first, so killing its program does not bring it straight back.
          & sc.exe config $f.Target start= disabled | Out-Null
          & sc.exe failure $f.Target reset= 0 actions= '""' | Out-Null
          & sc.exe stop $f.Target | Out-Null
          & sc.exe delete $f.Target | Out-Null
          # 1072 = already marked for deletion. Anything else: drop the registry entry so it is gone after a restart.
          if ($LASTEXITCODE -and $LASTEXITCODE -ne 1072) {
            try { Remove-Item -LiteralPath $f.Extra.RegPath -Recurse -Force -ErrorAction Stop }
            catch { $script:SvcLeft += $f.Target; throw }
          }
          $script:NeedRestart = $true
          $log.Add(@{ Kind = 'Reg'; Target = $f.Target; Backup = $reg })
          $img = Resolve-ImagePath $f.Extra.Image
          if ($img -and (Test-Path -LiteralPath $img)) { Add-Finding 'File' 'HIGH' $img 'Driver file of removed service.' }
        }
        'File' {
          # A disk image still open as a drive cannot be moved.
          if ($f.Target -match '(?i)\.(img|iso|vhdx?)$') { Dismount-DiskImage -ImagePath $f.Target -ErrorAction SilentlyContinue | Out-Null }
          if ($f.Detail -eq 'IP-guard file') {
            if ($ipgSafe -and -not $ipgSwept) { Stop-IpGuardProcs; $ipgSwept = $true }
            # Never take away a driver Windows still loads at start-up: only once its service is Start=4.
            $sr = $script:IpgSysSvc[([string](Split-Path $f.Target -Leaf)).ToLower()]
            if ($sr -and (Test-Path -LiteralPath $sr) -and (Get-ItemProperty -LiteralPath $sr -ErrorAction SilentlyContinue).Start -ne 4) { throw 'its driver service is still switched on, so the file stays (Windows must still start)' }
          }
          $dest = Join-Path $qdir ("file-$i-" + ((Split-Path $f.Target -Leaf) -replace '[\[\]`*?]', '_') + '.quarantine')
          try { Move-Item -LiteralPath $f.Target -Destination $dest -Force -ErrorAction Stop }
          catch {
            $tg = [string]$f.Target
            if (-not $f.Extra.Unit -and @($unitDirs | Where-Object { $tg.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }).Count) { $done = $false; break }
            if (-not $f.Extra.Unit) { throw }
            # The hiding folder can deny access to everyone: take it over, then move it.
            & takeown.exe /f $f.Target /r /d y 2>&1 | Out-Null
            & icacls.exe $f.Target /reset /t /c /q 2>&1 | Out-Null
            Move-Item -LiteralPath $f.Target -Destination $dest -Force -ErrorAction Stop
          }
          $log.Add(@{ Kind = 'File'; Target = $f.Target; Backup = $dest })
        }
      }
      if ($done) { Say "  OK  $($f.Kind): $($f.Target)" "  OK  $($f.Kind): $($f.Target)" Green }
    } catch {
      # Failed items go in the manifest too, so the report shows what is still on the PC (RA477 report, Nov 2026).
      $err = "$($_.Exception.Message)"
      $later = $f.Kind -eq 'File' -and "$($f.Target)" -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $f.Target) -and (Register-DeleteOnRestart $f.Target)
      if ($later) { $err += ' (set to be deleted at the next restart)' }
      $log.Add(@{ Kind = 'Failed'; Target = "$($f.Target)"; Item = $f.Kind; Error = $err })
      if ($f.Detail -match 'ManageEngine') { $script:MeLeft += $f.Target }
      if ($f.Kind -eq 'File') { $script:FileLeft += $f.Target }
      if ($f.Detail -match '^IP-guard (file|service)$') { $script:IpgFail += $f.Target }
      if ($later) { Say "  DIKUNCI $($f.Kind): $($f.Target) - Windows akan padam dia bila PC restart." "  LOCKED $($f.Kind): $($f.Target) - Windows will delete it when the PC restarts." Yellow }
      else { Say "  GAGAL $($f.Kind): $($f.Target) - $($_.Exception.Message) (cuba restart & jalankan semula)" "  FAILED $($f.Kind): $($f.Target) (restart and run again)" Red }
    }
  }
  # A hiding folder must be gone after the clean-up; one that is still there goes to the Safe Mode / recovery list.
  foreach ($f in $Findings | Where-Object { $_.Severity -eq 'HIGH' -and $_.Extra -is [hashtable] -and $_.Extra.Unit }) {
    if (Test-Path -LiteralPath $f.Target) {
      if ($script:FileLeft -notcontains $f.Target) { $script:FileLeft += $f.Target }
      Say "  MASIH ADA folder malware: $($f.Target)" "  Malware folder still there: $($f.Target)" Red
    }
  }
  # Driver files found while removing services are added late; quarantine them now.
  foreach ($f in $Findings | Where-Object { $_.Kind -eq 'File' -and $_.Detail -eq 'Driver file of removed service.' }) {
    if ($log | Where-Object { $_.Target -eq $f.Target }) { continue }
    $i++
    $dest = Join-Path $qdir ("file-$i-" + (Split-Path $f.Target -Leaf) + '.quarantine')
    try { Move-Item -LiteralPath $f.Target -Destination $dest -Force -ErrorAction Stop; $log.Add(@{ Kind = 'File'; Target = $f.Target; Backup = $dest }) }
    catch { Say "  Fail driver dikunci, akan dibuang selepas restart: $($f.Target)" "  Driver file locked; restart and run -Fix again: $($f.Target)" Yellow }
  }
  # Folders Defender used to skip: ask it to scan them now, in the background so the tool does not wait.
  $mpc = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
  foreach ($d in $exclScan | Where-Object { $_ -notmatch '^[A-Za-z]:\\?$' -and (Test-Path -LiteralPath $_ -PathType Container) } | Select-Object -Unique) {
    try {
      Start-Process -FilePath $mpc -ArgumentList '-Scan', '-ScanType', '3', '-File', "`"$d`"" -WindowStyle Hidden -ErrorAction Stop
      Say "  Windows Defender sedang imbas folder yang dulu dia abaikan: $d" "  Windows Defender is now scanning the folder it used to skip: $d" Cyan
    } catch {}
  }
  # The lures switch the admin prompt (UAC) off. This finding only exists on an infected PC; turn UAC back on,
  # keeping a .reg copy of the key so -Restore can put the old values back.
  if ($Findings | Where-Object { $_.Target -eq 'Admin permission prompt is switched off' }) {
    $uk = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $i++
    $reg = Join-Path $qdir "reg-$i-uac.reg"
    try {
      & reg.exe export (ConvertTo-RegExePath $uk) $reg /y | Out-Null
      $lua = (Get-ItemProperty -LiteralPath $uk -ErrorAction SilentlyContinue).EnableLUA
      foreach ($n in 'ConsentPromptBehaviorAdmin', 'PromptOnSecureDesktop', 'EnableLUA') {
        $v = if ($n -eq 'ConsentPromptBehaviorAdmin') { 5 } else { 1 }
        Set-ItemProperty -LiteralPath $uk -Name $n -Value $v -Type DWord -ErrorAction Stop
      }
      $log.Add(@{ Kind = 'Reg'; Target = "$uk|ConsentPromptBehaviorAdmin"; Backup = $reg })
      Say '  Tetingkap kebenaran admin (UAC) dihidupkan semula. Restart PC supaya berkesan.' '  The admin permission prompt (UAC) is switched back on. Restart the PC for it to take effect.' Green
      if ($lua -eq 0) { Say '  UAC tadi dimatikan sepenuhnya, jadi WAJIB restart PC.' '  UAC was fully off, so a restart is required.' Yellow }
    } catch { Say "  GAGAL hidupkan semula UAC: $($_.Exception.Message)" '  FAILED to turn UAC back on.' Red }
  }
  # No antivirus on (personal PC): switch Defender's real-time protection back on, after the Defender-off policies
  # above are gone. Tamper Protection or another antivirus can refuse it; then Windows Security opens on the switch.
  if ($Findings | Where-Object { $_.Severity -eq 'HIGH' -and $_.Extra -is [hashtable] -and $_.Extra.DefOn }) {
    $test = $env:WAZIP_TEST_DEFON
    $rtOn = $false
    if ($test) { Set-Content -LiteralPath $test -Value 'Set-MpPreference -DisableRealtimeMonitoring $false'; $rtOn = $true }
    else {
      try { Start-Service -Name WinDefend -ErrorAction SilentlyContinue } catch {}
      try { Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -ErrorAction Stop } catch {}
      Start-Sleep -Seconds 3
      try { $rtOn = [bool](Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled } catch {}
    }
    if ($rtOn) {
      $log.Add(@{ Kind = 'DefOn'; Target = 'Windows Defender real-time protection' })
      Say '  Antivirus Windows Defender dihidupkan semula (Real-time protection: On).' '  Windows Defender antivirus is switched back on (Real-time protection: On).' Green
    } else {
      Say '  GAGAL hidupkan Windows Defender sendiri. Windows Security dibuka: tekan suis Real-time protection jadi On.' '  FAILED to switch Windows Defender on by itself. Windows Security is open: turn the Real-time protection switch On.' Red
      if (-not $env:WAZIP_NO_PROMPT) { try { Start-Process 'windowsdefender://threatsettings' -ErrorAction Stop } catch {} }
    }
  }
  # Firewall that blocks all outgoing, set by the attacker (HIGH only then): back to the Windows default (allow).
  # Written to the registry as well, because the firewall service does not run in Safe Mode.
  $fwMap = @{ Domain = 'DomainProfile'; Private = 'StandardProfile'; Public = 'PublicProfile' }
  foreach ($f in @($Findings | Where-Object { $_.Severity -eq 'HIGH' -and $_.Extra -is [hashtable] -and $_.Extra.FwProfile })) {
    $pn = $f.Extra.FwProfile
    $i++
    $reg = Join-Path $qdir "reg-$i-fw.reg"
    $fk = "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$($fwMap[$pn])"
    try {
      & reg.exe export (ConvertTo-RegExePath $fk) $reg /y | Out-Null
      try { Set-NetFirewallProfile -Profile $pn -DefaultOutboundAction Allow -ErrorAction Stop } catch {}
      if (Test-Path -LiteralPath $fk) { Set-ItemProperty -LiteralPath $fk -Name DefaultOutboundAction -Value 0 -Type DWord -ErrorAction Stop }
      $pk = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$($fwMap[$pn])"
      if ((Get-ItemProperty -LiteralPath $pk -ErrorAction SilentlyContinue).DefaultOutboundAction -eq 1) { Remove-ItemProperty -LiteralPath $pk -Name DefaultOutboundAction -ErrorAction Stop }
      $log.Add(@{ Kind = 'Reg'; Target = "$fk|DefaultOutboundAction"; Backup = $reg })
      Say "  Firewall ($pn) dibenarkan keluar semula (tetapan asal Windows)." "  Firewall ($pn) allows outgoing connections again (Windows default)." Green
    } catch { Say "  GAGAL betulkan firewall ($pn): $($_.Exception.Message)" "  FAILED to fix the firewall ($pn)." Red }
  }
  # IP-guard: block its server range at once (in and out), so nothing more leaves the PC before it is removed.
  # The firewall service does not run in Safe Mode; the normal-Windows pass already blocked the server.
  $fwOn = ((Get-Service MpsSvc -ErrorAction SilentlyContinue).Status -eq 'Running') -and ((Get-Service BFE -ErrorAction SilentlyContinue).Status -eq 'Running')
  if ($script:IpgHigh -and $fwOn -and -not ($SafeAuto -or $env:WAZIP_TEST_IPG_SAFE)) {
    $addr = @('27.124.41.0/24') + @($script:IpgSip | Where-Object { $_ -and $_ -notlike '27.124.41.*' })
    foreach ($dir in 'Outbound', 'Inbound') {
      $rn = "WAZip block IP-guard server ($dir)"
      if (Get-NetFirewallRule -DisplayName $rn -ErrorAction SilentlyContinue) { continue }
      try {
        New-NetFirewallRule -DisplayName $rn -Direction $dir -RemoteAddress $addr -Action Block -ErrorAction Stop | Out-Null
        $log.Add(@{ Kind = 'Firewall'; Target = $rn })
        Say "  OK  Server IP-guard disekat ($dir): $($addr -join ', ')" "  OK  IP-guard server blocked ($dir): $($addr -join ', ')" Green
      } catch { Say "  GAGAL sekat server IP-guard: $($_.Exception.Message)" '  FAILED to block the IP-guard server.' Red }
    }
  }
  # IP-guard network filters must be unbound before their drivers go; netcfg works in normal Windows only.
  if ($script:IpgPending) {
    # netcfg.exe is missing on some Windows 11 builds (10.0.26300, WAZ-K6RTR, Nov 2026): then switch the filter off
    # on every network connection instead. Its files stay, so the internet keeps working.
    $ncf = Join-Path $env:SystemRoot 'System32\netcfg.exe'
    if ($env:WAZIP_TEST_NO_NETCFG) { $ncf = Join-Path $env:SystemRoot 'WazNoSuchDir\netcfg.exe' }
    foreach ($n in $IpgNetSvc.Keys) {
      if (-not (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n")) { continue }
      if (Test-Path -LiteralPath $ncf) {
        $out = [string](& $ncf -u $IpgNetComp[$n] 2>&1 | Out-String)
        if ($LASTEXITCODE) { Say "  GAGAL lepaskan penapis rangkaian IP-guard $n ($($out.Trim()))" "  FAILED to unbind the IP-guard network filter $n" Yellow }
        else { Say "  OK  Penapis rangkaian IP-guard dilepaskan: $n" "  OK  IP-guard network filter unbound: $n" Green }
        continue
      }
      try {
        # Not bound to any connection is reported as 'No MSFT_NetAdapterBindingSettingData objects found' (WAZ-LEZ2G).
        $nb = @(try { Get-NetAdapterBinding -ComponentID $IpgNetComp[$n] -ErrorAction Stop | Where-Object { $_.Enabled } }
                catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound' -and "$_" -notmatch 'No MSFT_NetAdapterBinding') { throw } })
        if ($nb.Count) { $nb | Disable-NetAdapterBinding -ErrorAction Stop }
        Say "  OK  Penapis rangkaian IP-guard dimatikan pada semua sambungan: $n (failnya ditinggal supaya internet tak putus)" "  OK  IP-guard network filter switched off on every connection: $n (its files stay so the internet keeps working)" Green
      } catch { Say "  GAGAL matikan penapis rangkaian IP-guard $n" "  FAILED to switch off the IP-guard network filter $n" Yellow }
    }
  }
  Stop-QuarantineRunners
  # Folders Defender was told to skip were never scanned: now that the exclusion is gone, let Defender look at them.
  $mpc = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
  if ($script:ExclRescan -and (Test-Path -LiteralPath $mpc)) {
    $n = 0
    foreach ($v in @($script:ExclRescan | Sort-Object -Unique)) {
      $d = [Environment]::ExpandEnvironmentVariables($v).TrimEnd('\')
      foreach ($h in @(if ($d -match '[*?]') { Get-Item -Path $d -Force -ErrorAction SilentlyContinue } elseif (Test-Path -LiteralPath $d) { Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue })) {
        try { Start-Process -FilePath $mpc -ArgumentList '-Scan', '-ScanType', '3', '-File', "`"$($h.FullName)`"" -WindowStyle Hidden -ErrorAction Stop; $n++ } catch {}
      }
    }
    if ($n) { Say "  OK  Windows Defender diminta imbas $n tempat yang dulu dikecualikan." "  OK  Windows Defender asked to scan $n place(s) that used to be excluded." Green }
  }
  Set-Content -LiteralPath (Join-Path $QuarantineRoot 'last-fix.txt') -Value (Get-Date -Format o)
  $mf = Join-Path $qdir 'manifest.json'
  $log | ConvertTo-Json -Depth 4 | Out-File -Encoding UTF8 $mf
  # Remember this clean-up for the opt-in sample question (asked online, after a Safe Mode pass too).
  Add-Content -LiteralPath (Join-Path $QuarantineRoot 'samples-pending.txt') -Value $mf -ErrorAction SilentlyContinue
  $mf
}

function Invoke-Restore($mf) {
  $items = Get-Content -Raw -LiteralPath $mf | ConvertFrom-Json
  $items = @($items | ForEach-Object { $_ })
  # Undo in reverse, so a folder comes back before the files that were inside it.
  [array]::Reverse($items)
  foreach ($it in $items) {
    switch ($it.Kind) {
      # .NET moves take the name as it is; Move-Item reads [ ] in a destination as a wildcard (hiding-folder names).
      'File' {
        try {
          if (Test-Path -LiteralPath $it.Target -PathType Leaf) { Remove-Item -LiteralPath $it.Target -Force }
          if (Test-Path -LiteralPath $it.Backup -PathType Container) { [IO.Directory]::Move($it.Backup, $it.Target) } else { [IO.File]::Move($it.Backup, $it.Target) }
          Say "  Dipulih: $($it.Target)" "  Restored: $($it.Target)" Green
        } catch { Say "  GAGAL pulih: $($it.Target) - $($_.Exception.Message)" "  FAILED to restore: $($it.Target)" Red }
      }
      'Reg'  { & reg.exe import $it.Backup | Out-Null; Say "  Registry dipulih: $($it.Target)" "  Registry restored: $($it.Target)" Green }
      'DefExcl' {
        switch ($it.Type) {
          'Process' { Add-MpPreference -ExclusionProcess $it.Value }
          'Extension' { Add-MpPreference -ExclusionExtension $it.Value }
          'IpAddress' { Add-MpPreference -ExclusionIpAddress $it.Value }
          default { Add-MpPreference -ExclusionPath $it.Value }
        }
        Say "  Pengecualian Defender dipulih: $($it.Value)" "  Defender exclusion restored: $($it.Value)" Green
      }
      'Cert' { Import-Certificate -FilePath $it.Backup -CertStoreLocation Cert:\LocalMachine\Root | Out-Null; Say "  Sijil dipulih: $($it.Target)" "  Certificate restored: $($it.Target)" Green }
      'Wmi'  { Say "  WMI tak dipulih (salinan ada di $($it.Backup)): $($it.Target)" "  WMI entry not restored (copy in $($it.Backup)): $($it.Target)" Yellow }
      'Firewall' { Remove-NetFirewallRule -DisplayName $it.Target -ErrorAction SilentlyContinue; Say "  Sekatan firewall dibuang: $($it.Target)" "  Firewall block removed: $($it.Target)" Green }
      'Task' { Register-ScheduledTask -TaskPath $it.Path -TaskName $it.Name -Xml (Get-Content -Raw $it.Backup) | Out-Null; Say "  Task dipulih: $($it.Target)" "  Task restored: $($it.Target)" Green }
    }
  }
  Say 'Siap. Restart PC.' 'Done. Restart the PC.' Cyan
}

# ---------------------------------------------------------------- main ---
try { $Host.UI.RawUI.WindowTitle = "WA-ZIP Cleaner v$Version" } catch {}
Write-Host ''
Write-Host $Rule -ForegroundColor DarkCyan
Write-Host ''
Write-Host "      WA-ZIP Cleaner  v$Version" -ForegroundColor White
Write-Host '      Imbas & buang malware ZIP WhatsApp' -ForegroundColor Gray -NoNewline
Write-Host '  (scan & remove the WhatsApp ZIP malware)' -ForegroundColor DarkGray
Write-Host $Rule -ForegroundColor DarkCyan
if (-not (Test-Admin)) {
  Say 'Sila jalankan sebagai Administrator (klik kanan > Run as administrator).' 'Please run as Administrator.' Red
  exit 2
}
# Started by RunOnce inside Safe Mode: switch the next boot back to normal Windows first, so a crash cannot trap the PC in Safe Mode.
if ($SafeAuto) { & bcdedit.exe /deletevalue '{current}' safeboot | Out-Null; $Fix = $true }
# Automatic Safe Mode set up by an earlier run that never started: say so, and keep it in the report. One PC ran the
# tool six times in two hours, chose Safe Mode each time, and no Safe Mode report ever came (WAZ-K6RTR..CT2HP, Nov 2026).
$safeQFile = Join-Path $QuarantineRoot 'safeauto-queued.txt'; $safeRFile = Join-Path $QuarantineRoot 'safeauto-ran.txt'
$script:SafeMissed = $null
if ($SafeAuto) {
  New-Item -ItemType Directory -Force -Path $QuarantineRoot -ErrorAction SilentlyContinue | Out-Null
  Set-Content -LiteralPath $safeRFile -Value (Get-Date -Format o) -ErrorAction SilentlyContinue
} elseif (Test-Path -LiteralPath $safeQFile) {
  $qItem = Get-Item -LiteralPath $safeQFile
  $rTime = if (Test-Path -LiteralPath $safeRFile) { (Get-Item -LiteralPath $safeRFile).LastWriteTime } else { [datetime]::MinValue }
  if ($rTime -lt $qItem.LastWriteTime) {
    $script:SafeMissed = ([string](Get-Content -LiteralPath $safeQFile -Raw -ErrorAction SilentlyContinue)).Trim()
    Add-Finding 'Info' 'WARN' 'Automatic Safe Mode did not run' "Set up by an earlier run ($($script:SafeMissed)), but the Safe Mode clean-up never started on this PC."
  }
  # The launcher's first pass is a scan whose report is never sent: keep the note for the clean-up pass (WAZ-B6PDP).
  if ($Fix) { Remove-Item -LiteralPath $safeQFile -Force -ErrorAction SilentlyContinue }
}
# Windows Event Log off: every history check comes back "The RPC server is unavailable". Malware switches it off to
# hide its tracks; one PC had it off from one run to the next (WAZ-G5LHC..EZPYW, Nov 2026). -Fix turns it back on
# first, so this run can still read the history.
$elSvc = Get-CimInstance Win32_Service -Filter "Name='EventLog'" -ErrorAction SilentlyContinue
if ($elSvc -and ($env:WAZIP_TEST_EVENTLOG_OFF -or $elSvc.State -ne 'Running')) {
  $elWas = if ($env:WAZIP_TEST_EVENTLOG_OFF) { 'Stopped, Disabled (test)' } else { "$($elSvc.State), $($elSvc.StartMode)" }
  $elOk = $false
  if ($Fix) {
    try {
      if ($elSvc.StartMode -eq 'Disabled') { Set-Service -Name EventLog -StartupType Automatic -ErrorAction Stop }
      Start-Service -Name EventLog -ErrorAction Stop
      $elOk = $true
      Say "  OK  Windows Event Log dihidupkan semula (tadi: $elWas)" "  OK  Windows Event Log switched back on (was: $elWas)" Green
    } catch { Say "  GAGAL hidupkan Windows Event Log: $($_.Exception.Message)" '  FAILED to switch Windows Event Log back on.' Red }
  }
  if ($elOk) { Add-Finding 'Info' 'OLD' 'Windows Event Log was off and is switched back on' "It was: $elWas." }
  else { Add-Finding 'Info' 'WARN' 'Windows Event Log service is off' "It is: $elWas. Malware switches it off to hide its tracks, and the tool cannot read Windows history while it is off. Type Y to switch it back on." }
}

if ($Restore) {
  if (-not $Manifest -or -not (Test-Path -LiteralPath $Manifest)) { Say 'Beri -Manifest <laluan manifest.json>.' 'Pass -Manifest <path to manifest.json>.' Red; exit 2 }
  Invoke-Restore $Manifest; exit 0
}

# ---------------------------------------------------------- report ---
# Opt-in report to the maker's inbox (report.afuit.dev, AFU, Nov 2026): what was found, the scan log and
# the quarantine list, with account names, PC name, SIDs, emails, phone numbers and home-network IPs taken
# out first. Nothing leaves the PC unless the user types Y. Safe Mode runs keep it for the next normal run.
$ReportUrl = if ($env:WAZIP_TEST_REPORT_URL) { $env:WAZIP_TEST_REPORT_URL } else { 'https://report.afuit.dev/report' }
$script:SafeQueued = $false
$script:ExclRescan = @()
$script:PiiNames = $null
function Hide-Pii([string]$s) {
  if (-not $s) { return $s }
  if ($null -eq $script:PiiNames) {
    $script:PiiNames = @(@($env:USERNAME, $env:COMPUTERNAME) + @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -notin 'Public', 'Default', 'Default User', 'All Users' } | ForEach-Object { $_.Name }) |
      Where-Object { $_ -and $_.Length -ge 3 } | Select-Object -Unique)
  }
  $s = $s -replace '(?i)(Users(?:\\\\|\\|/))(?!(?:Public|Default|All Users)(?:\\|/|"|$))[^\\/"|:*?<>\r\n]+', '$1<user>'
  # Downloads, Desktop and Documents file names are personal (9ENRG report, Nov 2026); a lure name stays as evidence.
  $s = [regex]::Replace($s, '(?i)(<user>(\\{1,2})(?:Downloads|Desktop|Documents)\\{1,2})((?:[^\\\r\n"|<>:]+\\{1,2})*)([^\\\r\n"|<>:]+?)(\.[A-Za-z0-9]{1,5})(?=$|[\s"''|),;:]|\.quarantine)', [Text.RegularExpressions.MatchEvaluator]{
    param($m)
    $full = $m.Groups[4].Value + $m.Groups[5].Value
    if ($full -match $LureRegex -or $full -match $ExeLureRegex -or $full -match $VbsLureRegex) { return $m.Value }
    $script:PiiFileNames[$full.ToLower()] = $true
    $sep = $m.Groups[2].Value
    $m.Groups[1].Value + $(if ($m.Groups[3].Value) { "<folder>$sep" }) + '<file>' + $m.Groups[5].Value
  })
  $s = [regex]::Replace($s, '(?i)((?:file|wa)-\d+-)([^\\\r\n"|<>:]+?)(\.[A-Za-z0-9]{1,5})(?=\.quarantine)', [Text.RegularExpressions.MatchEvaluator]{
    param($m)
    if ($script:PiiFileNames.ContainsKey(($m.Groups[2].Value + $m.Groups[3].Value).ToLower())) { $m.Groups[1].Value + '<file>' + $m.Groups[3].Value } else { $m.Value }
  })
  # Account and PC names that are also everyday words (User, Dell, Admin, Temp) are only taken out where they are
  # an account; elsewhere they broke "User Data", "Program Files\Dell" and "Dell, Inc." (opt-in reports, Nov 2026).
  $weak = '^(?i)(user|users|admin|administrator|owner|guest|dell|hp|lenovo|acer|asus|toshiba|samsung|microsoft|windows|pc|laptop|desktop|office|staff|home|test|temp|default|public|data|files|program|name|sid|file|folder|email|phone)$'
  foreach ($n in $script:PiiNames | Where-Object { $_ -notmatch $weak }) {
    $s = $s -replace ('(?i)(?<![<A-Za-z0-9])' + [regex]::Escape($n) + '(?![>A-Za-z0-9])'), '<name>'
  }

  $s = $s -replace 'S-1-5-21-\d+-\d+-\d+(-\d+)?', '<sid>'
  $s = $s -replace '(?i)(?<![A-Za-z0-9])(LAPTOP|DESKTOP|PC)-[A-Z0-9]{5,10}(?![A-Za-z0-9])', '<name>'
  foreach ($n in $script:PiiNames | Where-Object { $_ -match $weak }) {
    $s = $s -replace ('(?i)(<name>\\{1,2})' + [regex]::Escape($n) + '(?![A-Za-z0-9])'), '$1<name>'
  }
  $s = $s -replace '(?<![\\A-Za-z0-9])(?<!Program )[A-Za-z0-9-]{1,15}\\<name>', '<name>\<name>'
  $s = $s -replace '(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?![\d.])', '<lan-ip>'
  $s = $s -replace '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+', '<email>'
  $s = $s -replace '(?<![\w.])\+?6?01\d[- ]?\d{3,4}[- ]?\d{4}(?![\w.])', '<phone>'
  $s
}
if ($env:WAZIP_TEST_PII) { [IO.File]::WriteAllText("$($env:WAZIP_TEST_PII).out", (Hide-Pii ([IO.File]::ReadAllText($env:WAZIP_TEST_PII)))); exit 0 }
function Read-Shared([string]$path, [int]$max) {
  # The scan log is still open while the transcript runs.
  try {
    $fs = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
    $sr = New-Object IO.StreamReader($fs)
    $t = $sr.ReadToEnd(); $sr.Close()
    if ($t.Length -gt $max) { $t = '...(cut)...' + $t.Substring($t.Length - $max) }
    $t
  } catch { $null }
}
# SHA-256 and size of a found file, so new lures can be added by hash without asking the victim for the file.
# After -Fix the file sits in this run's quarantine folder instead. Only the hash is sent, never the file.
function Get-ReportHash([string]$path) {
  try {
    $fi = if (Test-Path -LiteralPath $path -PathType Leaf) { Get-Item -LiteralPath $path -Force } else {
      Get-ChildItem -LiteralPath (Join-Path $QuarantineRoot $stamp) -File -Force -ErrorAction Stop |
        Where-Object { $_.Name -like ('file-*-' + [Management.Automation.WildcardPattern]::Escape((Split-Path $path -Leaf)) + '.quarantine') } | Select-Object -First 1 }
    if ($fi -and $fi.Length -le 200MB) { return @{ Sha = (Get-FileHash -LiteralPath $fi.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower(); Size = $fi.Length } }
  } catch {}
  $null
}
# Everything set to start by itself, for the report (and as samples when an antivirus killer is still active):
# the WAZ-SHR9Y PC kept reinstalling one and none of the usual places showed what started it (Nov 2026).
function Get-AutoStarts {
  $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')
  foreach ($h in Get-UserHives) { $keys += "$h\Software\Microsoft\Windows\CurrentVersion\Run", "$h\Software\Microsoft\Windows\CurrentVersion\RunOnce", "$h\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" }
  foreach ($k in $keys) {
    $it = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
    if (-not $it) { continue }
    $short = $k -replace '^Registry::HKEY_USERS\\[^\\]+', 'HKU\<user>' -replace '^HKLM:\\SOFTWARE\\', 'HKLM\'
    foreach ($n in $it.GetValueNames()) { [pscustomobject]@{ Where = $short; Name = $n; Cmd = [string]$it.GetValue($n) } }
  }
  $wl = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
  foreach ($n in 'Shell', 'Userinit') { if ($wl.$n) { [pscustomobject]@{ Where = 'Winlogon'; Name = $n; Cmd = [string]$wl.$n } } }
  $dirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
  foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue) { $dirs += Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
  foreach ($d in $dirs) {
    foreach ($f in Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' }) {
      $t = $f.FullName
      if ($f.Extension -ieq '.lnk') { try { $l = (New-Object -ComObject WScript.Shell).CreateShortcut($f.FullName); $t = "$($l.TargetPath) $($l.Arguments)".Trim() } catch {} }
      [pscustomobject]@{ Where = 'Startup folder'; Name = $f.Name; Cmd = $t }
    }
  }
  $win = [regex]::Escape($env:SystemRoot)
  foreach ($s in Get-CimInstance Win32_Service -ErrorAction SilentlyContinue) {
    $pn = [string]$s.PathName
    if (-not $pn -or $s.StartMode -notin 'Auto', 'Boot', 'System') { continue }
    if ((Get-ImageFile $pn) -match "^(?i)$win\\") { continue }
    [pscustomobject]@{ Where = "Service ($($s.StartMode))"; Name = $s.Name; Cmd = $pn }
  }
}
# What was installed or set to start in the last 60 days: the same records we used to pull by hand from
# victim PCs to see how and when the attacker got in (services, MSI installs, non-Microsoft tasks, Defender hits).
function Get-ReportTimeline {
  $since = (Get-Date).AddDays(-60)
  $out = New-Object System.Text.StringBuilder
  $null = $out.AppendLine('== Services installed (System event 7045), last 60 days')
  # Repeats in a row are one line ("xN, first..last"): an antivirus killer reinstalled every 5 seconds filled the
  # old 300-line cap and pushed the ManageEngine installs out (63WYJ, RA477, YXP2B reports, Nov 2026).
  $groups = New-Object System.Collections.Generic.List[object]
  foreach ($e in @(try { Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $since } -MaxEvents 5000 -ErrorAction Stop } catch {})) {
    $p = $e.Properties
    $key = "$($p[0].Value)|$($p[1].Value)|$($p[3].Value)"
    $g = if ($groups.Count) { $groups[$groups.Count - 1] } else { $null }
    if ($g -and $g.Key -eq $key) { $g.N++; $g.First = $e.TimeCreated }
    else { $groups.Add([pscustomobject]@{ Key = $key; N = 1; First = $e.TimeCreated; Last = $e.TimeCreated; Name = $p[0].Value; Img = $p[1].Value; Start = $p[3].Value }) }
  }
  foreach ($g in $groups | Select-Object -First 300) {
    $when = if ($g.N -gt 1) { "$($g.First.ToString('yyyy-MM-dd HH:mm:ss'))..$($g.Last.ToString('yyyy-MM-dd HH:mm:ss')) x$($g.N)" } else { $g.Last.ToString('yyyy-MM-dd HH:mm:ss') }
    $null = $out.AppendLine(('{0} | {1} | {2} | {3}' -f $when, $g.Name, $g.Img, $g.Start))
  }
  if ($groups.Count -gt 300) { $null = $out.AppendLine("... $($groups.Count - 300) more") }
  $null = $out.AppendLine(''); $null = $out.AppendLine('== MSI installs and removals (Application, MsiInstaller), last 60 days')
  foreach ($e in @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; Id = 1033, 1034, 11707, 11724; StartTime = $since } -MaxEvents 300 -ErrorAction Stop } catch {})) {
    $m = ("$($e.Message)" -replace '\s+', ' ')
    $null = $out.AppendLine(('{0} | {1} | {2}' -f $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $e.Id, $m.Substring(0, [Math]::Min(200, $m.Length))))
  }
  $null = $out.AppendLine(''); $null = $out.AppendLine('== Scheduled tasks outside \Microsoft\')
  foreach ($t in @(Get-WazTasks | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })) {
    # The author is often "<PC name>\<account>" of the PC the task was made on (YXP2B report, Nov 2026).
    $au = [string]$t.Author
    if ($au -match '^[^\\]+\\[^\\]+$' -and $au -notmatch '^(?i)(NT AUTHORITY|BUILTIN|NT SERVICE|Window Manager|Font Driver Host)\\') { $au = '<host>\<user>' }
    elseif ($au -match '^(?i)(LAPTOP|DESKTOP|PC|WIN)-[A-Z0-9]+$') { $au = '<host>' }
    $null = $out.AppendLine(('{0}{1} | {2} | {3} | {4}' -f $t.TaskPath, $t.TaskName, $au, $t.Date, $t.Txt.Trim()))
  }
  $null = $out.AppendLine(''); $null = $out.AppendLine('== Auto-start entries (Run keys, Winlogon, Startup folders, services outside Windows)')
  foreach ($a in @(Get-AutoStarts | Select-Object -First 300)) { $null = $out.AppendLine(('{0} | {1} | {2}' -f $a.Where, $a.Name, $a.Cmd)) }
  foreach ($ls in $script:LogonScripts) {
    $null = $out.AppendLine(''); $null = $out.AppendLine("== Logon script $($ls[0]) (first 20 lines)")
    foreach ($l in @($ls[1])) { $l = [string]$l; $null = $out.AppendLine($l.Substring(0, [Math]::Min(300, $l.Length))) }
  }
  $null = $out.AppendLine(''); $null = $out.AppendLine('== Windows Defender exclusions now')
  $ek = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions'
  foreach ($kind in 'Paths', 'Processes', 'Extensions') {
    foreach ($n in @(try { (Get-Item -LiteralPath "$ek\$kind" -ErrorAction Stop).GetValueNames() } catch {})) { $null = $out.AppendLine("$kind | $n") }
  }
  $null = $out.AppendLine(''); $null = $out.AppendLine('== Windows Defender detections, last 60 days')
  foreach ($e in @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117; StartTime = $since } -MaxEvents 200 -ErrorAction Stop } catch {})) {
    $d = @{}; try { foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[[string]$n.Name] = [string]$n.'#text' } } catch {}
    $null = $out.AppendLine(('{0} | {1} | {2} | {3}' -f $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $e.Id, $d['Threat Name'], $d['Path']))
  }
  $out.ToString()
}
function Get-PcId {
  # Anonymous PC code: a one-way hash of Windows' random MachineGuid, so repeat reports from one PC
  # can be grouped without naming the PC or its owner (Dec 2026: re-runs made the PC count guesswork).
  try {
    $g = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop).MachineGuid
    $b = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes("waz-pcid-v1|$g"))
    -join ($b[0..5] | ForEach-Object { $_.ToString('x2') })
  } catch { 'unknown' }
}

function New-WazReport([string]$dest) {
  $tmp = Join-Path $env:TEMP ('waz-report-' + [guid]::NewGuid().ToString('N'))
  try {
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    $utf8 = New-Object Text.UTF8Encoding $false
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $c2 = @()
    foreach ($f in $Findings) {
      $t = "$($f.Target) $($f.Detail)"
      foreach ($ip in $C2Ips) { if ($t -match ('(?<![\d.])' + [regex]::Escape($ip) + '(?![\d.])')) { $c2 += $ip } }
      if ($f.Target -match '^Attacker server looked up: (\S+)') { $c2 += $Matches[1] }
    }
    $sum = [ordered]@{
      version  = $Version
      pcId     = Get-PcId
      os       = "$($os.Caption) $($os.Version)".Trim()
      pcType   = if ($Owner) { $Owner } else { 'Unknown' }
      mode     = if ($SafeAuto) { 'SafeMode' } elseif ($Fix) { 'Fix' } else { 'Scan' }
      counts   = [ordered]@{ high = @($Findings | Where-Object Severity -eq 'HIGH').Count; warn = @($Findings | Where-Object Severity -eq 'WARN').Count }
      findings = @($Findings | ForEach-Object {
        $o = [ordered]@{ severity = $_.Severity; type = $_.Kind; title = (Hide-Pii "$($_.Target)"); detail = (Hide-Pii "$($_.Detail)") }
        if ($_.Kind -eq 'File' -and ($h = Get-ReportHash "$($_.Target)")) { $o.sha256 = $h.Sha; $o.size = $h.Size }
        # A driver service: hash its file, so a LOLDrivers warning can be looked up without guessing which
        # listed version it is (WAZ-4R9QU, Nov 2026: ampa, GVCIDrv and MSIO matched 11 possible hashes).
        elseif ($_.Kind -eq 'Service' -and $_.Extra -is [hashtable] -and $_.Extra.Image) {
          $ip = Resolve-ImagePath "$($_.Extra.Image)"
          if ($ip -and ($h = Get-ReportHash $ip)) { $o.file = (Hide-Pii $ip); $o.sha256 = $h.Sha; $o.size = $h.Size }
        }
        if ($_.Extra -is [hashtable] -and $_.Extra.Parent) { $o.parent = (Hide-Pii "$($_.Extra.Parent)") }
        $o
      })
      c2       = @($c2 | Select-Object -Unique)
      notChecked = @($script:NotChecked | ForEach-Object { Hide-Pii $_ })
    }
    [IO.File]::WriteAllText((Join-Path $tmp 'summary.json'), ($sum | ConvertTo-Json -Depth 5), $utf8)
    $mf = Join-Path $QuarantineRoot "$stamp\manifest.json"
    if (Test-Path -LiteralPath $mf) { $m = Read-Shared $mf 1000000; if ($m) { [IO.File]::WriteAllText((Join-Path $tmp 'manifest.json'), (Hide-Pii $m), $utf8) } }
    $tl = Get-ReportTimeline
    if ($tl) { [IO.File]::WriteAllText((Join-Path $tmp 'timeline.txt'), (Hide-Pii $tl), $utf8) }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    foreach ($cap in 3000000, 300000) {
      $log = Read-Shared (Join-Path $QuarantineRoot "scan-$stamp.log") $cap
      if ($log) { [IO.File]::WriteAllText((Join-Path $tmp 'scan.log'), (Hide-Pii $log), $utf8) }
      Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
      [IO.Compression.ZipFile]::CreateFromDirectory($tmp, $dest)
      if ((Get-Item -LiteralPath $dest).Length -le 5MB) { return $dest }
    }
    Remove-Item -LiteralPath (Join-Path $tmp 'scan.log') -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
    [IO.Compression.ZipFile]::CreateFromDirectory($tmp, $dest)
    return $dest
  } catch { return $null }
  finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}
function Send-WazReport([string]$zip) {
  try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $r = Invoke-WebRequest -Uri $ReportUrl -Method Post -InFile $zip -ContentType 'application/zip' -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
    # Windows PowerShell 5.1 hands back application/json as bytes, not text.
    $c = $r.Content
    if ($c -is [byte[]]) { $c = [Text.Encoding]::UTF8.GetString($c) }
    if ("$c" -match '"id"\s*:\s*"(WAZ-[A-Z0-9]{3,12})"') { return $Matches[1] }
    if ($env:WAZIP_TEST_REPORT_DIR) { Write-Host "  (report inbox answer: $c)" -ForegroundColor DarkGray }
  } catch { if ($env:WAZIP_TEST_REPORT_DIR) { Write-Host "  (report send error: $($_.Exception.Message))" -ForegroundColor DarkGray } }
  $null
}
function Invoke-ReportOfferCore {
  # Already asked before the Safe Mode reboot in this run: do not ask twice.
  if ($script:ReportOffered) { return }
  $pending = Join-Path $QuarantineRoot 'report-safemode.zip'
  $test = $env:WAZIP_TEST_REPORT_DIR
  # Safe Mode has no internet and the user was told not to touch anything: keep the report for later.
  if ($SafeAuto) { if ($Findings.Count) { New-WazReport $pending | Out-Null }; return }
  # Reports kept for later: the Safe Mode pass and any online pass that went straight into Safe Mode.
  $pendList = @(Get-ChildItem -LiteralPath $QuarantineRoot -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -eq 'report-safemode.zip' -or $_.Name -like 'report-pending-*.zip' } | Sort-Object LastWriteTime | ForEach-Object { $_.FullName })
  $havePending = [bool]$pendList.Count
  if (-not $Findings.Count -and -not $havePending) { return }
  if ($env:WAZIP_NO_PROMPT -and -not $test) { return }
  # A Y given in an earlier run (within a day) also covers the reports it left pending.
  $consent = Join-Path $QuarantineRoot 'report-consent.txt'
  $agreed = (Test-Path -LiteralPath $consent) -and ((Get-Item -LiteralPath $consent).LastWriteTime -gt (Get-Date).AddDays(-1))
  Show-Head 'LAPORAN' 'REPORT'
  Write-Host ''
  Say 'Nak hantar laporan kepada pembuat tool ni? Ia bantu kami kenal pasti penggodam dan baiki tool ni untuk mangsa lain.' `
      'Send a report to the maker of this tool? It helps us track the attackers and improve the tool for other victims.' White
  Say 'Laporan ada senarai benda yang dijumpai dan log imbasan. Nama akaun, nama PC dan alamat rangkaian rumah/office dibuang dulu. Dokumen anda TIDAK dihantar.' `
      'The report holds the list of what was found and the scan log. Account names, PC name and home/office network addresses are removed first. Your documents are NOT sent.' Gray
  try { $Host.UI.RawUI.FlushInputBuffer() } catch {}
  if ($agreed -and -not $Findings.Count) {
    Say 'Anda dah setuju hantar laporan tadi; laporan yang tertangguh dihantar sekarang.' 'You agreed to send a report earlier; the waiting report is sent now.' Gray
    $ans = 'Y'
  } else {
    Write-Host '  Taip Y dan Enter untuk hantar, atau Enter je untuk tak hantar : ' -ForegroundColor Green -NoNewline
    if ($test) { $ans = 'Y'; Write-Host 'Y' } else { $ans = ([string](Read-Host)).Trim() }
  }
  if ($ans -ne 'Y') { $script:ReportDeclined = $true; Say 'OK, tiada laporan dihantar.' 'OK, no report sent.' DarkGray; return }
  Set-Content -LiteralPath $consent -Value (Get-Date -Format o) -ErrorAction SilentlyContinue
  $zips = @()
  if ($Findings.Count) { $z = New-WazReport (Join-Path $env:TEMP "waz-report-$stamp.zip"); if ($z) { $zips += $z } }
  if ($havePending) { $zips += $pendList }
  if (-not $zips) { Say 'Laporan tak dapat disediakan.' 'Could not prepare the report.' Yellow; return }
  $desk = if ($test) { $test } else { [Environment]::GetFolderPath('Desktop') }
  $i = 0
  foreach ($z in $zips) {
    $i++
    $id = Send-WazReport $z
    if ($id) {
      $script:LastReportId = $id
      Say "Laporan dihantar. Terima kasih! Nombor rujukan: $id" "Report sent. Thank you! Reference: $id" Green
    } else {
      $copy = Join-Path $desk ("Laporan-WAZIP-$stamp-$i.zip")
      Copy-Item -LiteralPath $z -Destination $copy -Force -ErrorAction SilentlyContinue
      Say "Tak dapat hantar (internet?). Laporan disimpan: $copy. Hantar fail ni melalui Telegram kepada @afwazan." `
          "Could not send (internet?). Report saved: $copy. Send this file on Telegram to @afwazan." Yellow
    }
    Remove-Item -LiteralPath $z -Force -ErrorAction SilentlyContinue
  }
}

# ---------------------------------------------------------- opt-in samples ---
# Malware files the clean-up moved to quarantine can be sent, only if the victim types Y, to report.afuit.dev,
# which keeps them in a password zip and checks them on VirusTotal (new ones are uploaded there).
# Only program-like files from this tool's quarantine: never archives, documents, pictures, or anything that came
# from Downloads/Desktop/Documents, never WhatsApp logins or registry items.
$SampleUrl = if ($env:WAZIP_TEST_SAMPLE_URL) { $env:WAZIP_TEST_SAMPLE_URL } else { 'https://report.afuit.dev/sample' }
$SampleExt = @('.exe', '.dll', '.sys', '.dat', '.tmp', '.vhd', '.vhdx', '.iso', '.img', '.scr', '.ocx', '.cpl')
$SampleNever = '(?i)\.(zip|rar|7z|gz|tar|cab|docx?|xlsx?|pptx?|pdf|rtf|txt|csv|odt|ods|jpe?g|png|gif|bmp|heic|mp4|mov|mp3|lnk|url|json|xml|html?|log)$'
$script:LastReportId = $null
function Test-SampleName([string]$orig) {
  if ($orig -match '(?i)\\(Downloads|Desktop|Documents|OneDrive[^\\]*|Pictures|Videos)\\') { return $false }
  # Browser data is never a sample: Firefox keeps WhatsApp Web in storage\default\https+++web.whatsapp.com, whose
  # '+' signs looked like a symbol-named hiding folder, so its .metadata-v2 file was sent (Nov 2026).
  if ($orig -match '(?i)\\User Data\\|\\Mozilla\\Firefox\\|\\IndexedDB\\|\\storage\\default\\|whatsapp\.com|\.indexeddb\.') { return $false }
  # Installer uninstall logs hold install paths, not code: an Inno Setup unins000.dat was sent (WAZ-JPV34, Nov 2026).
  if ((Split-Path $orig -Leaf) -match '(?i)^unins\d{3}\.(dat|msg)$') { return $false }
  $leaf = Split-Path $orig -Leaf
  if ($leaf -match $SampleNever) { return $false }
  $ext = [IO.Path]::GetExtension($leaf).ToLower()
  if ($SampleExt -contains $ext) { return $true }
  # No usable extension (e.g. "3#.8"): only inside a symbol, {GUID} or Temp\hs<hex> hiding folder, or the
  # antivirus killer itself (System32\drivers\1jlk5tbaaa, WAZ-7WGFZ, Nov 2026: quarantined but never sent).
  $dir = Split-Path $orig -Parent
  if ($dir -match '(?i)\\\{[0-9a-f-]{36}\}(\\|$)|\\Temp\\hs[0-9a-f]{4,}(\\|$)|\\Public\\Libraries\\|\\System32\\drivers$') { return $true }
  ($dir -replace '^.*\\', '') -match '([!@#$%^&()+,;=\[\]{}~`'']).*([!@#$%^&()+,;=\[\]{}~`'']).*([!@#$%^&()+,;=\[\]{}~`''])'
}
function Get-SampleFiles([string[]]$manifests) {
  $out = New-Object System.Collections.Generic.List[object]
  $seen = @{}
  foreach ($mf in $manifests | Select-Object -Unique) {
    if (-not $mf -or -not (Test-Path -LiteralPath $mf)) { continue }
    $items = @(try { Get-Content -Raw -LiteralPath $mf -ErrorAction Stop | ConvertFrom-Json | ForEach-Object { $_ } } catch { @() })
    foreach ($it in $items | Where-Object { $_.Kind -eq 'File' -and $_.Backup -and $_.Target }) {
      $bk = [string]$it.Backup; $tg = [string]$it.Target
      if (-not (Test-Path -LiteralPath $bk)) { continue }
      $pairs = @()
      if (Test-Path -LiteralPath $bk -PathType Container) {
        foreach ($c in @(Get-ChildItem -LiteralPath $bk -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object -First 200)) {
          $pairs += , @($c, ($tg + $c.FullName.Substring($bk.Length)))
        }
      } else { $pairs += , @((Get-Item -LiteralPath $bk -Force), $tg) }
      foreach ($pr in $pairs) {
        $fi = $pr[0]; $orig = [string]$pr[1]
        if ($fi.Length -le 0 -or $fi.Length -gt 50MB -or -not (Test-SampleName $orig)) { continue }
        $sha = try { (Get-FileHash -LiteralPath $fi.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { $null }
        if (-not $sha -or $seen[$sha]) { continue }
        $seen[$sha] = $true
        $out.Add([pscustomobject]@{ Path = $fi.FullName; Sha = $sha; Ext = [IO.Path]::GetExtension((Split-Path $orig -Leaf)).ToLower(); Size = $fi.Length })
        if ($out.Count -ge 10) { return $out }
      }
    }
  }
  $out
}
# Suspicious program files the tool did not remove: copied as they are (the original stays), at most 10,
# Defender-detected first, then warnings, then services installed near the antivirus killer; unsigned before signed.
function Get-SuspectFiles($skip) {
  $cand = New-Object System.Collections.Generic.List[object]
  foreach ($x in $script:Suspects) { $cand.Add($x) }
  # Antivirus killer still coming back: every program set to start by itself is a candidate (Microsoft-signed ones drop out below).
  if ($script:ActiveKiller) {
    foreach ($a in @(Get-AutoStarts)) { $p = Get-ImageFile $a.Cmd; if ($p -match '^[A-Za-z]:\\') { $cand.Add([pscustomobject]@{ Path = $p; Prio = 3; When = (Get-Date) }) } }
  }
  foreach ($f in $Findings | Where-Object { $_.Severity -eq 'WARN' }) {
    foreach ($v in @($f.Target, $(if ($f.Extra -is [hashtable]) { $f.Extra.Image; $f.Extra.Path }))) {
      if ($v -is [string] -and $v -match '^[A-Za-z]:\\') { $cand.Add([pscustomobject]@{ Path = $v; Prio = 1; When = (Get-Date) }) }
    }
  }
  $rows = New-Object System.Collections.Generic.List[object]
  $seenPath = @{}
  foreach ($c in $cand) {
    $p = [string]$c.Path; $k = $p.ToLower()
    if ($seenPath[$k]) { continue }
    $seenPath[$k] = $true
    if ($p.StartsWith($QuarantineRoot, [StringComparison]::OrdinalIgnoreCase)) { continue }
    if (-not (Test-Path -LiteralPath $p -PathType Leaf) -or -not (Test-SampleName $p)) { continue }
    $fi = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
    if (-not $fi -or $fi.Length -le 0 -or $fi.Length -gt 50MB) { continue }
    if (Test-MicrosoftSigned $p) { continue }
    $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue
    $rows.Add([pscustomobject]@{ Fi = $fi; Prio = $c.Prio; Signed = [int]($sig -and $sig.Status -eq 'Valid'); When = $c.When })
  }
  $out = New-Object System.Collections.Generic.List[object]
  foreach ($r in @($rows | Sort-Object Prio, Signed, @{ Expression = 'When'; Descending = $true })) {
    $sha = try { (Get-FileHash -LiteralPath $r.Fi.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { $null }
    if (-not $sha -or $skip[$sha]) { continue }
    $skip[$sha] = $true
    $out.Add([pscustomobject]@{ Path = $r.Fi.FullName; Sha = $sha; Ext = $r.Fi.Extension.ToLower(); Size = $r.Fi.Length; Suspect = $true })
    if ($out.Count -ge 10) { break }
  }
  $out
}
function Send-WazSample($s) {
  try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $h = @{ 'X-Sha256' = $s.Sha }
    if ($s.Ext -match '^\.[a-z0-9]{1,6}$') { $h['X-File-Ext'] = $s.Ext }
    if ($script:LastReportId) { $h['X-Report-Id'] = $script:LastReportId }
    if ($s.Suspect) { $h['X-Sample-Kind'] = 'suspect' }
    # Bytes, not -InFile: Windows PowerShell opens -InFile for writing too, so a read-only file failed with
    # "Access to the path is denied" (WAZ-BE9PD, Dec 2026: the quarantined svchostsr.exe).
    $body = [IO.File]::ReadAllBytes($s.Path)
    $r = Invoke-WebRequest -Uri $SampleUrl -Method Post -Body $body -Headers $h -ContentType 'application/octet-stream' -UseBasicParsing -TimeoutSec 300 -ErrorAction Stop
    $c = $r.Content
    if ($c -is [byte[]]) { $c = [Text.Encoding]::UTF8.GetString($c) }
    if ("$c" -match '"ok"\s*:\s*true') { return '' }
    return "server: $("$c".Substring(0, [Math]::Min(80, "$c".Length)))"
  } catch {
    # WAZ-2VMT9 (Nov 2026): the report went through but all 3 samples failed and the screen only said "internet?".
    $code = try { [int]$_.Exception.Response.StatusCode } catch { 0 }
    return "$(if ($code) { "HTTP $code, " })$($_.Exception.Message)"
  }
}
function Invoke-SampleOffer {
  $list = Join-Path $QuarantineRoot 'samples-pending.txt'
  # Safe Mode has no internet: the list stays for the next normal run, which also looks for suspects again.
  if ($SafeAuto) { return }
  $test = $env:WAZIP_TEST_SAMPLE_URL
  if ($env:WAZIP_NO_PROMPT -and -not $test) { return }
  $files = @(if (Test-Path -LiteralPath $list) { Get-SampleFiles @(Get-Content -LiteralPath $list -ErrorAction SilentlyContinue) })
  $skip = @{}; foreach ($f in $files) { $skip[$f.Sha] = $true }
  $sus = @(Get-SuspectFiles $skip)
  if (-not ($files.Count + $sus.Count)) { Remove-Item -LiteralPath $list -Force -ErrorAction SilentlyContinue; return }
  Show-Head 'SAMPEL VIRUS' 'MALWARE SAMPLES'
  Write-Host ''
  if ($files.Count) {
    Say "Tool ni dah kuarantin $($files.Count) fail virus. Hantar fail virus tu (BUKAN dokumen anda) untuk dianalisis? Ia disemak di VirusTotal supaya antivirus lain pun boleh kenal virus ni." `
        "This tool quarantined $($files.Count) malware file(s). Send those malware files (NOT your documents) for analysis? They are checked on VirusTotal so other antivirus programs learn to catch this malware too." White
  }
  if ($sus.Count) {
    Say "Ada juga $($sus.Count) fail program yang mencurigakan (BUKAN dokumen anda). Salinan je dihantar untuk disemak di VirusTotal; fail asal tak diusik." `
        "There are also $($sus.Count) suspicious program file(s) (NOT your documents). Only a copy is sent to be checked on VirusTotal; the original file is not touched." White
  }
  Say 'Cuma fail program dihantar. Dokumen, gambar, ZIP dan fail dalam Downloads/Desktop/Documents TIDAK dihantar.' `
      'Only program files are sent. Documents, pictures, ZIPs and files from Downloads/Desktop/Documents are NOT sent.' Gray
  try { $Host.UI.RawUI.FlushInputBuffer() } catch {}
  Write-Host '  Taip Y dan Enter untuk hantar, atau Enter je untuk tak hantar : ' -ForegroundColor Green -NoNewline
  if ($test) { $ans = if ($env:WAZIP_TEST_SAMPLE_ANSWER) { $env:WAZIP_TEST_SAMPLE_ANSWER } else { 'Y' }; Write-Host $ans } else { $ans = ([string](Read-Host)).Trim() }
  if ($ans -ne 'Y') {
    Remove-Item -LiteralPath $list -Force -ErrorAction SilentlyContinue
    Say 'OK, tiada sampel dihantar.' 'OK, no samples sent.' DarkGray; return
  }
  $bad = 0
  foreach ($f in @($files) + @($sus)) {
    $tag = $f.Sha.Substring(0, 12)
    $kind = if ($f.Suspect) { ' mencurigakan' } else { '' }
    $kindEn = if ($f.Suspect) { ' suspicious' } else { '' }
    $err = Send-WazSample $f
    if (-not $err) { Say "  OK  sampel$kind $tag ($($f.Ext), $($f.Size) bait)" "  OK $kindEn sample $tag ($($f.Ext), $($f.Size) bytes)" Green }
    else { if (-not $f.Suspect) { $bad++ }; Say "  GAGAL hantar sampel $tag ($($f.Size) bait): $err" "  FAILED to send sample $tag ($($f.Size) bytes): $err" Yellow }
  }
  if ($bad) { Say 'Sampel yang gagal akan ditanya lagi bila tool dijalankan semula.' 'Failed samples are offered again next time the tool runs.' DarkGray }
  else { Remove-Item -LiteralPath $list -Force -ErrorAction SilentlyContinue; Say 'Terima kasih! Sampel dihantar.' 'Thank you! Samples sent.' Green }
}
function Invoke-ReportOffer {
  Invoke-ReportOfferCore
  Invoke-SampleOffer
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
New-Item -ItemType Directory -Force -Path $QuarantineRoot | Out-Null

# Office or personal PC decides what to do with ManageEngine. Every scan asks; a -Fix run within
# two hours of the scan (the "type Y" step) reuses that answer instead of asking again.
# Defender and ran-program history only counts from the last clean-up, at most 30 days back.
$HistorySince = (Get-Date).AddDays(-30)
$lastFix = Join-Path $QuarantineRoot 'last-fix.txt'
if (Test-Path -LiteralPath $lastFix) {
  $t = [datetime]::MinValue
  if ([datetime]::TryParse((Get-Content -Raw -LiteralPath $lastFix).Trim(), [ref]$t) -and $t -gt $HistorySince) { $HistorySince = $t }
}
# AFU, Dec 2026: no more "office or own PC?" question. Answering office kept the attacker's ManageEngine and IP-guard
# (both are sold to companies), so the tool now removes them on every PC. Instead, the first screen says what will happen.
if (-not $Fix -and -not $SafeAuto -and -not $Restore) {
  Show-Head 'APA AKAN JADI' 'WHAT WILL HAPPEN'
  Write-Host ''
  Say '  1. Imbas PC ni (2-10 minit). Belum ada apa-apa diubah.' '  1. Scan this PC (2-10 minutes). Nothing is changed yet.' White
  Say '  2. Keputusan: BERSIH (hijau), AMARAN (kuning) atau BAHAYA (merah).' '  2. Result: CLEAN (green), WARNING (yellow) or DANGER (red).' White
  Say '  3. Kalau BAHAYA: taip Y. Virus dialih ke C:\WAZipQuarantine (ada backup, boleh pulih).' '  3. If DANGER: type Y. Malware is moved to C:\WAZipQuarantine (backed up, can be restored).' White
  Say '     ManageEngine, IP-guard, Ping32 dan UltraViewer turut dibuang, walaupun PC syarikat.' '     ManageEngine, IP-guard, Ping32 and UltraViewer are removed too, even on a company PC.' White
  Say '  4. Kadang-kadang PC restart sendiri ke Safe Mode. Taip PASSWORD Windows (bukan PIN), jangan sentuh apa-apa.' '  4. Sometimes the PC restarts into Safe Mode by itself. Type your Windows PASSWORD (not PIN), touch nothing else.' White
  Say '  5. Lepas siap: restart, imbas sekali lagi sampai BERSIH. Dari telefon: WhatsApp > Peranti dipaut > Log keluar semua.' '  5. When done: restart and scan again until CLEAN. From your phone: WhatsApp > Linked devices > Log out all.' White
}

Start-Transcript -Path (Join-Path $QuarantineRoot "scan-$stamp.log") | Out-Null
$LolDrivers = Get-LolDrivers
if (-not $LolDrivers) { Say '  (Senarai driver bahaya tak dapat dimuat, semakan driver LOLDrivers dilangkau.)' '  (Could not load the LOLDrivers list; that driver check is skipped.)' DarkGray }

Show-Head 'IMBASAN' 'SCAN'
Write-Host ''
Invoke-Step 1 'Program yang sedang berjalan' { Scan-Processes }
Invoke-Step 2 'Cakera maya (VHD, ISO)' { Scan-Vhd }
Invoke-Step 3 'Registry' { Scan-Registry }
Invoke-Step 4 'Driver & servis' { Scan-Services }
Invoke-Step 5 'Auto-jalan & pengecualian antivirus' { Scan-Persistence }
Invoke-Step 6 'Fail (2-10 minit)' { Scan-Files }
Invoke-Step 7 'Kawalan jauh & tetapan keselamatan' { Scan-ManageEngine }
Invoke-Step 8 'Browser' { Scan-Browsers }
Add-LinkedFindings
if ($env:WAZIP_TEST_TIMELINE) { [IO.File]::WriteAllText($env:WAZIP_TEST_TIMELINE, (Hide-Pii (Get-ReportTimeline))) }

# Hidden+System programs in a user folder are only a warning on a clean PC. On a PC with other malware they are the
# loader's copy: 7M72Y/SQ9VE (Nov 2026) kept 16 of them in a Downloads folder, and ManageEngine, the Temp driver and
# the Console\0 module all came back within minutes of each clean-up, twice. Quarantined, so -Restore brings them back.
$hsOther = @($Findings | Where-Object { $_.Severity -eq 'HIGH' -and -not $_.Extra.Tidy -and $_.Kind -ne 'WaSession' -and "$($_.Target)" -notmatch '(?i)\.(zip|rar|7z)$' -and "$($_.Target) $($_.Detail)" -notmatch 'ManageEngine' })
if ($hsOther.Count) {
  $Findings | Where-Object { $_.Kind -eq 'File' -and $_.Severity -eq 'WARN' -and "$($_.Detail)" -like 'Hidden+System program in a user folder*' } | ForEach-Object {
    $_.Severity = 'HIGH'
    $_.Detail = "Hidden+System program in a user folder on a PC with other malware ($($hsOther[0].Kind): $($hsOther[0].Target)). It can put the malware back after a clean-up."
  }
}
# What an earlier -Fix (last 30 days) found as malware but could not remove stays HIGH once the rest is gone
# (WAZ-CM3AU -> TCKWD, Dec 2026: two locked Hidden+System VSPMsg.dll hosts in ProgramData\EdgeUpdate dropped to WARN).
$failedBefore = @{}
Get-ChildItem -LiteralPath $QuarantineRoot -Recurse -Filter manifest.json -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-30) } | ForEach-Object {
  foreach ($m in @(try { Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json } catch { })) {
    if ($m.Kind -eq 'Failed' -and $m.Target) { $failedBefore["$($m.Target)".ToLower()] = $true }
  }
}
if ($failedBefore.Count) {
  $Findings | Where-Object { $_.Severity -eq 'WARN' -and $_.Kind -ne 'Info' -and $failedBefore["$($_.Target)".ToLower()] } | ForEach-Object {
    $_.Severity = 'HIGH'
    $_.Detail = "$($_.Detail) An earlier clean-up on this PC found it as malware but could not remove it (it was in use), so it is removed now."
  }
}

# ManageEngine: a personal PC should never have it, an office PC often does.
$me = $Findings | Where-Object { $_.Kind -eq 'Info' -and $_.Target -match 'ManageEngine' }
$meRemove = $false
# Victim reports (Nov 2026): three PCs with other malware kept ManageEngine because they were office or unknown PCs.
# Other malware on the same PC means this agent is almost certainly the attacker's. A WhatsApp zip or a saved
# WhatsApp Web login alone is not proof of infection, so those do not count.
$meOther = @($Findings | Where-Object { $_.Severity -eq 'HIGH' -and -not $_.Extra.Tidy -and $_.Kind -ne 'WaSession' -and "$($_.Target)" -notmatch '(?i)\.(zip|rar|7z)$' -and "$($_.Target) $($_.Detail)" -notmatch 'ManageEngine' })
$meInfected = $false
# Leftovers (the protected MEARW parts) of an agent an earlier clean-up here already removed as the attacker's: the
# main agent service is gone, so nothing says "company". R5T2B and 7F9EF (Nov 2026) kept them after Safe Mode.
# Not $meLeft: PowerShell names ignore case, and $MeLeft is the list of ManageEngine parts a clean-up could not
# remove. Overwriting it with $false crashed the clean-up and claimed ManageEngine was gone (WAZ-BRKSM, Nov 2026).
$meRemovedBefore = $false
# A deleted service can stay listed until restart, so the agent counts only while its program file is there.
if ($me -and -not (Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { "$($_.PathName)" -match '(?i)\\dcagentservice\.exe' -and (Test-Path -LiteralPath (Get-ImageFile $_.PathName) -PathType Leaf) })) {
  $meRemovedBefore = [bool](Get-ChildItem -LiteralPath $QuarantineRoot -Recurse -Filter manifest.json -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-30) -and (Select-String -LiteralPath $_.FullName -Pattern 'ManageEngine|AdventNet' -Quiet) })
}
if ($me) {
  $meInfected = -not $script:MeAttacker -and ($meOther.Count -gt 0 -or $script:MeNearBad -or $meRemovedBefore)
  # The hour match names the attacker's install itself, so it wins over a generic "other malware" line.
  if ($meInfected -and $script:MeNearBad) {
    $me | ForEach-Object { $_.Detail = "Remote-management agent installed within an hour of a program from a malware hiding place being installed as a service ($($script:MeNearBad)). Other malware found on this PC, so this ManageEngine is almost certainly the attacker's. This tool will force-remove it." }
  } elseif ($meInfected -and $meOther.Count) {
    $me | ForEach-Object { $_.Detail = "Remote-management agent on a PC where other malware was found ($($meOther.Count) item(s), for example $($meOther[0].Kind): $($meOther[0].Target)). Other malware found on this PC, so this ManageEngine is almost certainly the attacker's. This tool will force-remove it." }
  } elseif ($meInfected) {
    $me | ForEach-Object { $_.Detail = "Leftover of a ManageEngine agent that an earlier clean-up on this PC already removed as the attacker's (its main service is gone). This tool removes the rest." }
  }
  $meRemove = [bool]$RemoveManageEngine -or $Owner -ne 'Office' -or $script:MeAttacker -or $meInfected
  if ($meRemove) {
    $me.Severity = 'HIGH'
    Add-ManageEngineRemoval
    if ($RemoveManageEngine) { $Fix = $true }
  }
}
# Programs installed as services within an hour of the attacker's ManageEngine: part of the same attack until proven
# otherwise. Shown as a warning and offered as a sample (WAZ-4X583, Nov 2026: C:\dcy\Client\safety.exe two minutes
# after the agent, unknown anywhere online, and nothing looked at it).
if ($me -and $meRemove -and $script:MeTimes.Count) {
  $nearSeen = @{}
  foreach ($e in $script:SvcEvents) {
    $mt = @($script:MeTimes | Where-Object { [math]::Abs(($e.Time - $_).TotalMinutes) -le 60 } | Select-Object -First 1)
    if (-not $mt.Count) { continue }
    $p = Get-ImageFile $e.Img
    if (-not $p -or $nearSeen[$p.ToLower()] -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
    $nearSeen[$p.ToLower()] = $true
    # Anything already reported (the service itself, its file, its image) is left to that finding, so a HIGH
    # driver file is still quarantined (CI, Nov 2026: a warning here took the file's slot and blocked removal).
    if ($Findings | Where-Object { "$($_.Target)" -ieq $p -or "$($_.Target)" -ieq $e.Name -or ($_.Extra -is [hashtable] -and "$($_.Extra.Image)" -ieq $p) }) { continue }
    if ($p -match '(?i)\\System32\\drivers\\' -and $p -match '(?i)\.sys$') { continue }
    $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue
    if ($sig -and $sig.Status -eq 'Valid' -and [string]$sig.SignerCertificate.Subject -match '(?i)O="?(Microsoft Corporation|Zoho Corporation)') { continue }
    $min = [int][math]::Round(($e.Time - $mt[0]).TotalMinutes)
    $rel = if ($min -ge 0) { "$min minute(s) after" } else { "$(-$min) minute(s) before" }
    Add-Finding 'File' 'WARN' $p "Program installed as service $($e.Name) on $($e.Time.ToString('yyyy-MM-dd HH:mm')), $rel the attacker's ManageEngine. It may be part of the same attack; not removed, a copy can be sent for checking."
  }
}

# MyCERT MA-1491: the lures plant a ManageEngineCA root certificate so the attacker's server looks trusted.
# Removed with the agent, or when no agent is left to need it; kept for an office agent that stays.
if ($meRemove -or -not $me) {
  foreach ($c in Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -match 'CN=ManageEngineCA' }) {
    Add-Finding 'Cert' 'HIGH' "Cert:\LocalMachine\Root\$($c.Thumbprint)" "ManageEngineCA root certificate ($($c.Subject)). The ManageEngine lure plants it so the attacker's server looks trusted." @{ Thumb = $c.Thumbprint }
  }
}

if ($IpgHigh) { Add-IpGuardRemoval }

# Admin permission prompt (UAC) switched off. The VBS campaign and the MicroPoint ValleyRAT chain do this; IT staff
# and owners sometimes do too (129 opt-in reports, Nov 2026: 5 with UAC off, 2 with Winos). AFU: it is always turned
# back on. With any other sign (malware, a remote-control program, a Defender exclusion, ManageEngine) the PC counts
# as infected; on its own it is a setting to fix (Tidy), not proof of malware.
$uacPol = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
if ($uacPol -and ($uacPol.ConsentPromptBehaviorAdmin -eq 0 -or $uacPol.EnableLUA -eq 0)) {
  $uacSign = @($Findings | Where-Object { ($_.Severity -eq 'HIGH' -and -not $_.Extra.Tidy -and $_.Kind -ne 'WaSession') -or ($_.Kind -eq 'DefExcl' -and -not $_.Extra.Sweep) -or
    "$($_.Target)" -match '^Remote-control program:|ManageEngine' } | Select-Object -First 1)
  if ($uacSign.Count) {
    Add-Finding 'Info' 'HIGH' 'Admin permission prompt is switched off' "Switched off on a PC that also shows other signs of attack ($($uacSign[0].Target)). The WhatsApp VBS campaign and ValleyRAT switch it off before installing their programs. Typing Y turns it back on (restart afterwards)."
  } else {
    Add-Finding 'Info' 'HIGH' 'Admin permission prompt is switched off' 'Programs can install themselves without asking. Not a sign of malware by itself (IT staff sometimes switch it off), but this tool always turns it back on: type Y (restart afterwards).' @{ Tidy = $true }
  }
}

# Browser extension from a random-named folder: the attacker's when the PC shows other signs of attack.
$extRand = @($Findings | Where-Object { $_.Extra -is [hashtable] -and $_.Extra.RandExt })
if ($extRand.Count) {
  $extSign = @($Findings | Where-Object { $_.Severity -eq 'HIGH' -and -not $_.Extra.Tidy -and $_.Kind -ne 'WaSession' } | Select-Object -First 1)
  if ($extSign.Count) {
    foreach ($f in $extRand) {
      $f.Severity = 'HIGH'
      $f.Detail = "Browser extension loaded from a random-named folder on a PC with other signs of attack ($($extSign[0].Target)). Malware adds such extensions to read web pages and passwords; the folder is moved to quarantine."
    }
  }
}

# Firewall set to block everything going out. On a PC with malware now, or with the attacker's ManageEngine or
# IP-guard removed here in the last 30 days, the attacker set it: it stays after the clean-up otherwise
# (WAZ-JGJFE office PC, Dec 2026: all three profiles still blocked after Safe Mode removed ManageEngine and IP-guard).
$fwBlock = @($Findings | Where-Object { $_.Extra -is [hashtable] -and $_.Extra.FwProfile })
if ($fwBlock.Count) {
  $fwSign = @($Findings | Where-Object { $_.Severity -eq 'HIGH' -and -not $_.Extra.Tidy -and $_.Kind -ne 'WaSession' } | Select-Object -First 1)
  $fwPast = [bool](Get-ChildItem -LiteralPath $QuarantineRoot -Recurse -Filter manifest.json -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-30) -and (Select-String -LiteralPath $_.FullName -Pattern 'ManageEngine|AdventNet|Ocular' -Quiet) })
  if ($fwSign.Count -or $fwPast) {
    $why = if ($fwSign.Count) { "other signs of attack on this PC ($($fwSign[0].Target))" } else { 'the attacker''s ManageEngine or IP-guard was removed from this PC' }
    foreach ($f in $fwBlock) {
      $f.Severity = 'HIGH'
      # Malware already gone (only its history left): a setting to fix, not a sign the PC is still infected.
      if (-not $fwSign.Count) { $f.Extra.Tidy = $true }
      $f.Detail = "Set by the attacker: $why. Silver Fox blocks all outgoing connections so antivirus cannot update. Typing Y sets it back to the Windows default (allow)."
    }
  }
}

# A WhatsApp Web zip alone is tidied away, but it is not a sign of infection.
if ($Findings | Where-Object { $_.Severity -eq 'HIGH' -and -not $_.Extra.Tidy }) { Add-WhatsAppWebSessions }

if ($ReportPath) {
  @($Findings | Select-Object Kind, Severity, Target, Detail) | ConvertTo-Json -Depth 3 | Out-File -Encoding UTF8 $ReportPath
}

$high = @($Findings | Where-Object Severity -eq 'HIGH')
$infected = @($high | Where-Object { -not $_.Extra.Tidy })
$warn = @($Findings | Where-Object Severity -eq 'WARN')
# History from before the last clean-up: shown in grey, never a warning (nothing left to remove).
$oldRec = @($Findings | Where-Object Severity -eq 'OLD')
function Show-OldRecords {
  if (-not $oldRec.Count) { return }
  Write-Host ''
  Say '  Nota (tiada tindakan perlu):' '  Notes (nothing to do):' DarkGray
  foreach ($f in $oldRec) { Write-Host ("   - {0}{1}" -f $f.Target, $(if ($f.Extra.Note) { " ($($f.Extra.Note))" })) -ForegroundColor DarkGray }
}
Show-Head 'KEPUTUSAN' 'RESULT'
Write-Host ''
if (-not ($high.Count + $warn.Count)) {
  Write-Host '      ' -NoNewline; Show-Tag 'PC BERSIH' Black DarkGreen
  Show-OldRecords
  Write-Host ''
  if ($script:NotChecked.Count) {
    Say "Tiada tanda malware ZIP WhatsApp dijumpai, tapi $($script:NotChecked.Count) semakan tak dapat dibuat (lihat 'tak dapat semak' di atas). Restart PC dan jalankan tool ni sekali lagi." "No signs of the WhatsApp ZIP malware found, but $($script:NotChecked.Count) check(s) could not run (see 'could not check' above). Restart the PC and run this tool again." Yellow
  } else { Say 'BERSIH: tiada tanda malware ZIP WhatsApp dijumpai.' 'CLEAN: no signs of the WhatsApp ZIP malware found.' Green }
  Stop-Transcript | Out-Null; Invoke-ReportOffer; exit 0
}
foreach ($f in $Findings | Where-Object Severity -ne 'OLD') {
  if ($f.Severity -eq 'HIGH') { $c = 'Red'; $fg = 'White'; $bg = 'DarkRed'; $t = 'BAHAYA' } else { $c = 'Yellow'; $fg = 'Black'; $bg = 'DarkYellow'; $t = 'AMARAN' }
  Write-Host '  ' -NoNewline
  Write-Host " $t " -ForegroundColor $fg -BackgroundColor $bg -NoNewline
  Write-Host (" {0}: {1}" -f $f.Kind, $f.Target) -ForegroundColor $c
  $h = if ($f.Severity -eq 'HIGH') { Get-HighHelp $f } elseif ($f.Severity -eq 'WARN') { Get-WarnHelp $f }
  if ($h) {
    Write-Host ("        Maksud: {0}" -f $h[1]) -ForegroundColor White
    Write-Host ("        Buat:   {0}" -f $h[2]) -ForegroundColor Cyan
  }
  Write-Host ("        {0}" -f $f.Detail) -ForegroundColor DarkGray
}
Write-Host ''
Write-Host '      ' -NoNewline
if ($high.Count) { Show-Tag "$($high.Count) BAHAYA, $($warn.Count) AMARAN" White DarkRed } else { Show-Tag "$($warn.Count) AMARAN" Black DarkYellow }
Say "      Jumpa: $($high.Count) bahaya, $($warn.Count) amaran." "      Found: $($high.Count) high, $($warn.Count) warnings." White
Show-OldRecords
Show-Head 'LANGKAH SETERUSNYA' 'NEXT STEPS'
Write-Host ''

# Infection that comes back (6S85A victim, Nov 2026: the loader re-dropped its drivers after each online clean-up).
# Loader-type finds this run: a malware process, an antivirus-killer service, or a Run value at a Hidden+System file.
$skipRe = '(?i)ManageEngine|IP-guard|UltraViewer|Ping32'
$loaderHits = @($high | Where-Object { "$($_.Detail)" -notmatch $skipRe -and (
  $_.Kind -eq 'Process' -or
  ($_.Kind -eq 'Service' -and "$($_.Detail)" -match '(?i)antivirus killer|data file|Temp folder|hiding place') -or
  ($_.Kind -eq 'RegValue' -and "$($_.Detail)" -match 'Hidden\+System') ) })
$script:Recur = $null
if ($Fix -and -not $SafeAuto -and $loaderHits.Count) {
  $liveProc = @($loaderHits | Where-Object { $_.Kind -eq 'Process' })
  $avKill = @($high | Where-Object { $_.Kind -eq 'Service' -and ("$($_.Target)" -match '(?i)^(BOOTREPAIR|ardrv|PEx\d+)$' -or "$($_.Detail)" -match '(?i)antivirus killer') })
  # An earlier clean-up by this tool that already removed the same kind of thing.
  $prior = $false
  foreach ($d in @(Get-ChildItem -LiteralPath $QuarantineRoot -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne $stamp })) {
    $pm = Join-Path $d.FullName 'manifest.json'
    if (-not (Test-Path -LiteralPath $pm)) { continue }
    $old = @(try { Get-Content -Raw -LiteralPath $pm -ErrorAction Stop | ConvertFrom-Json | ForEach-Object { $_ } } catch { @() })
    if ($old | Where-Object { $_.Kind -eq 'Process' -or ($_.Kind -eq 'Reg' -and "$($_.Target)" -match '(?i)\\Services\\|\\CurrentVersion\\Run') }) { $prior = $true; break }
  }
  if ($prior) { $script:Recur = 'came back after an earlier clean-up' }
  elseif ($liveProc.Count -and $avKill.Count) { $script:Recur = 'loader running with an antivirus killer' }
}
if ($Fix -and -not $SafeAuto -and -not $script:Recur -and $script:KillerWaves) { $script:Recur = 'antivirus killer installed again and again' }
if ($Fix -and $high.Count) {
  $qdir = Join-Path $QuarantineRoot $stamp
  $mf = @(Invoke-Fix $qdir)[-1]
  # A victim read the old one-line message as missing: it showed up pushed to the right edge of the window (Nov 2026).
  # Short lines that start at the left edge, with a coloured tag, stay readable at any window width.
  $script:MidLine = $false
  Write-Host ''
  Write-Host ''
  Write-Host ' KUARANTIN SIAP / QUARANTINE DONE ' -ForegroundColor Black -BackgroundColor DarkGreen
  Write-Host 'Salinan & senarai (manifest) disimpan di:' -ForegroundColor Green
  Write-Host '  (Backups & manifest saved in:)' -ForegroundColor DarkGray
  Write-Host "$mf" -ForegroundColor Green
  Write-Host ''
  Say 'Seterusnya: RESTART PC, kemudian imbas sekali lagi.' 'Next: RESTART the PC, then scan again.' Cyan
} elseif ($high.Count) {
  Say 'Untuk buang semua yang BAHAYA di atas, taip Y bila ditanya kat bawah (atau jalankan semula dengan -Fix / 2-CLEAN-BERSIH.bat).' 'To remove everything marked BAHAYA (high), type Y when asked below (or run again with -Fix / 2-CLEAN-BERSIH.bat).' Cyan
  # Users press Enter without Y, then type y at the PowerShell prompt (error). Show the command that still works.
  if ($PSCommandPath) { Say "Terlepas soalan Y? Paste arahan ni dan Enter: powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Fix" "Missed the Y question? Paste this and press Enter: powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Fix" Cyan }
} else {
  Say 'Cuma ada amaran, tiada apa yang tool ni akan buang. Baca amaran di atas.' 'Warnings only; nothing for this tool to remove. Read the warnings above.' Cyan
}
# Defender removing a trojan does not mean the PC is clean: the program that loaded it may still be there.
if (-not $infected.Count -and ($Findings | Where-Object { $_.Kind -eq 'Info' -and $_.Severity -eq 'WARN' -and $_.Target -match '^Defender detected: (Trojan|Backdoor|Behavior|Exploit|HackTool|Ransom)' })) {
  Write-Host ''
  Say 'AWAS: Windows Defender jumpa trojan di PC ni (lihat "Defender detected" di atas). Defender cuma buang fail tu; program yang muatkan dia mungkin masih ada. Tukar kata laluan bank & emel guna telefon, log keluar WhatsApp Web (Peranti dipaut > Log keluar semua), dan hantar screenshot folder dalam amaran tu kepada orang yang bantu anda. Paling selamat: backup data dan format PC.' `
      'WARNING: Windows Defender found a trojan on this PC (see "Defender detected" above). Defender only removed that file; the program that loaded it may still be there. Change bank and email passwords from your phone, log out WhatsApp Web (Linked devices > Log out all), and send a screenshot of the folder in that warning to whoever is helping you. Safest: back up data and reinstall Windows.' Red
}
# IP-guard Safe Mode pass: if it kept anything, switched a service back on, or was running at all, it fought back.
# One more automatic Safe Mode round (its services are off now), then the recovery screen (BUANG.bat).
$IpgRoundFile = Join-Path $QuarantineRoot 'ipguard-safe-round.txt'
if ($Fix -and ($SafeAuto -or $env:WAZIP_TEST_IPG_SAFE)) {
  if ($IpgParts -and $IpgHigh -and -not $IpgNoAuto -and -not $IpgPending) {
    $rev = @($IpgParts.Services | Where-Object { $IpgNetLeft -notcontains $_.Name } | Where-Object { $pr = Get-ItemProperty -LiteralPath $_.RegPath -ErrorAction SilentlyContinue; $pr -and $pr.Start -ne 4 } | ForEach-Object { $_.Name })
    $ipgLeftAll = @(@($IpgFail) + $rev | Select-Object -Unique)
    if ($ipgLeftAll.Count -or $IpgWasRunning) {
      $round = 1
      try { $round = [int](Get-Content -LiteralPath $IpgRoundFile -ErrorAction Stop | Select-Object -First 1) } catch {}
      if ($round -lt 2) {
        Set-Content -LiteralPath $IpgRoundFile -Value 2
        $IpgAgain = $true
        Say 'IP-guard masih melawan dalam Safe Mode. Servis dia dah dimatikan, jadi PC akan masuk Safe Mode SEKALI LAGI untuk habiskan kerja. Taip PASSWORD Windows sekali lagi bila diminta, dan jangan sentuh apa-apa.' `
            'IP-guard still fought back in Safe Mode. Its services are off now, so the PC goes into Safe Mode ONE MORE TIME to finish. Type your Windows PASSWORD again when asked and do not touch anything.' Yellow
      } elseif ($ipgLeftAll.Count) {
        $IpgBlocked = $true
        Say "IP-guard masih tak habis selepas 2 kali Safe Mode: $($ipgLeftAll -join ', ')." "IP-guard is still not fully removed after 2 Safe Mode rounds: $($ipgLeftAll -join ', ')." Red
      } else { Remove-Item -LiteralPath $IpgRoundFile -ErrorAction SilentlyContinue }
    } else { Remove-Item -LiteralPath $IpgRoundFile -ErrorAction SilentlyContinue }
  } elseif (-not $IpgHigh) { Remove-Item -LiteralPath $IpgRoundFile -ErrorAction SilentlyContinue }
}
# Self-protected leftovers (ManageEngine MEARWService) block even Safe Mode. Write BUANG.bat for the
# Windows recovery Command Prompt: there the infected Windows is not running, so nothing can block it.
# It backs up and disables the blocked services in the offline registry and moves the blocked folders.
$winreBat = $null
# IP-guard waiting for Safe Mode: offline its services and files too (network filters only once netcfg unbound them).
$ipgSvcOff = @(); $ipgFileOff = @()
if ($Fix -and ($IpgPending -or $IpgBlocked)) {
  $netLeft = @($IpgNetSvc.Keys | Where-Object { Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$_" })
  $ipgSvcOff = @($IpgParts.Services | ForEach-Object { $_.Name } | Where-Object { $netLeft -notcontains $_ -and (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$_") })
  $skip = @($netLeft | ForEach-Object { $IpgNetSvc[$_] -split ' ' })
  $ipgFileOff = @($IpgParts.Files | Where-Object { $skip -notcontains (Split-Path $_ -Leaf) -and (Test-Path -LiteralPath $_) })
}
if ($Fix -and ($script:SvcLeft -or $script:MeLeft -or $ipgSvcOff -or $ipgFileOff)) {
  try {
    $b = New-Object System.Collections.Generic.List[string]
    foreach ($l in '@echo off', 'set D=%~d0', 'set CS=',
      'if not exist "%D%\Windows\System32\config\SYSTEM" (echo Windows tak dijumpai di %D% & pause & exit /b)',
      'reg load HKLM\WAZOFF "%D%\Windows\System32\config\SYSTEM" || (echo GAGAL buka registry Windows. & pause & exit /b)',
      'for /f "tokens=3" %%a in (''reg query HKLM\WAZOFF\Select /v Current'') do set /a CS=%%a',
      'if not defined CS set CS=1',
      'set S=HKLM\WAZOFF\ControlSet00%CS%\Services') { $b.Add($l) }
    foreach ($n in @($script:SvcLeft) + $ipgSvcOff | Select-Object -Unique) { $b.Add("call :off `"$n`"") }
    if ($script:MeLeft) {
      # Every ManageEngine service and driver, including the self-protection driver whatever its name.
      foreach ($w in 'ManageEngine', 'UEMS', 'AdventNet', 'DesktopCentral', 'Zoho') { $b.Add("for /f `"tokens=5 delims=\`" %%a in ('reg query %S% /s /f $w /d ^| find `"HKEY_`"') do call :off `"%%a`"") }
      foreach ($w in 'MEARW', 'MEEDR', 'DCFA', 'uesAgent') { $b.Add("for /f `"tokens=5 delims=\`" %%a in ('reg query %S% /f $w /k ^| find `"HKEY_`"') do call :off `"%%a`"") }
    }
    $b.Add('reg unload HKLM\WAZOFF'); $b.Add('mkdir "%D%\WAZipQuarantine\winre" 2>nul')
    $k = 0
    foreach ($t in @($script:FileLeft) + $ipgFileOff | Where-Object { $_ -match '^[A-Za-z]:\\' -and $_.Substring(0, 2) -ieq $env:SystemDrive } | Select-Object -Unique) {
      $k++; $rel = $t.Substring(2) -replace '%', '%%'
      $b.Add("move `"%D%$rel`" `"%D%\WAZipQuarantine\winre\$k-$((Split-Path $t -Leaf) -replace '%', '%%')`" && echo Dialih: $rel")
    }
    if ($script:MeLeft) {
      $b.Add('if exist "%D%\Program Files (x86)\ManageEngine" move "%D%\Program Files (x86)\ManageEngine" "%D%\WAZipQuarantine\winre\ManageEngine-x86" && echo Dialih: Program Files (x86)\ManageEngine')
      $b.Add('if exist "%D%\Program Files\ManageEngine" move "%D%\Program Files\ManageEngine" "%D%\WAZipQuarantine\winre\ManageEngine-x64" && echo Dialih: Program Files\ManageEngine')
      $b.Add('reg load HKLM\WAZSW "%D%\Windows\System32\config\SOFTWARE" >nul && (call :delsw AdventNet & call :delsw ManageEngine & call :delsw WOW6432Node\AdventNet & call :delsw WOW6432Node\ManageEngine & reg unload HKLM\WAZSW)')
    }
    foreach ($l in 'echo.', 'echo SIAP. Taip exit, pilih Continue, kemudian jalankan tool ni sekali lagi dalam Windows dan taip Y.', 'pause', 'exit /b',
      ':off', 'reg export "%S%\%~1" "%D%\WAZipQuarantine\winre\svc-%~1.reg" /y >nul 2>&1',
      'reg add "%S%\%~1" /v Start /t REG_DWORD /d 4 /f >nul && echo Dimatikan: %~1', 'exit /b',
      ':delsw', 'reg query "HKLM\WAZSW\%~1" >nul 2>&1 || exit /b', 'set "N=%~1"', 'set "N=%N:\=-%"',
      'reg export "HKLM\WAZSW\%~1" "%D%\WAZipQuarantine\winre\sw-%N%.reg" /y >nul 2>&1',
      'reg delete "HKLM\WAZSW\%~1" /f >nul && echo Dibuang: %~1', 'exit /b') { $b.Add($l) }
    $winreBat = Join-Path $QuarantineRoot 'BUANG.bat'
    New-Item -ItemType Directory -Force -Path (Join-Path $QuarantineRoot 'winre') | Out-Null
    Set-Content -LiteralPath $winreBat -Encoding ASCII -Value $b -ErrorAction Stop
  } catch { $winreBat = $null; Say "  GAGAL tulis BUANG.bat: $($_.Exception.Message)" "  FAILED to write BUANG.bat: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" Red }
}
$recPath = 'Settings > System > Recovery > Advanced startup > Restart now > Troubleshoot > Advanced options'
if ($winreBat) {
  $safeMs = "Buang dari skrin pemulihan (Windows tak boleh halang di situ): $recPath > Command Prompt (kalau diminta, pilih akaun dan masukkan password PC atau BitLocker key). Taip $winreBat dan Enter (kalau tak jumpa, tukar huruf C: kepada D:). Lepas siap, taip exit, pilih Continue."
  $safeEn = "Remove it from the recovery screen (Windows cannot block it there): $recPath > Command Prompt (if asked, pick your account and enter the PC password or BitLocker key). Type $winreBat and press Enter (if not found, change C: to D:). When done, type exit and choose Continue."
} else {
  $safeMs = "Masuk Safe Mode dengan internet ($recPath > Startup Settings > Restart > tekan 5). Tekan Windows+R, taip cmd, tekan Ctrl+Shift+Enter, taip powershell dan Enter, kemudian paste arahan tool ni macam biasa."
  $safeEn = "Start in Safe Mode with Networking ($recPath > Startup Settings > Restart > press 5). Press Windows+R, type cmd, press Ctrl+Shift+Enter, type powershell and press Enter, then paste this tool's command as usual."
}
if ($infected.Count) {
  Write-Host ''
  Say 'PENTING: dari telefon/PC lain, tukar kata laluan bank & emel, dan log keluar WhatsApp Web (Peranti dipaut > Log keluar semua).' `
      'IMPORTANT: from another device, change bank/email passwords and log out WhatsApp Web (Linked devices > Log out all).' Yellow
  if ($Findings | Where-Object { $_.Kind -eq 'WaSession' }) {
    if ($Fix) { Say 'WhatsApp Web dah dilog keluar dari browser kat PC ni. Hacker masih boleh guna salinan yang dia curi sampai anda log keluar dari phone: WhatsApp > Peranti dipaut > log keluar semua.' `
                    'WhatsApp Web is logged out of the browsers on this PC. The attacker''s stolen copy works until you log out from your phone: WhatsApp > Linked devices > log out all.' Yellow }
    else { Say 'Bila taip Y, browser akan tertutup sendiri dan WhatsApp Web kat PC ni akan log keluar.' 'When you type Y, browsers close and WhatsApp Web on this PC is logged out.' Yellow }
  }
  if ($script:DefExclLeft) {
    Say "Windows tak bagi tool buang pengecualian antivirus ni: $($script:DefExclLeft -join ', '). Buang sendiri: Windows Security > Virus & threat protection > Manage settings > Exclusions > Add or remove exclusions > tekan setiap satu > Remove. Lepas tu restart dan jalankan tool ni semula." `
        "Windows would not let the tool remove these antivirus exclusions: $($script:DefExclLeft -join ', '). Remove them yourself: Windows Security > Virus & threat protection > Manage settings > Exclusions > Add or remove exclusions > click each one > Remove. Then restart and run this tool again." Red
  }
  # Only real exclusions: a plain 'Defender detected' finding means Defender did see it (WAZ-CD9VY, Nov 2026).
  $exclF = @($Findings | Where-Object { ($_.Kind -eq 'DefExcl' -and -not $_.Extra.Sweep) -or $_.Detail -match 'told to ignore' -or $_.Target -match '^Defender exclusion added' })
  # Exclusions made by a Windows/Office crack are not the malware's doing (WAZ-EZJDZ, Nov 2026: only KMSAuto ones).
  if ($exclF.Count -and -not @($exclF | Where-Object { "$($_.Target)" -notmatch $CrackRx }).Count) {
    Say 'Pengecualian antivirus ni dibuat oleh alat crack Windows/Office (contoh KMSAuto), bukan malware ZIP WhatsApp. Alat crack selalu bawa virus, jadi lebih selamat buang pengecualian tu dan guna Windows/Office yang sah.' `
        'These antivirus exclusions were made by a Windows/Office crack tool (for example KMSAuto), not by the WhatsApp ZIP malware. Cracks often carry malware, so it is safer to remove the exclusions and use genuine Windows/Office.' Yellow
  } elseif ($exclF.Count) {
    Say 'Malware ni suruh Windows Defender abaikan dia, sebab tu scan antivirus nampak bersih. Lepas bersihkan dan restart, buat Full scan Windows Defender sekali lagi.' `
        'This malware told Windows Defender to ignore it, which is why antivirus scans looked clean. After cleaning and restarting, run a Windows Defender full scan again.' Yellow
  }
  # ManageEngine services get their own message below; show the recovery steps only once.
  $svcOnly = @($script:SvcLeft | Where-Object { $script:MeLeft -notcontains $_ })
  if ($svcOnly) {
    Say "Windows tak bagi buang servis ni: $($svcOnly -join ', '). $safeMs Kemudian jalankan tool ni sekali lagi dan taip Y." `
        "Windows would not let the tool remove these services: $($svcOnly -join ', '). $safeEn Then run this tool again and type Y." Red
  } elseif ($script:NeedRestart -and -not $script:SvcLeft) {
    Say 'Servis jahat dah dibuang, tapi masih nampak sampai PC di-restart. RESTART dulu sebelum imbas semula.' 'Bad services are removed but stay listed until the PC restarts. RESTART before scanning again.' Yellow
  }
  if ($Findings | Where-Object { $_.Kind -eq 'Service' -and $_.Severity -eq 'HIGH' -and $_.Detail -ne 'ManageEngine service' -and $_.Detail -ne 'IP-guard service' -and $_.Detail -notmatch '^(Ping32|UltraViewer)' }) {
    Say 'Driver pembunuh antivirus dijumpai. Paling selamat: backup data & pasang semula Windows.' `
        'An antivirus-killer driver was found. Safest option: back up data and reinstall Windows.' Yellow
  }
}
if ($me -and $meRemove -and $Fix -and $script:MeLeft) {
  Say "ManageEngine BELUM habis dibuang. Windows halang: $($script:MeLeft -join ', '). $safeMs Kemudian jalankan tool ni sekali lagi dan taip Y. Paling selamat: backup data & pasang semula Windows, dan tukar semua password guna phone." `
      "ManageEngine is NOT fully removed. Windows blocked: $($script:MeLeft -join ', '). $safeEn Then run this tool again and type Y. Safest option: back up data and reinstall Windows, and change every password from your phone." Red
} elseif ($me -and $meRemove -and $Fix) {
  Say 'ManageEngine dah dibuang. Program ni bagi hacker control penuh PC ni, jadi paling selamat: backup data & pasang semula Windows, dan tukar semua password guna phone.' `
      'ManageEngine removed. It gave the attacker full control of this PC, so the safest option is to back up data and reinstall Windows, and change every password from your phone.' Yellow
} elseif ($me -and $meInfected) {
  Say 'PC ni ada program jahat lain, jadi ManageEngine ni hampir pasti hacker yang pasang. Taip Y bila ditanya untuk buang dia.' 'This PC has other malware, so this ManageEngine was almost certainly installed by the attacker. Type Y when asked to remove it.' Yellow
} elseif ($me -and $meRemove) {
  Say 'ManageEngine dijumpai. Penggodam guna dia untuk kawal PC dari jauh. Taip Y bila ditanya untuk buang dia (kalau IT syarikat yang pasang, mereka boleh pasang semula).' 'ManageEngine found. Attackers use it to control the PC remotely. Type Y when asked to remove it (if your company IT installed it, they can install it again).' Yellow
} elseif ($me -and $Owner -eq 'Office') {
  if ($script:MeOrigin -and ($script:MeOrigin.Installed -or $script:MeOrigin.Server)) {
    $mo = $script:MeOrigin
    $w = if ($mo.Installed) { "dipasang $($mo.Installed.ToString('dd/MM/yyyy h:mm tt'))" } else { '' }
    Say "ManageEngine ni $w$(if ($mo.Server) { ", server $($mo.Server)" }). Bagi maklumat ni kat IT office." "This ManageEngine: $(if ($mo.Installed) { "installed $($mo.Installed.ToString('yyyy-MM-dd HH:mm'))" })$(if ($mo.Server) { ", server $($mo.Server)" }). Give this to office IT." Yellow
  }
  Say 'PC office: ManageEngine biasanya IT syarikat yang pasang. Tunjuk skrin ni kat IT office dan tanya betul ke dia yang pasang. Kalau IT kata bukan, jalankan tool ni semula dan jawab 2 (sendiri).' `
      'Office PC: company IT usually installs ManageEngine. Show this screen to your IT team and ask if they installed it. If they did not, run this tool again and answer 2 (personal).' Yellow
} elseif ($me) {
  $mo = $script:MeOrigin
  if ($mo -and $mo.Installed -and $mo.Days -le 7) {
    Say "AWAS: ManageEngine ni baru dipasang $($mo.Installed.ToString('dd/MM/yyyy h:mm tt')) ($($mo.Days) hari lepas). Kalau bukan IT office yang pasang masa tu, ini penggodam: jalankan tool ni semula, jawab 2 (sendiri) dan taip Y." `
        "WARNING: this ManageEngine was installed $($mo.Installed.ToString('yyyy-MM-dd HH:mm')) ($($mo.Days) days ago). If office IT did not install it then, it is the attacker: run this tool again, answer 2 (personal) and type Y." Red
  }
  if ($mo -and $mo.Server) { Say "Server ManageEngine ni: $($mo.Server). Tanya IT office kalau itu server mereka." "This ManageEngine's server: $($mo.Server). Ask office IT whether that is their server." Yellow }
  Say 'ManageEngine dijumpai. Kalau PC sendiri, jalankan tool ni semula dan jawab 2 (sendiri), tool akan buang dia. Atau buang sendiri: (1) pasang Bulk Crap Uninstaller (percuma, bcuninstaller.com), cari ManageEngine, klik kanan > Uninstall manually (uninstall biasa minta PIN hacker); (2) buka services.msc, set semua servis ManageEngine ke Disabled; (3) buka Task Scheduler, padam task ManageEngine; (4) restart dan imbas semula. Paling selamat: backup data & pasang semula Windows.' `
      'ManageEngine found. If this is your own PC, run this tool again and answer 2 (personal); it will remove it. Or remove it yourself: (1) install Bulk Crap Uninstaller (free, bcuninstaller.com), find ManageEngine, right-click > Uninstall manually (normal uninstall asks for the attacker''s PIN); (2) open services.msc and set every ManageEngine service to Disabled; (3) open Task Scheduler and delete ManageEngine tasks; (4) restart and scan again. Safest: back up data and reinstall Windows.' Yellow
}
if ($Findings | Where-Object { $_.Target -match '^IP-guard' -and $_.Severity -eq 'HIGH' }) {
  if ($IpgNoAuto) {
    Say 'IP-guard (program pengintip) dijumpai. Dia rakam skrin, apa yang ditaip, emel dan internet, dan salah satu driver dia melekat pada peranti PC, jadi tool ni TAK buang dia sendiri. Cabut internet PC ni sekarang, backup dokumen (pastikan boleh dibuka di PC lain dulu), kemudian pasang semula Windows atau minta orang IT buang dia.' `
        'IP-guard (a spy program) was found. It records the screen, typing, email and internet traffic, and one of its drivers is attached to a device, so this tool does NOT remove it by itself. Disconnect this PC from the internet now, back up your documents (check they open on another PC first), then reinstall Windows or ask an IT person to remove it.' Red
  } elseif ($SafeAuto -or $env:WAZIP_TEST_IPG_SAFE) {
    if ($Fix -and -not ($IpgAgain -or $IpgBlocked)) {
      Say 'IP-guard (program pengintip) dah dibuang. Lepas PC buka semula, buka 3 atau 4 dokumen lama (Word, Excel, PDF) untuk pastikan isinya normal. Kalau isinya bercelaru, jalankan 3-RESTORE-PULIH.bat dengan manifest di atas dan hubungi orang IT.' `
          'IP-guard (spy program) removed. When the PC is back, open 3 or 4 old documents (Word, Excel, PDF) to check they read fine. If they look scrambled, run 3-RESTORE-PULIH.bat with the manifest above and contact an IT person.' Yellow
      if ($IpgNetLeft) { Say "Penapis rangkaian IP-guard masih ada: $($IpgNetLeft -join ', '). Jalankan tool ni sekali lagi dalam Windows biasa dan taip Y." "IP-guard network filter still installed: $($IpgNetLeft -join ', '). Run this tool again in normal Windows and type Y." Yellow }
    }
  } elseif ($Fix) {
    Say 'Server IP-guard dah disekat. Dia melawan bila Windows hidup, jadi tool akan restart PC ke Safe Mode sendiri dan buang dia di situ. Log masuk guna PASSWORD akaun Windows (bukan PIN).' `
        'The IP-guard server is blocked. It fights back while Windows runs, so the tool restarts the PC into Safe Mode by itself and removes it there. Sign in with your Windows account PASSWORD (not PIN).' Yellow
  } else {
    Say 'IP-guard (program pengintip) dijumpai. Dia rakam skrin, apa yang ditaip, emel dan internet. Taip Y: tool sekat server dia, kemudian restart ke Safe Mode sendiri dan buang dia. Pastikan anda ingat PASSWORD akaun Windows (bukan PIN).' `
        'IP-guard (a spy program) was found. It records the screen, typing, email and internet traffic. Type Y: the tool blocks its server, then restarts into Safe Mode by itself and removes it. Make sure you know your Windows account PASSWORD (not PIN).' Red
  }
}
# Changing the boot settings (safeboot) makes BitLocker ask for the 48-digit recovery key on the next start, and most
# victims do not have it (Nov 2026). Pause BitLocker for the next two restarts (into Safe Mode and back); it turns
# itself back on after that. No BitLocker, or a PC where it is off: nothing to do.
function Suspend-BitLockerForReboot {
  try {
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    if ($v.ProtectionStatus -ne 'On') { return }
    Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 2 -ErrorAction Stop | Out-Null
    Say '  OK  BitLocker direhatkan untuk 2 kali restart (dia hidup balik sendiri).' '  OK  BitLocker paused for the next 2 restarts (it turns itself back on).' Green
  } catch {
    & manage-bde.exe -protectors -disable $env:SystemDrive -RebootCount 2 2>&1 | Out-Null
  }
}

# A Windows update waiting for a restart cannot install in Safe Mode: Windows shows a black "Something didn't go as
# planned. Undoing changes" screen for a long time (AFU, Nov 2026). Let the update finish with a normal restart first.
function Test-UpdatePending {
  if ($env:WAZIP_TEST_SAFEAUTO_DRY) { return [bool]$env:WAZIP_TEST_UPDATEPENDING }
  $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
          'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending',
          'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
  foreach ($k in $keys) { if (Test-Path -LiteralPath $k) { return $true } }
  return (Test-Path -LiteralPath (Join-Path $env:windir 'WinSxS\pending.xml'))
}

# A pending update blocks Safe Mode. Users were told to "Update and restart" and ran the tool six more times over three
# hours without restarting (WAZ-WXZB4..87HWG, Nov 2026). Offer to restart for them: Windows' own "Restart now" (it
# installs the update), and the tool runs again by itself after the restart. If the update is still waiting after
# that restart, open the Windows Update page instead of restarting in a loop.
function Invoke-UpdateRestart {
  $mark = Join-Path $QuarantineRoot 'update-restart.txt'
  $dry = $env:WAZIP_TEST_SAFEAUTO_DRY
  if (Test-Path -LiteralPath $mark) {
    Remove-Item -LiteralPath $mark -Force -ErrorAction SilentlyContinue
    if ($dry) { Add-Content -LiteralPath $dry -Value "update-still-pending $stamp" }
    Say 'Update Windows masih belum siap walaupun PC dah restart. Halaman Windows Update akan dibuka: tekan "Restart now" (atau "Install now" dulu kalau ada), tunggu PC masuk Windows biasa, kemudian jalankan tool ni sekali lagi dan taip Y.' `
        'The Windows update is still waiting even after the restart. The Windows Update page will open: click "Restart now" (or "Install now" first if shown), wait for normal Windows, then run this tool again and type Y.' Yellow
    if (-not $dry) { Start-Process 'ms-settings:windowsupdate' -ErrorAction SilentlyContinue }
    return
  }
  $ans = if ($dry -and $env:WAZIP_TEST_UPDRESTART) { $env:WAZIP_TEST_UPDRESTART } elseif ($env:WAZIP_NO_PROMPT) { '' } else {
    [string](Read-Host 'Taip R dan Enter untuk restart sekarang (tool jalan sendiri lepas restart) (Type R and Enter to restart now; the tool runs again by itself)')
  }
  if ("$ans".Trim() -ne 'R') {
    Say 'INGAT: Safe Mode TIDAK dimulakan. Buat Start > Power > Update and restart dulu, kemudian jalankan tool ni sekali lagi dan taip Y.' `
        'REMEMBER: Safe Mode was NOT started. Do Start > Power > Update and restart first, then run this tool again and type Y.' Yellow
    return
  }
  $copy = Join-Path $QuarantineRoot 'wa-zip-cleaner.ps1'
  $cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$copy`" -Fix"
  if ($meRemove) { $cmd += ' -RemoveManageEngine' }
  if ($Owner) { $cmd += " -Owner $Owner" }
  if ($dry) { Add-Content -LiteralPath $dry -Value "update-restart $cmd"; Set-Content -LiteralPath $mark -Value $stamp; return }
  try {
    if ($PSCommandPath -ne $copy) { Copy-Item -LiteralPath $PSCommandPath -Destination $copy -Force -ErrorAction Stop }
    # No leading *: this one must run in normal Windows only.
    Set-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' -Name 'WAZipAfterUpdate' -Value $cmd -ErrorAction Stop
    Set-Content -LiteralPath $mark -Value $stamp -ErrorAction Stop
  } catch {
    Say "Tak dapat sediakan restart auto ($($_.Exception.Message)). Buat Start > Power > Update and restart, kemudian jalankan tool ni sekali lagi dan taip Y." `
        "Could not set up the automatic restart ($($_.Exception.Message)). Do Start > Power > Update and restart, then run this tool again and type Y." Red
    return
  }
  Say 'PC akan restart dan siapkan update (boleh ambil 5-20 minit, JANGAN tutup PC). Lepas log masuk, tool ni jalan sendiri dan sambung bersihkan.' `
      'The PC restarts and finishes the update (5-20 minutes, do NOT switch it off). After you sign in, this tool runs by itself and carries on cleaning.' Yellow
  # Windows' own "Restart now" installs the waiting update; a plain restart may skip it. Fall back to a plain restart.
  & "$env:windir\System32\UsoClient.exe" RestartDevice 2>&1 | Out-Null
  Start-Sleep -Seconds 30
  & shutdown.exe /r /t 30 2>&1 | Out-Null
}

# Blocked leftovers: offer to restart into Safe Mode (the tool runs itself there) or into the recovery screen (BUANG.bat).
function Start-SafeAuto {
  # The online pass holds the evidence (running loader, its folder and task) and still has internet: offer the report
  # now, before the reboot (AFU, Nov 2026: the first scan of WAZ-BCMF9 only arrived after Safe Mode and a re-scan).
  # Not sent and not refused (no internet, no answer): keep it; the next normal run sends it (GMK9P/ED88Q, Nov 2026).
  # Only from normal Windows: in Safe Mode the boot setting is already on and must not be left behind.
  # Checked before the report offer so the report shows it (WAZ-NGHRL/GKLA9, Nov 2026: report sent, no Safe Mode).
  $updPending = -not $SafeAuto -and (Test-UpdatePending)
  if (-not $updPending) { Remove-Item -LiteralPath (Join-Path $QuarantineRoot 'update-restart.txt') -Force -ErrorAction SilentlyContinue }
  if ($updPending) {
    Write-Host ''
    Say 'Windows ada UPDATE yang belum siap. Kalau masuk Safe Mode sekarang, update tu gagal dan keluar skrin hitam "Something didn''t go as planned". Buat ni dulu: Start > Power > Update and restart. Tunggu sampai masuk Windows biasa, kemudian jalankan tool ni sekali lagi dan taip Y.' `
        'Windows has an UPDATE waiting to finish. Going into Safe Mode now makes it fail with a black "Something didn''t go as planned" screen. Do this first: Start > Power > Update and restart. Wait until normal Windows is back, then run this tool again and type Y.' Yellow
  }
  if (-not $SafeAuto -and $Findings.Count) {
    $script:LastReportId = $null; $script:ReportDeclined = $false
    Invoke-ReportOfferCore
    $script:ReportOffered = $true
    if (-not $script:LastReportId -and -not $script:ReportDeclined) { New-WazReport (Join-Path $QuarantineRoot "report-pending-$stamp.zip") | Out-Null }
  }
  if ($updPending) {
    if ($env:WAZIP_TEST_SAFEAUTO_DRY) { Add-Content -LiteralPath $env:WAZIP_TEST_SAFEAUTO_DRY -Value "update-pending $stamp" }
    Invoke-UpdateRestart
    return
  }
  # Setup failed: say why, and give the recovery steps right here. "Follow the red steps above" pointed at nothing when
  # only IP-guard was left (WAZ-PU7JW, Nov 2026: bcdedit step failed on a PC that tried Safe Mode seven times).
  $fail = {
    param($why)
    Remove-ItemProperty -LiteralPath $rk -Name '*WAZipSafeMode' -ErrorAction SilentlyContinue
    Set-Content -LiteralPath $safeQFile -Value "setup failed $(Get-Date -Format o): $why" -ErrorAction SilentlyContinue
    Say "Tak dapat sediakan Safe Mode auto ($why). $safeMs Kemudian jalankan tool ni sekali lagi dan taip Y." `
        "Could not set up automatic Safe Mode ($why). $safeEn Then run this tool again and type Y." Red
  }
  $rk = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
  if ($env:WAZIP_TEST_SAFEAUTO_FAIL) { & $fail 'test bcdedit failure'; return }
  # Sophos blocks the Safe Mode start entry as an attack (T1562.009) and the tool stops without a word
  # (WAZ-2JCQL, Nov 2026): go straight to the recovery-screen steps, which Sophos does not see.
  if ($env:WAZIP_TEST_SOPHOS -or (Get-Service -Name 'SophosED', 'Sophos Endpoint Defense Service' -ErrorAction SilentlyContinue)) {
    & $fail 'antivirus Sophos sekat / Sophos antivirus blocks it'; return
  }
  # Tests: record the decision instead of rebooting the machine.
  if ($env:WAZIP_TEST_SAFEAUTO_DRY) {
    Add-Content -LiteralPath $env:WAZIP_TEST_SAFEAUTO_DRY -Value "safeauto $stamp $($script:Recur)"
    Set-Content -LiteralPath $safeQFile -Value "queued $(Get-Date -Format o)" -ErrorAction SilentlyContinue; return
  }
  $copy = Join-Path $QuarantineRoot 'wa-zip-cleaner.ps1'
  try {
    if ($PSCommandPath -ne $copy) { Copy-Item -LiteralPath $PSCommandPath -Destination $copy -Force -ErrorAction Stop }
    $cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$copy`" -SafeAuto -Fix"
    if ($meRemove) { $cmd += ' -RemoveManageEngine' }
    if ($Owner) { $cmd += " -Owner $Owner" }
    if ($IpgPending) { Set-Content -LiteralPath (Join-Path $QuarantineRoot 'ipguard-safe-round.txt') -Value 1 -ErrorAction SilentlyContinue }
    # A leading * makes RunOnce run in Safe Mode too.
    Set-ItemProperty -LiteralPath $rk -Name '*WAZipSafeMode' -Value $cmd -ErrorAction Stop
    Suspend-BitLockerForReboot
    $bo = [string](& bcdedit.exe /set '{current}' safeboot minimal 2>&1 | Out-String)
    if ($LASTEXITCODE) { throw "bcdedit failed: $($bo.Trim())" }
    $script:SafeQueued = $true
    Set-Content -LiteralPath $safeQFile -Value "queued $(Get-Date -Format o)" -ErrorAction SilentlyContinue
  } catch {
    & $fail ("$($_.Exception.Message)" -replace '\s+', ' ')
    return
  }
  $ipg = $IpgPending -or $IpgAgain
  $wait = if ($ipg) { 0 } else { 15 }
  Say "PC akan restart ke Safe Mode dalam $wait saat. Log masuk guna PASSWORD akaun Windows (bukan PIN). Tool akan jalan sendiri, kemudian restart ke Windows biasa. Kalau tersangkut dalam Safe Mode: skrin pemulihan > Troubleshoot > Advanced options > Command Prompt, taip bcdedit /deletevalue {default} safeboot dan Enter." `
      "The PC restarts into Safe Mode in $wait seconds. Sign in with your Windows account PASSWORD (not PIN). The tool runs by itself, then restarts into normal Windows. If stuck in Safe Mode: recovery screen > Troubleshoot > Advanced options > Command Prompt, type bcdedit /deletevalue {default} safeboot and press Enter." Yellow
  if (-not $ipg) { & shutdown.exe /r /f /t $wait; return }
  # IP-guard puts itself back in the Safe Mode list within seconds (User D, Nov 2026): take it out, restart at once,
  # and keep taking it out while Windows shuts down.
  Remove-IpgSafeBoot
  & shutdown.exe /r /f /t 0
  $end = (Get-Date).AddSeconds(10)
  while ((Get-Date) -lt $end) { Remove-IpgSafeBoot; Start-Sleep -Milliseconds 100 }
}
if ($SafeAuto) { Invoke-ReportOffer }
$blocked = $Fix -and ($script:SvcLeft -or $script:MeLeft -or $IpgPending -or $IpgBlocked -or $env:WAZIP_TEST_MELEFT)
# ManageEngine's anti-ransomware part (MEARWService) protects itself, so it always blocks the online clean-up.
# 83ZM9, M2USF and DBUAY (Nov 2026) all stopped at "type 1"; only DBUAY went on to Safe Mode. Go there by itself.
$meStuck = @(@($script:MeLeft) + @($script:SvcLeft) + @($env:WAZIP_TEST_MELEFT) | Where-Object { "$_" -match '(?i)MEARW' })
if ($Fix -and -not $SafeAuto -and -not $script:Recur -and $meStuck.Count) { $script:Recur = 'ManageEngine self-protection blocks the clean-up' }
# AFU, Dec 2026: no "type 1" choice when Windows blocks the clean-up either. The first screen already says the PC may
# restart into Safe Mode by itself, and WAZ-NQLTR (21/12) stopped at the choice with IP-guard still running.
# A Safe Mode that did not start last time keeps the choice, so such a PC is not sent into it again on every run.
if ($blocked -and -not $SafeAuto -and -not $script:Recur -and -not $script:SafeMissed) { $script:Recur = 'Windows blocks the clean-up' }
if ($SafeAuto -and $IpgAgain) {
  Start-SafeAuto
} elseif ($SafeAuto) {
  Write-Host ''
  if ($blocked -and $winreBat) {
    Say "Safe Mode pun tak cukup. AMBIL GAMBAR SKRIN NI. Lepas restart: Troubleshoot > Advanced options > Command Prompt, taip $winreBat dan Enter (kalau tak jumpa, tukar C: kepada D:). Lepas siap, taip exit, pilih Continue, dan jalankan tool ni sekali lagi." `
        "Safe Mode was not enough. TAKE A PHOTO OF THIS SCREEN. After the restart: Troubleshoot > Advanced options > Command Prompt, type $winreBat and press Enter (if not found, change C: to D:). When done, type exit, choose Continue, and run this tool again." Yellow
    Read-Host 'Tekan Enter untuk restart ke skrin pemulihan (Press Enter to restart into the recovery screen)' | Out-Null
    Suspend-BitLockerForReboot
    & shutdown.exe /r /o /f /t 0
  } else {
    Say 'Siap. PC akan restart ke Windows biasa dalam 60 saat. Lepas tu jalankan tool ni sekali lagi untuk semak.' 'Done. The PC restarts into normal Windows in 60 seconds. Then run this tool again to check.' Green
    & shutdown.exe /r /t 60
  }
} elseif ($Fix -and $script:Recur) {
  Show-Head 'SAFE MODE AUTO' 'AUTOMATIC SAFE MODE'
  Write-Host ''
  if ($script:Recur -match 'self-protection') {
    Say 'ManageEngine penggodam kunci dirinya, jadi Windows biasa tak boleh buang dia. Tool akan restart ke Safe Mode untuk buang dia bila dia tak berjalan.' `
        'The attacker''s ManageEngine locks itself, so normal Windows cannot remove it. The tool restarts into Safe Mode to remove it while it is not running.' Yellow
  } elseif ($script:Recur -match 'Windows blocks') {
    Say 'Windows halang tool buang beberapa benda sebab program jahat masih berjalan. Tool akan restart ke Safe Mode untuk buang dia bila dia tak berjalan. SIMPAN kerja anda dan tutup program lain sekarang.' `
        'Windows stops the tool from removing some items because the malware is still running. The tool restarts into Safe Mode to remove it while it is not running. SAVE your work and close other programs now.' Yellow
  } elseif ($script:Recur -match 'again and again') {
    Say 'Virus masih aktif: dia pasang semula pembunuh antivirus berulang kali. Tool akan restart ke Safe Mode untuk buang dia bila dia tak berjalan.' `
        'The virus is still active: it keeps reinstalling the antivirus killer. The tool restarts into Safe Mode to remove it while it is not running.' Yellow
  } else {
    Say 'Virus datang balik selepas dibersihkan. Tool akan restart ke Safe Mode untuk buang dia bila dia tak berjalan.' `
        'The virus came back after cleaning. The tool restarts into Safe Mode to remove it while it is not running.' Yellow
  }
  Say 'JANGAN SENTUH APA-APA. Cuma taip PASSWORD akaun Windows (bukan PIN) bila Safe Mode minta.' `
      'DO NOT TOUCH ANYTHING. Only type your Windows account PASSWORD (not PIN) when Safe Mode asks.' Yellow
  Start-SafeAuto
} elseif ($blocked -and -not $env:WAZIP_NO_PROMPT) {
  Show-Head 'PAKSA BUANG' 'FORCE REMOVAL'
  Write-Host ''
  Say 'Tool boleh paksa buang semua ni sendiri melalui Safe Mode. Kami syorkan pilihan 1.' 'The tool can force the removal by itself through Safe Mode. We recommend option 1.' White
  if ($script:SafeMissed) {
    Say 'Safe Mode auto yang dipilih tadi TAK berjalan. Kalau lepas taip 1 PC tak masuk Safe Mode lagi, ikut cara skrin pemulihan di atas.' `
        'The automatic Safe Mode chosen last time did NOT run. If the PC does not go into Safe Mode after typing 1 again, follow the recovery-screen steps above.' Yellow
  }
  Write-Host ''
  Say '  [1] Safe Mode auto (DISYORKAN): PC restart ke Safe Mode, tool buang semua, kemudian restart ke Windows biasa.' `
      '  [1] Automatic Safe Mode (RECOMMENDED): the PC restarts into Safe Mode, the tool removes everything, then restarts into normal Windows.' White
  Write-Host ''
  Say 'Lepas taip 1: JANGAN SENTUH APA-APA. Cuma taip PASSWORD akaun Windows (bukan PIN) bila Safe Mode minta. Tool akan buat dan restart semua sendiri.' `
      'After typing 1: DO NOT TOUCH ANYTHING. Only type your Windows account PASSWORD (not PIN) when Safe Mode asks. The tool does everything and restarts by itself.' Yellow
  Write-Host $Rule -ForegroundColor DarkCyan
  Write-Host ''
  # Enter presses typed during the scan would answer this at once and skip the choice (user report, Nov 2026).
  try { $Host.UI.RawUI.FlushInputBuffer() } catch {}
  Write-Host '  Taip 1 dan Enter : ' -ForegroundColor Green -NoNewline
  $ans = ([string](Read-Host)).Trim()
  if ($ans -eq '1') { Start-SafeAuto }
}
# Windows Defender missing entirely (WAZ-EM38E, Nov 2026): a "Lite" Windows build or malware removed its service, so
# Windows Security has nothing to switch on. AFU: offer to put it back. Microsoft's Windows 10 Update Assistant repairs
# Windows in place (files and programs stay) and brings back Defender and Windows Update. The Defender-off policies are
# removed first (a .reg copy is kept), or the repaired Defender would stay off. Windows 11 and Server are not handled.
function Invoke-DefenderRepair {
  if (-not $script:DefMissing -or $SafeAuto -or $script:SafeQueued) { return }
  $test = $env:WAZIP_TEST_DEFREPAIR
  if ($env:WAZIP_NO_PROMPT -and -not $test) { return }
  $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
  $isWin10 = $test -or ($os -and [int]$os.ProductType -eq 1 -and [int]$os.BuildNumber -lt 22000)
  Show-Head 'WINDOWS SECURITY TIADA' 'WINDOWS SECURITY MISSING'
  Write-Host ''
  if (-not $isWin10) {
    Say 'Windows Defender tiada dalam PC ni. Buka Settings > Windows Update dan pasang semua update, atau pasang antivirus lain (contoh Bitdefender Free).' `
        'Windows Defender is missing on this PC. Open Settings > Windows Update and install all updates, or install another antivirus (for example Bitdefender Free).' Yellow
    return
  }
  $free = [double](Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'" -ErrorAction SilentlyContinue).FreeSpace
  if ($free -lt 12GB -and -not $test) {
    Say "Windows Defender tiada. Tool boleh pasang semula, tapi perlu sekurang-kurangnya 12 GB ruang kosong di $env:SystemDrive (ada $([int]($free / 1GB)) GB). Kosongkan ruang, kemudian jalankan tool ni sekali lagi." `
        "Windows Defender is missing. The tool can put it back, but needs at least 12 GB free on $env:SystemDrive (has $([int]($free / 1GB)) GB). Free up space, then run this tool again." Yellow
    return
  }
  Say 'Windows Defender (antivirus Windows) tiada langsung dalam PC ni, jadi tiada apa nak dihidupkan.' 'Windows Defender (the Windows antivirus) is missing from this PC, so there is nothing to switch on.' White
  Say 'Tool boleh baiki Windows guna alat rasmi Microsoft. Fail dan program anda KEKAL. Ambil masa 1-2 jam, PC restart sendiri beberapa kali. Pastikan PC bercas dan internet stabil.' `
      'The tool can repair Windows with the official Microsoft tool. Your files and programs STAY. It takes 1-2 hours and the PC restarts by itself a few times. Keep the PC plugged in and online.' White
  Write-Host ''
  try { $Host.UI.RawUI.FlushInputBuffer() } catch {}
  $ans = if ($test) { 'Y' } else { [string](Read-Host 'Taip Y dan Enter untuk pasang semula Windows Security (Type Y and Enter to put Windows Security back)') }
  if ($ans.Trim() -ne 'Y') { return }
  # Defender-off policies first, with a copy so -Restore or IT can put them back.
  $pk = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender'
  if (Test-Path -LiteralPath "Registry::$pk") {
    New-Item -ItemType Directory -Force -Path $QuarantineRoot | Out-Null
    $bak = Join-Path $QuarantineRoot ('defender-policies-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.reg')
    & reg.exe export $pk $bak /y 2>&1 | Out-Null
    foreach ($k in "Registry::$pk", "Registry::$pk\Real-Time Protection") {
      $item = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
      if (-not $item) { continue }
      foreach ($n in $item.GetValueNames()) {
        if ($n -in 'DisableAntiSpyware', 'DisableAntiVirus' -or ($k -like '*Real-Time Protection' -and $n -like 'Disable*')) {
          Remove-ItemProperty -LiteralPath $k -Name $n -ErrorAction SilentlyContinue
        }
      }
    }
    Say "  Tetapan yang matikan Defender dibuang (salinan: $bak)." "  Policies that switch Defender off removed (copy: $bak)." Green
  }
  $dir = Join-Path $env:ProgramData 'WAZ-Repair'
  $exe = Join-Path $dir 'Windows10Upgrade9252.exe'
  $uaArgs = "/quietinstall /skipeula /auto upgrade /copylogs `"$dir`""
  if ($test) { Set-Content -LiteralPath $test -Value "repair $exe $uaArgs"; return }
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Say '  Muat turun alat Microsoft...' '  Downloading the Microsoft tool...' Cyan
  try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest 'https://go.microsoft.com/fwlink/?LinkID=799445' -OutFile $exe -UseBasicParsing -ErrorAction Stop
  } catch {
    Say "  GAGAL muat turun: $($_.Exception.Message). Cuba lagi nanti, atau pasang antivirus lain." "  Download FAILED: $($_.Exception.Message). Try again later, or install another antivirus." Red
    return
  }
  # Run it only when Microsoft signed it.
  $sig = Get-AuthenticodeSignature -FilePath $exe
  if ($sig.Status -ne 'Valid' -or "$($sig.SignerCertificate.Subject)" -notmatch 'O=Microsoft Corporation') {
    Remove-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue
    Say '  Fail yang dimuat turun bukan dari Microsoft, jadi tak dijalankan.' '  The downloaded file is not signed by Microsoft, so it was not run.' Red
    return
  }
  Start-Process -FilePath $exe -ArgumentList $uaArgs
  Say '  Pembaikan Windows bermula di belakang. Biarkan PC hidup; ia akan restart sendiri. Lepas siap, jalankan tool ni sekali lagi untuk semak.' `
      '  The Windows repair has started in the background. Leave the PC on; it restarts by itself. When done, run this tool again to check.' Green
}

# Windows Update switched off (WAZ-EM38E, Nov 2026: Windows 10 1703, never updated since 2017). AFU: offer to switch
# it back on. Services back to Manual, the policies that stop updates removed (a .reg copy is kept). A WSUS server
# set by company IT stays; only one pointing at this PC itself (a common blocker trick) is removed.
function Invoke-WindowsUpdateOn {
  if (-not $script:WuOff -or $SafeAuto -or $script:SafeQueued) { return }
  $test = $env:WAZIP_TEST_WUFIX
  if ($env:WAZIP_NO_PROMPT -and -not $test) { return }
  Show-Head 'WINDOWS UPDATE MATI' 'WINDOWS UPDATE IS OFF'
  Write-Host ''
  Say 'Windows Update dimatikan, jadi PC ni tak dapat pembaikan keselamatan dari Microsoft.' 'Windows Update is switched off, so this PC gets no security fixes from Microsoft.' White
  try { $Host.UI.RawUI.FlushInputBuffer() } catch {}
  $ans = if ($test) { 'Y' } else { [string](Read-Host 'Taip Y dan Enter untuk hidupkan semula Windows Update (Type Y and Enter to switch Windows Update back on)') }
  if ($ans.Trim() -ne 'Y') { return }
  $wp = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
  if (Test-Path -LiteralPath "Registry::$wp") {
    New-Item -ItemType Directory -Force -Path $QuarantineRoot | Out-Null
    $bak = Join-Path $QuarantineRoot ('windowsupdate-policies-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.reg')
    & reg.exe export $wp $bak /y 2>&1 | Out-Null
    $au = "Registry::$wp\AU"
    foreach ($n in 'NoAutoUpdate') { Remove-ItemProperty -LiteralPath $au -Name $n -ErrorAction SilentlyContinue }
    foreach ($n in 'DisableWindowsUpdateAccess', 'DoNotConnectToWindowsUpdateInternetLocations', 'SetDisableUXWUAccess') { Remove-ItemProperty -LiteralPath "Registry::$wp" -Name $n -ErrorAction SilentlyContinue }
    $ws = [string](Get-ItemProperty -LiteralPath "Registry::$wp" -ErrorAction SilentlyContinue).WUServer
    if ($ws -match '(?i)^(https?://)?(127\.|localhost|0\.0\.0\.0|\[?::1)') {
      Remove-ItemProperty -LiteralPath $au -Name UseWUServer -ErrorAction SilentlyContinue
      foreach ($n in 'WUServer', 'WUStatusServer') { Remove-ItemProperty -LiteralPath "Registry::$wp" -Name $n -ErrorAction SilentlyContinue }
    }
    Say "  Tetapan yang sekat update dibuang (salinan: $bak)." "  Policies that block updates removed (copy: $bak)." Green
  }
  $bad = @()
  foreach ($svc in 'wuauserv', 'BITS', 'UsoSvc', 'WaaSMedicSvc') {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
    $st = (Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).Start
    if ($null -eq $st -or $st -ne 4) { continue }
    # Blocker tools lock the service key, so try the service manager first, then the registry.
    & sc.exe config $svc start= demand 2>&1 | Out-Null
    if ((Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).Start -eq 4) { try { Set-ItemProperty -LiteralPath $key -Name Start -Value 3 -ErrorAction Stop } catch {} }
    if ((Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).Start -eq 4 -and $svc -ne 'WaaSMedicSvc') { $bad += $svc }
  }
  Start-Service -Name wuauserv -ErrorAction SilentlyContinue
  if ($bad.Count) {
    Say "  GAGAL hidupkan: $($bad -join ', '). Restart PC dan jalankan tool ni sekali lagi." "  FAILED to switch on: $($bad -join ', '). Restart the PC and run this tool again." Red
  } else {
    Say '  OK  Windows Update hidup semula. Buka Settings > Update & Security > Check for updates.' '  OK  Windows Update is back on. Open Settings > Update & Security > Check for updates.' Green
  }
}

# Last step of a run that the launcher will not follow with -Fix: a scan with warnings only, or the clean-up run.
if ($Fix -or -not $high.Count -or $env:WAZIP_TEST_WUFIX) { Invoke-WindowsUpdateOn }
if ($Fix -or -not $high.Count) { Invoke-DefenderRepair }
Stop-Transcript | Out-Null
# Report offer after the clean-up run, or after a scan the launcher will not follow with Y (warnings only).
if (-not $SafeAuto -and -not $script:SafeQueued -and ($Fix -or -not $high.Count)) { Invoke-ReportOffer }
# Drop Enter presses typed during the scan so they do not answer the launcher's Y question.
if (-not $Fix) { try { $Host.UI.RawUI.FlushInputBuffer() } catch {} }
if ($high.Count) { exit 1 }
exit 3
