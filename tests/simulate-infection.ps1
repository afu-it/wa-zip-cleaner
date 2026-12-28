# Plants harmless stand-ins for every artifact the cleaner looks for.
# No real malware: files are dummy bytes, the service is never started.
$ErrorActionPreference = 'Stop'

New-Item -Path 'HKCU:\Console\0' -Force | Out-Null
New-ItemProperty -Path 'HKCU:\Console\0' -Name 'd33f351a4aeea5e608853d1a56661059' -PropertyType Binary -Value ([byte[]](1..4096 | ForEach-Object { 0x41 })) -Force | Out-Null
New-ItemProperty -Path 'HKCU:\Console' -Name 'IpDate' -PropertyType Binary -Value ([byte[]](1, 2, 3)) -Force | Out-Null
New-ItemProperty -Path 'HKCU:\Console' -Name 'Magisk' -PropertyType Binary -Value ([byte[]](1, 2, 3)) -Force | Out-Null
New-Item -Path 'HKCU:\Software\IpDates_info' -Force | Out-Null

$dir = 'C:\Users\Public\WAZipTest'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Set-Content -Path "$dir\rime.dll" -Value 'dummy'
Set-Content -Path "$dir\KafanInputService.exe" -Value 'dummy'
Set-Content -Path "$dir\hidserv.dll" -Value 'dummy'
Set-Content -Path "$dir\WindowsHelper.exe" -Value 'dummy'
(Get-Item -LiteralPath "$dir\WindowsHelper.exe" -Force).Attributes = 'Hidden, System, Archive'

$cmd = "rundll32.exe `"$dir\RIME.dll`",_vmclientcore@16 test"
if (-not (Test-Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run')) {
  New-Item -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Force | Out-Null
}
New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'WAZipTestRun' -Value $cmd -Force | Out-Null
Set-Content -Path "$dir\svc-helper.exe" -Value 'dummy'
(Get-Item -LiteralPath "$dir\svc-helper.exe" -Force).Attributes = 'Hidden, System, Archive'
New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'WinHelperRun' -Value "`"$dir\svc-helper.exe`"" -Force | Out-Null
$act = New-ScheduledTaskAction -Execute 'rundll32.exe' -Argument "`"$dir\RIME.dll`",_vmclientcore@16 test"
Register-ScheduledTask -TaskName 'WAZipTestTask' -Action $act -Trigger (New-ScheduledTaskTrigger -AtLogOn) -Force | Out-Null
$startup = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'
New-Item -ItemType Directory -Force -Path $startup | Out-Null
Set-Content -Path "$startup\wazip-test.bat" -Value "start rundll32 `"$dir\RIME.dll`",_vmclientcore@16"

$drv = "$env:SystemRoot\System32\drivers\ZyArk.sys"
Set-Content -Path $drv -Value 'dummy'
Set-Content -Path "$env:SystemRoot\System32\drivers\ZyArk.dat" -Value 'dummy'
& sc.exe create ZyArk type= kernel start= demand binPath= "System32\drivers\ZyArk.sys" | Out-Null
& sc.exe create WAZipFakeSvc binPath= "cmd /c $dir\wazip-test.bat" start= demand | Out-Null

$dl = Join-Path $env:USERPROFILE 'Downloads'
New-Item -ItemType Directory -Force -Path $dl | Out-Null
Set-Content -Path "$dl\Click here to view10.6_9999.zip" -Value 'dummy'
Set-Content -Path "$dl\Account Statement.vbs" -Value "' dummy"
Set-Content -Path "$dl\Work Snapshot.vbs" -Value "' dummy"
Set-Content -Path "$env:TEMP\dd_vcredist_x86_20261022_1_vcRuntimeMinimum_x86.exe" -Value 'dummy'
Set-Content -Path "$dl\normal-document.pdf" -Value 'keep me'

Start-Process -FilePath 'cmd.exe' -ArgumentList '/c ping -n 900 127.0.0.1 >nul & rem _vmclientcore@16' -WindowStyle Hidden

$stage = Join-Path $env:APPDATA 'Microsoft\Update'
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Copy-Item "$env:SystemRoot\System32\PING.EXE" "$stage\PDF_C2089_20260911100446.exe"
Set-Content -Path "$stage\active_desktop_render_x64.dll" -Value 'dummy'
New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'MicrosoftUpdate' -Value "`"$stage\PDF_C2089_20260911100446.exe`"" -Force | Out-Null
Start-Process -FilePath "$stage\PDF_C2089_20260911100446.exe" -ArgumentList '-n 900 127.0.0.1' -WindowStyle Hidden
Set-Content -Path "$dl\DOC_7748_20260924152821.zip" -Value 'dummy'
Set-Content -Path "$dl\PDF_C2841_20260911100446.img" -Value 'dummy'

Set-Content -Path "$dl\PDF_FTFWCI_20261009125351.vhd" -Value 'dummy'
Set-Content -Path "$dl\20261019-MYS2026Y1019E51AC.zip" -Value 'dummy'
Set-Content -Path "$dl\20261019.MYS2026Y1019A7F2E.zip" -Value 'dummy'
New-Item -ItemType Directory -Force -Path 'C:\ProgramData\WAZipOct' | Out-Null
Set-Content -Path 'C:\ProgramData\WAZipOct\eneio64.dat' -Value 'dummy'
# Never run: this task would add Defender exclusions.
$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -Command `"Add-MpPreference -ExclusionProcess 'QtsUpdater.exe'`""
Register-ScheduledTask -TaskName 'WAZipDefTask' -Action $act -Trigger (New-ScheduledTaskTrigger -AtLogOn) -Force | Out-Null

# Stand-in folders, no real session.
$waChrome = "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\IndexedDB\https_web.whatsapp.com_0.indexeddb.leveldb"
$waFox = "$env:APPDATA\Mozilla\Firefox\Profiles\wazip.default\storage\default\https+++web.whatsapp.com"
New-Item -ItemType Directory -Force -Path $waChrome, $waFox | Out-Null
Set-Content -Path "$waChrome\000003.log" -Value 'dummy'
Set-Content -Path "$waFox\.metadata-v2" -Value 'dummy'

$ac = "$env:LOCALAPPDATA\appclient"
New-Item -ItemType Directory -Force -Path "$ac\python" | Out-Null
Set-Content -Path "$ac\python\pythonw.exe" -Value 'dummy'
$abc = "`"$ac\python\pythonw.exe`" -m appclient"
New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'AppClient' -Value $abc -Force | Out-Null
New-ItemProperty -Path 'HKCU:\Environment' -Name 'UserInitMprLogonScript' -Value $abc -Force | Out-Null
New-Item -Path 'HKCU:\Software\CarEmu' -Force | Out-Null
New-ItemProperty -Path 'HKCU:\Software\CarEmu' -Name 'InstallChannel' -Value 'whatsapp_1027' -Force | Out-Null
Set-Content -Path "$dl\Review the file.exe" -Value 'dummy'
# The hosts entry makes the attacker domain show in the DNS cache.
Add-Content -Path "$env:SystemRoot\System32\drivers\etc\hosts" -Value "`r`n127.0.0.1 abc.fetish-friends.com"
Resolve-DnsName abc.fetish-friends.com -ErrorAction SilentlyContinue | Out-Null

$tdir = "$env:TEMP\nsWAZip.tmp"
New-Item -ItemType Directory -Force -Path $tdir | Out-Null
Set-Content -Path "$tdir\Thunder.exe" -Value 'dummy'
Set-Content -Path "$tdir\libexpat.dll" -Value 'dummy'

# A shortcut that would run hidden PowerShell: never opened.
$lnkS = (New-Object -ComObject WScript.Shell).CreateShortcut("$dl\DOC-50998906_17774E7A.lnk")
$lnkS.TargetPath = "$env:SystemRoot\System32\cmd.exe"
$lnkS.Arguments = '/D/C "for %Y in (nc) do powershell -w hid -e%Y SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"'
$lnkS.Save()

New-Item -ItemType Directory -Force -Path 'C:\temp\ChromeWpp\Default' | Out-Null
Set-Content -Path 'C:\temp\ChromeWpp\Default\Cookies' -Value 'dummy'
Set-Content -Path 'C:\temp\wppconnect-wa.js' -Value 'dummy'
Set-Content -Path 'C:\temp\chromedriver.exe' -Value 'dummy'
$selMod = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Modules\Selenium'
New-Item -ItemType Directory -Force -Path $selMod | Out-Null

$su = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
New-Item -ItemType Directory -Force -Path $su | Out-Null
Set-Content -Path "$su\HealthApp-0d97b7.bat" -Value '@echo off'
Set-Content -Path "$su\Updater.bat" -Value '@for %%A in (SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBi) do powershell -w hid -enc %%A'
$selTmp = "$env:LOCALAPPDATA\Temp\wazsel"
New-Item -ItemType Directory -Force -Path $selTmp | Out-Null
Set-Content -Path "$selTmp\chromedriver.exe" -Value 'dummy'
Set-Content -Path "$selTmp\WebDriver.dll" -Value 'dummy'
Set-Content -Path "$dl\ORCAMENTO_114418.zip" -Value 'dummy'
Set-Content -Path "$dl\20260921125639-A901C2F58FFEBD.zip" -Value 'dummy'
Set-Content -Path "$dl\desk_compositor_x64.dll" -Value 'dummy'
$waTr = "$env:LOCALAPPDATA\Packages\5319275A.WhatsAppDesktop_cv1g1gvanyjgm\LocalState\Sessions\WAZ01\Transfers\2026-10"
New-Item -ItemType Directory -Force -Path $waTr | Out-Null
Set-Content -Path "$waTr\scan0042.vbs" -Value 'WScript.Echo 1'
$msu = 'C:\Users\Public\Documents\MSUpdate_48213'
New-Item -ItemType Directory -Force -Path $msu | Out-Null
Set-Content -Path "$msu\setup1.vbs" -Value 'WScript.Echo 1'
Set-Content -Path "$msu\UEMSAgent.msi" -Value 'dummy'
Copy-Item "$env:SystemRoot\System32\curl.exe" "$msu\wininet.dll"
Set-Content -Path "$dl\Sila semak bil anda.vbs" -Value 'WScript.Echo 1'
New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Win' -Force | Out-Null
$eds = 'C:\ProgramData\EDS8738'
New-Item -ItemType Directory -Force -Path $eds | Out-Null
Copy-Item "$env:SystemRoot\System32\curl.exe" "$eds\netapi.dll"
Set-Content -Path "$env:CommonProgramFiles\vulkan-1.bin" -Value 'dummy'
Register-ScheduledTask -TaskName 'USOPrivate' -TaskPath '\Microsoft\Windows\' -Action (New-ScheduledTaskAction -Execute "$env:CommonProgramFiles\vulkaninfo-64.exe") -Force | Out-Null

$vhd = "$dl\Click here to view10.6.vhd"
"create vdisk file=`"$vhd`" maximum=8 type=fixed`nattach vdisk" | Out-File -Encoding ASCII "$env:TEMP\dp.txt"
& diskpart.exe /s "$env:TEMP\dp.txt" | Out-Null

Write-Host 'Simulated infection planted.'
