# Plants a made-up clinic PC: ordinary work files, and harmless look-alikes of programs and files this tool once
# flagged by mistake (the commit is named beside each). A scan of it must end in PC BERSIH and a clean-up must not touch it.
$ErrorActionPreference = 'Stop'
function Plant([string]$path, [string]$text = 'made-up file') {
  New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
  [IO.File]::WriteAllText($path, $text)
}
$home0 = $env:USERPROFILE

# A clinic's own files
foreach ($n in 'Resit pesakit Oktober.pdf', 'Laporan bulanan.docx', 'Jadual staf 2026.xlsx', 'Invois ubat.pdf') { Plant "$home0\Documents\Klinik\$n" }
Plant "$home0\Desktop\Backup klinik 2026.zip"
Plant "$home0\Downloads\Penyata bank Oktober.pdf"

# Document-named JavaScript that belongs to developer tools, not Windows Script Host (df5d174)
Plant "$env:APPDATA\npm\node_modules\firebase-tools\lib\statement.js" 'module.exports = {}'
Plant "$home0\Documents\projek\build_salary_deck.js" 'const deck = require("pptx")'

# Virtual disks made by Docker and WSL (aaad5be)
Plant "$env:LOCALAPPDATA\Docker\wsl\disk\docker_data.vhdx"
Plant "$env:LOCALAPPDATA\Packages\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc\LocalState\ext4.vhdx"

# WeChat's own video player beside a WeChat program (394c09f)
Plant "$env:APPDATA\Tencent\xwechat\XPlugin\Plugins\XPlayer\libvlc.dll"
Plant "$env:APPDATA\Tencent\xwechat\XPlugin\Plugins\XPlayer\XPlayer.exe"

# The copy of Windows inside a Windows Sandbox layer (cb98bdf)
Plant "$env:ProgramData\Microsoft\Windows\Containers\BaseImages\layer\Files\Windows\System32\msvbvm60.dll"

# HWiNFO: a driver service whose file is deleted when the program closes (4f9eb92, d441398)
& sc.exe create HWiNFO_216 type= kernel start= demand binPath= "$env:TEMP\HWiNFO64A_216.SYS" | Out-Null
# LibreHardwareMonitor loads its driver from a .NET temp file (b2e1eff)
& sc.exe create WinRing0_1_2_0 type= kernel start= demand binPath= "$env:TEMP\tmp4A2F.tmp" | Out-Null

# A ZIP of documents received through WhatsApp Desktop (bfc5af0)
$in = "$env:LOCALAPPDATA\Packages\5319275A.WhatsAppDesktop_cv1g1gvanyjgm\LocalState\Sessions\CLEAN\Transfers\2026-10"
New-Item -ItemType Directory -Force -Path $in | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem
if (-not (Test-Path "$in\Dokumen pesakit.zip")) { [IO.Compression.ZipFile]::CreateFromDirectory("$home0\Documents\Klinik", "$in\Dokumen pesakit.zip") }

# A desktop shortcut to a page on this PC (1427d00)
$l = (New-Object -ComObject WScript.Shell).CreateShortcut("$home0\Desktop\V-Ray Swarm.lnk")
$l.TargetPath = "$env:SystemRoot\System32\cmd.exe"; $l.Arguments = '/c start http://localhost:24267'; $l.Save()

Write-Host 'Clean PC planted.'
