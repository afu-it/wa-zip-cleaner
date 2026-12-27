# Unit tests of the real functions in wa-zip-cleaner.ps1. Prints one line per failure; nothing means all passed.
# Loads the functions and constants out of the script without starting a scan, so it runs on any system.
# -Tool points at another version, to prove that a test fails on an old mistake.
param([string]$Tool = 'wa-zip-cleaner.ps1')
$root = Split-Path $PSScriptRoot -Parent
$path = if ([IO.Path]::IsPathRooted($Tool)) { $Tool } else { Join-Path $root $Tool }

if (-not $IsWindows) {
  $env:SystemDrive = 'C:'; $env:SystemRoot = 'C:\Windows'; $env:ProgramData = 'C:\ProgramData'
  $env:USERNAME = 'siti'; $env:COMPUTERNAME = 'KLINIK-01'; $env:TEMP = [IO.Path]::GetTempPath()
}
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
$main = $ast.EndBlock.Statements | Where-Object { "$_" -like 'if (-not (Test-Admin))*' } | Select-Object -First 1
$load = foreach ($s in $ast.EndBlock.Statements) {
  $kind = $s.GetType().Name -replace 'Ast$'
  $before = $s.Extent.StartOffset -lt $main.Extent.StartOffset
  if ($kind -eq 'FunctionDefinition' -or ($before -and $kind -in 'AssignmentStatement', 'ForEachStatement') -or
      (-not $before -and "$s" -match '^\$Sample(Ext|Never)\b')) { "$s" }
}
. ([scriptblock]::Create($load -join "`n"))

function Check($ok, [string]$msg) { if (-not $ok) { "FAIL $msg" } }
function Reset-Findings { $Findings.Clear() }

# --- the tool's own list of findings
Reset-Findings
Add-Finding 'File' 'HIGH' 'C:\x\a.exe' 'first'; Add-Finding 'File' 'HIGH' 'C:\x\a.exe' 'second'
Check ($Findings.Count -eq 1) 'one line per item, however many checks find it'

# --- paths out of service and auto-start command lines
$cases = @(
  @('"C:\Program Files\A B\x.exe" -k run', 'C:\Program Files\A B\x.exe'),
  @('C:\Program Files\A B\x.exe -k run', 'C:\Program Files\A B\x.exe'),
  @('\??\C:\Windows\Temp\d.sys', 'C:\Windows\Temp\d.sys'),
  @('\SystemRoot\System32\drivers\d.sys', 'C:\Windows\System32\drivers\d.sys'),
  @('System32\drivers\d.sys', 'C:\Windows\System32\drivers\d.sys'))
foreach ($c in $cases) { Check ((Get-ImageFile $c[0]) -eq $c[1]) "Get-ImageFile '$($c[0])' gave '$(Get-ImageFile $c[0])'" }
Check ((@(Get-CmdPaths 'rundll32.exe "C:\Users\siti\AppData\x.dll",Run') -join '|') -eq 'C:\Users\siti\AppData\x.dll') 'the DLL behind rundll32 is found'

# --- a folder link that points back up must not trap the file walk
$tree = Join-Path ([IO.Path]::GetTempPath()) "waz-unit-$PID"
$null = New-Item -ItemType Directory -Force "$tree/in/deep"; Set-Content "$tree/in/deep/a.txt" 'a'; Set-Content "$tree/top.txt" 'b'
$null = New-Item -ItemType SymbolicLink -Path "$tree/in/loop" -Target $tree
Check (@(Get-TreeFiles $tree).Count -eq 2) 'Get-TreeFiles lists each file once and does not follow links'
Remove-Item "$tree/in/loop"; Remove-Item $tree -Recurse

# --- names
$lures = 'Click here to view10.6.zip', 'PDF_AB12-3_20261101123456.zip', 'SENARAI DOKUMEN 2026.zip'
foreach ($n in $lures) { Check ($n -match $LureRegex) "lure name missed: $n" }
foreach ($n in 'Resit Klinik 2026.zip', 'Laporan bulanan.pdf', 'Windows10.vhdx.txt', 'invois-oktober.pdf') { Check ($n -notmatch $LureRegex) "ordinary name taken as a lure: $n" }
Check ((Test-ExclProcBad 'svchost_update.exe') -and -not (Test-ExclProcBad 'chrome.exe')) 'Defender program exclusions: a fake system name is bad, a browser is not'

# --- the opt-in report never carries a name, a phone number or a private file name
$script:PiiNames = 'siti', 'KLINIK-01'
$pii = "C:\Users\siti\Downloads\Gaji Kakitangan.xlsx KLINIK-01 kaunter@klinik.example 012-3456789 192.168.1.20 S-1-5-21-111-222-333-1001"
$clean = Hide-Pii $pii
foreach ($secret in 'siti', 'Gaji', 'KLINIK-01', 'kaunter', 'klinik.example', '3456789', '192.168', '111-222') { Check ($clean -notmatch [regex]::Escape($secret)) "report still shows '$secret': $clean" }
Check ((Hide-Pii 'C:\Users\siti\Downloads\Click here to view10.6.zip') -match 'Click here to view10\.6\.zip') 'a lure name stays in the report as evidence'