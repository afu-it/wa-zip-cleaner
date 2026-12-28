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

Reset-Findings
Add-Finding 'File' 'HIGH' 'C:\x\a.exe' 'first'; Add-Finding 'File' 'HIGH' 'C:\x\a.exe' 'second'
Check ($Findings.Count -eq 1) 'one line per item, however many checks find it'

$near = "Program installed as service x, 2 minutes after the attacker's ManageEngine."
foreach ($detail in 'IP-guard file', 'IP-guard program, found by its code-signing company. Always removed.', 'Driver file of removed service.') {
  Reset-Findings
  Add-Finding 'File' 'WARN' 'C:\x\winrdgv3.exe' $near; Add-Finding 'File' 'HIGH' 'C:\x\winrdgv3.exe' $detail
  Check ($Findings.Count -eq 1 -and $Findings[0].Severity -eq 'HIGH' -and $Findings[0].Detail -eq $detail) "still only a warning after: $detail"
}
Reset-Findings
Add-Finding 'File' 'WARN' 'C:\x\rime.dll' 'rime.dll outside Program Files (DLL sideloading).'; Add-Finding 'File' 'HIGH' 'C:\x\rime.dll' 'something else'
Check ($Findings[0].Severity -eq 'WARN') 'any other warning stays a warning'

$words = { param($e) if ($e -is [Management.Automation.Language.StringConstantExpressionAst] -or $e -is [Management.Automation.Language.ExpandableStringExpressionAst]) { $e.Value } }
foreach ($call in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Add-Finding' }, $true)) {
  $said = $call.CommandElements
  $kind = & $words $said[1]; $severity = & $words $said[2]; $target = & $words $said[3]; $detail = & $words $said[4]
  if (-not $kind -or $severity -notin 'HIGH', 'WARN' -or "$detail" -eq 'Test warning first.' -or ($kind -eq 'Info' -and -not $target -and -not $detail)) { continue }
  $f = [pscustomobject]@{ Kind = $kind; Severity = $severity; Target = $target; Detail = $detail; Extra = $null }
  Check $(if ($severity -eq 'HIGH') { Get-HighHelp $f } else { Get-WarnHelp $f }) "line $($call.Extent.StartLineNumber): no Malay meaning for $severity $kind '$target' '$detail'"
}

$cases = @(
  @('"C:\Program Files\A B\x.exe" -k run', 'C:\Program Files\A B\x.exe'),
  @('C:\Program Files\A B\x.exe -k run', 'C:\Program Files\A B\x.exe'),
  @('C:\Program Files\Vue.js Tools\x.exe -k run', 'C:\Program Files\Vue.js Tools\x.exe'),
  @('\??\C:\Windows\Temp\d.sys', 'C:\Windows\Temp\d.sys'),
  @('\SystemRoot\System32\drivers\d.sys', 'C:\Windows\System32\drivers\d.sys'),
  @('System32\drivers\d.sys', 'C:\Windows\System32\drivers\d.sys'))
foreach ($c in $cases) { Check ((Get-ImageFile $c[0]) -eq $c[1]) "Get-ImageFile '$($c[0])' gave '$(Get-ImageFile $c[0])'" }
Check ((@(Get-CmdPaths 'rundll32.exe "C:\Users\siti\AppData\x.dll",Run') -join '|') -eq 'C:\Users\siti\AppData\x.dll') 'the DLL behind rundll32 is found'

function Get-CimInstance($Class) { if ($Class -eq 'Win32_Service') { [pscustomobject]@{ PathName = 'C:\Program Files\RMM Agent\rmm.agent.exe --service' } } }
Reset-Findings; Scan-Rmm
Check (@($Findings | Where-Object Target -eq 'Remote-control program: MSP360 RMM').Count -eq 1) 'a remote-control service in an unquoted "Program Files" path is missed'

$places = @(
  @('C:\Users\siti\Downloads\UltraViewer_setup_6.6.exe', 'C:\Users\siti\Downloads\UltraViewer_setup_6.6.exe'),
  @('D:\Kerja\UltraViewer_Desktop.exe', 'D:\Kerja\UltraViewer_Desktop.exe'),
  @('C:\Users\UltraViewer\Desktop\UltraViewer_Desktop.exe', 'C:\Users\UltraViewer\Desktop\UltraViewer_Desktop.exe'),
  @('C:\Users\siti\Desktop\UltraViewer 6\bin\UltraViewer_Desktop.exe', 'C:\Users\siti\Desktop\UltraViewer 6'),
  @('C:\ProgramData\WazKit\UltraViewer_Desktop.exe', 'C:\ProgramData\WazKit'))
function Test-Path { $true }
foreach ($place in $places) {
  function Get-CimInstance($Class) { if ($Class -eq 'Win32_Process') { [pscustomobject]@{ Name = 'x.exe'; ProcessId = 1; ExecutablePath = $place[0] } } }
  Reset-Findings; Scan-UltraViewer
  $goes = @($Findings | Where-Object Kind -eq 'File' | ForEach-Object Target) -join '; '
  Check ($goes -eq $place[1]) "UltraViewer running from $($place[0]) removes: $goes"
}
Reset-Findings; Add-Finding 'File' 'WARN' 'C:\x\winrdgv3.exe' $near; Add-SignedRemoval 'IP-guard' @('C:\x\winrdgv3.exe') 'Always removed.'
Check (@($Findings | Where-Object Kind -eq 'File').Severity -eq 'HIGH') 'IP-guard found by its signer stays a warning'
Remove-Item Function:\Get-CimInstance, Function:\Test-Path

$tree = Join-Path ([IO.Path]::GetTempPath()) "waz-unit-$PID"
$null = New-Item -ItemType Directory -Force "$tree/in/deep"; Set-Content "$tree/in/deep/a.txt" 'a'; Set-Content "$tree/top.txt" 'b'
$null = New-Item -ItemType SymbolicLink -Path "$tree/in/loop" -Target $tree
Check (@(Get-TreeFiles $tree).Count -eq 2) 'Get-TreeFiles lists each file once and does not follow links'

Add-Type 'namespace WaZip { public static class MoveFile { public static System.Collections.Generic.List<string> Calls = new System.Collections.Generic.List<string>();
  public static bool MoveFileEx(string a, string b, int f) { Calls.Add(a); return b == null && f == 4; } } }'
Check (Register-DeleteOnRestart $tree) 'deleting at the restart is refused'
$order = @([WaZip.MoveFile]::Calls | ForEach-Object { $_.Substring($tree.Length).Replace('\', '/') })
Check (($order | Sort-Object) -join '|' -eq '|/in|/in/deep|/in/deep/a.txt|/in/loop|/top.txt') "deleted at the restart: $($order -join '|')"
Check ($order.IndexOf('/in/deep/a.txt') -lt $order.IndexOf('/in/deep') -and $order.IndexOf('/in/deep') -lt $order.IndexOf('/in') -and $order[-1] -eq '') 'a folder goes before what is inside it'
[WaZip.MoveFile]::Calls.Clear(); $null = Register-DeleteOnRestart "$tree/in/loop"
Check ([WaZip.MoveFile]::Calls.Count -eq 1) "a locked folder that is itself a link takes $([WaZip.MoveFile]::Calls.Count - 1) files behind it along"
Remove-Item "$tree/in/loop"; Remove-Item $tree -Recurse

$lures = 'Click here to view10.6.zip', 'PDF_AB12-3_20261101123456.zip', 'SENARAI DOKUMEN 2026.zip'
foreach ($n in $lures) { Check ($n -match $LureRegex) "lure name missed: $n" }
foreach ($n in 'Resit Klinik 2026.zip', 'Laporan bulanan.pdf', 'Windows10.vhdx.txt', 'invois-oktober.pdf') { Check ($n -notmatch $LureRegex) "ordinary name taken as a lure: $n" }
Check ((Test-ExclProcBad 'svchost_update.exe') -and -not (Test-ExclProcBad 'chrome.exe')) 'Defender program exclusions: a fake system name is bad, a browser is not'

# The opt-in report never carries a name, a phone number or a private file name.
$script:PiiNames = 'siti', 'KLINIK-01'
$pii = "C:\Users\siti\Downloads\Gaji Kakitangan.xlsx KLINIK-01 kaunter@klinik.example 012-3456789 192.168.1.20 S-1-5-21-111-222-333-1001"
$clean = Hide-Pii $pii
foreach ($secret in 'siti', 'Gaji', 'KLINIK-01', 'kaunter', 'klinik.example', '3456789', '192.168', '111-222') { Check ($clean -notmatch [regex]::Escape($secret)) "report still shows '$secret': $clean" }
Check ((Hide-Pii 'C:\Users\siti\Downloads\Click here to view10.6.zip') -match 'Click here to view10\.6\.zip') 'a lure name stays in the report as evidence'
Check ((Hide-Pii 'siti@klinik.example') -eq '<email>') "an address that starts with the account name leaves the clinic's address: $(Hide-Pii 'siti@klinik.example')"

# Files offered as samples are never a person's own.
$tmp = 'C:\Users\siti\AppData\Local\Temp'
foreach ($p in 'C:\Users\siti\Downloads\a.exe', "$tmp\Laporan.pdf", 'C:\Users\siti\AppData\Roaming\Mozilla\Firefox\Profiles\x\storage\default\https+++web.whatsapp.com\.metadata-v2', "$tmp\unins000.dat") {
  Check (-not (Test-SampleName $p)) "offered as a sample: $p"
}
Check (Test-SampleName "$tmp\payload.dll") 'a quarantined program is not offered as a sample'
