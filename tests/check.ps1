# Run through ./check. Developer tool: runs on PowerShell 7, never on a victim PC.
param([string]$Tool = 'wa-zip-cleaner.ps1')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$clock = [Diagnostics.Stopwatch]::StartNew()
$script:Bad = 0
function Report([string]$name, [string[]]$problems) {
  if ($problems) { $script:Bad++; Write-Host "FAIL $name" -ForegroundColor Red; $problems | ForEach-Object { Write-Host "  $_" } }
  else { Write-Host ("ok   {0} ({1:n1}s)" -f $name, $clock.Elapsed.TotalSeconds) -ForegroundColor Green }
}

# Everything else in tests runs on a victim's Windows PowerShell 5.1.
$here = 'check.ps1', 'lint.ps1', 'data-check.ps1', 'unit.ps1'
$on51 = @($Tool, 'run.ps1') + @(Get-ChildItem tests -Filter *.ps1 | Where-Object Name -notin $here | ForEach-Object { "tests/$($_.Name)" })

$analyzer = Start-ThreadJob -ArgumentList $root, $on51 {
  param($root, $files)
  $target = 'win-48_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework'
  $settings = @{
    IncludeRules = 'PSUseCompatibleSyntax', 'PSUseCompatibleCommands', 'PSUseCompatibleTypes', 'PSAvoidAssignmentToAutomaticVariable',
      'PSPossibleIncorrectComparisonWithNull', 'PSPossibleIncorrectUsageOfAssignmentOperator', 'PSPossibleIncorrectUsageOfRedirectionOperator',
      'PSAvoidDefaultValueSwitchParameter', 'PSMisleadingBacktick', 'PSReservedParams'
    Rules = @{
      PSUseCompatibleSyntax = @{ Enable = $true; TargetVersions = @('5.1') }
      PSUseCompatibleCommands = @{ Enable = $true; TargetProfiles = @($target) }
      PSUseCompatibleTypes = @{ Enable = $true; TargetProfiles = @($target) }
    }
  }
  # Real on 5.1, but missing from the profile: provider parameters, and a Defender option added in a later Windows 10.
  $known = "'(Type' is not available for command 'Set-ItemProperty|DeleteKey' is not available for command 'Remove-Item|ExclusionIpAddress')"
  # The 5.1 profile takes about 10 seconds to load, so a file already found clean is not analysed again.
  $rules = [string](Get-FileHash "$root/tests/check.ps1").Hash
  $cache = New-Item -ItemType Directory -Force "$root/.tools/cache"
  foreach ($f in $files) {
    $mark = Join-Path $cache ((Get-FileHash $f).Hash + $rules)
    if (Test-Path $mark) { continue }
    Import-Module "$root/.tools/pssa/PSScriptAnalyzer.psd1"
    $hits = @(Invoke-ScriptAnalyzer -Path $f -Settings $settings | Where-Object Message -notmatch $known)
    if ($hits) { $hits | ForEach-Object { "$($f):$($_.Line) $($_.RuleName): $($_.Message)" } } else { $null = New-Item $mark }
  }
}

$skill = '.claude/skills/verify-wa-zip-cleaner/scripts'
$syntax = foreach ($f in $on51 + ($here | ForEach-Object { "tests/$_" }) + (Get-ChildItem $skill -Include *.ps1, *.psm1 -Recurse).FullName) {
  $errs = $null
  $null = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path $f), [ref]$null, [ref]$errs)
  $errs | ForEach-Object { "$($f):$($_.Extent.StartLineNumber) $($_.Message)" }
}
if (Get-Command node -ErrorAction SilentlyContinue) {
  $out = Get-Content -Raw tools/waz-launcher/worker.js | node --check --input-type=module - 2>&1
  if ($LASTEXITCODE) { $syntax += "tools/waz-launcher/worker.js: $out" }
}
$out = python3 -c "import ast,sys; [ast.parse(open(f).read(), f) for f in sys.argv[1:]]" @((Get-ChildItem tools -Filter *.py).FullName) "$skill/verify" 2>&1
if ($LASTEXITCODE) { $syntax += "python: $out" }
Report 'syntax' $syntax
if ($syntax) { exit 1 }

Report 'lint' (& "$PSScriptRoot/lint.ps1" -Tool $Tool)
Report 'published data' (& "$PSScriptRoot/data-check.ps1")
Report 'feature map' (& "$skill/map-check.ps1" -Tool $Tool)
Report 'unit tests' (& "$PSScriptRoot/unit.ps1" -Tool $Tool)
Report 'Windows PowerShell 5.1 compatibility' ($analyzer | Receive-Job -Wait -AutoRemoveJob)

if ($script:Bad) { Write-Host "$script:Bad part(s) failed" -ForegroundColor Red; exit 1 }
Write-Host ("all good in {0:n0}s" -f $clock.Elapsed.TotalSeconds) -ForegroundColor Green