# Fails when the tool has a screen, a starter file or a switch that no feature file names, or a feature file names a
# screen that is gone. Read from the code itself, so a new screen cannot be forgotten. Prints one line per problem.
param([string]$Tool = "$PSScriptRoot/../../../../wa-zip-cleaner.ps1")
$root = (Resolve-Path "$PSScriptRoot/../../../..").Path
$dir = "$PSScriptRoot/../features"
$ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Tool), [ref]$null, [ref]$null)
$screens = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Show-Head' }, $true) | ForEach-Object { $_.CommandElements[1].Value } | Sort-Object -Unique)
$ways = @($ast.ParamBlock.Parameters | ForEach-Object { "-$($_.Name.VariablePath.UserPath)" }) + @(Get-ChildItem $root -Filter *.bat | ForEach-Object Name) + 'run.ps1'

$sections = 'Sub-features', 'How to get to it (user POV)', 'Driving it with verify', 'Gotchas'
$named = @(); $entries = @()
$index = Get-Content -Raw "$dir/README.md"
foreach ($f in Get-ChildItem $dir -Filter *.md | Where-Object Name -ne 'README.md') {
  $text = Get-Content -Raw $f.FullName
  $have = @([regex]::Matches($text, '(?m)^## (.+?)\r?$') | ForEach-Object { $_.Groups[1].Value })
  if (($have -join '|') -ne ($sections -join '|')) { "$($f.Name): needs exactly these sections, in this order: $($sections -join ', ')" }
  if ($index -notmatch [regex]::Escape("(./$($f.Name))")) { "$($f.Name): not listed in features/README.md" }
  $part = { param($title) [regex]::Match($text, ('(?ms)^## ' + [regex]::Escape($title) + '\s*$(.+?)(?=^## |\z)')).Groups[1].Value }
  $here = @([regex]::Matches((& $part $sections[0]), '`([A-Z][A-Z ]{4,})`') | ForEach-Object { $_.Groups[1].Value })
  $here | Where-Object { $screens -cnotcontains $_ } | ForEach-Object { "$($f.Name): the screen '$_' is no longer in the tool" }
  $named += $here
  $entries += [regex]::Matches((& $part $sections[1]), '`([^`]+)`') | ForEach-Object { $_.Groups[1].Value }
}
$screens | Where-Object { $named -cnotcontains $_ } | ForEach-Object { "screen '$_' is in no feature file: add it under Sub-features in features/*.md" }
$ways | Where-Object { $w = $_; -not ($entries | Where-Object { ($_ -split '\s+') -ccontains $w }) } | ForEach-Object { "'$_' is in no feature file: add it under 'How to get to it' in features/*.md" }
