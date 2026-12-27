# Project rules, each naming its fix. Prints one line per problem; nothing means clean. Run through ./check.
param([string]$Tool = 'wa-zip-cleaner.ps1', [string]$Extra = 'tests/run-extra.ps1')
$root = Split-Path $PSScriptRoot -Parent

# Windows PowerShell 5.1 reads a file without a BOM as ANSI, so one Malay "smart quote" can end a string early.
foreach ($f in Get-ChildItem $root, "$root/tests" -File | Where-Object Extension -in '.ps1', '.bat') {
  $n = 0
  foreach ($line in [IO.File]::ReadAllText($f.FullName) -split "(?<=\n)") {
    $n++
    if ($line -match '[^\x00-\x7F]') { "$($f.Name):$n non-ASCII character '$($Matches[0])': write it in plain ASCII, or as \uXXXX in a regex" }
    if ($line -match '(?<!\r)\n') { "$($f.Name):$n ends in LF: save the file with CRLF line endings"; break }
  }
}

# Traps that have reached victims before.
$ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Tool), [ref]$null, [ref]$null)
$nodes = @{}
foreach ($n in $ast.FindAll({ $true }, $true)) { $type = $n.GetType().Name; if (-not $nodes[$type]) { $nodes[$type] = [Collections.Generic.List[object]]::new() }; $nodes[$type].Add($n) }
function Find-Ast([string]$type) { $nodes["$($type)Ast"] }
function Get-FunctionAround($node) { while ($node = $node.Parent) { if ($node -is [Management.Automation.Language.FunctionDefinitionAst]) { return $node.Name } } }
$source = Get-Content $Tool
function Add-Problem($node, [string]$text) {
  $line = $node.Extent.StartLineNumber
  if ($source[$line - 1] -notmatch '# lint-ok: \S') { "$(Split-Path $Tool -Leaf):$line $text (right as it is? end the line with # lint-ok: <reason>)" }
}

foreach ($call in Find-Ast 'InvokeMemberExpression' | Where-Object Static) {
  $type = $call.Expression.TypeName.GetReflectionType()
  $given = @($call.Arguments | Where-Object { $_ })
  for ($i = 0; $i -lt $given.Count; $i++) {
    if ("$($given[$i])" -ne '$null') { continue }
    $takesText = -not $type -or @($type.GetMethods() | Where-Object { $_.Name -eq "$($call.Member)" -and $_.GetParameters().Count -eq $given.Count -and $_.GetParameters()[$i].ParameterType -eq [string] })
    if ($takesText) { Add-Problem $call "$($call): PowerShell hands `$null to a string parameter as '': pass [NullString]::Value" }
  }
}

$shared = Find-Ast 'VariableExpression' | Where-Object { $_.VariablePath.IsScript -or (-not $_.VariablePath.IsDriveQualified -and -not (Get-FunctionAround $_)) }
foreach ($same in $shared | Group-Object { $_.VariablePath.UserPath -replace '^script:' }) {
  $spellings = @($same.Group | Group-Object { $_.VariablePath.UserPath -replace '^script:' } -CaseSensitive | Sort-Object Count)
  if ($spellings.Count -gt 1) { Add-Problem $spellings[0].Group[0] "`$$($spellings[0].Name) and `$$($spellings[-1].Name) are one variable, because names ignore case: rename one, or spell both the same" }
}

foreach ($c in Find-Ast 'Command' | Where-Object { $_.GetCommandName() -eq 'Get-ChildItem' }) {
  $options = @($c.CommandElements | Where-Object { $_ -is [Management.Automation.Language.CommandParameterAst] } | ForEach-Object ParameterName)
  if ($options -contains 'Recurse' -and $options -notcontains 'Depth' -and ($options -match '^(File|Directory|Filter|Include)$')) {
    Add-Problem $c 'Get-ChildItem -Recurse follows folder links on 5.1, out of the folder or round in circles: use Get-TreeFiles'
  }
}

foreach ($b in Find-Ast 'BinaryExpression' | Where-Object { "$($_.Operator)" -match '^[IC](eq|ne)$' -and "$($_.Left)" -match '\.Detail"?$' -and $_.Right -is [Management.Automation.Language.StringConstantExpressionAst] }) {
  Add-Problem $b "compares the wording $($b.Right): the same thing found another way has another wording. Use Test-About"
}

foreach ($s in Find-Ast 'StringConstantExpression' | Where-Object { $_.Value.StartsWith('^"([^"]+)"') -and (Get-FunctionAround $_) -notin 'Get-ImageFile', 'Get-CmdPath' }) {
  Add-Problem $s 'reads a program path out of a command line by hand: use Get-ImageFile, which knows unquoted paths with spaces'
}

$takes = @(Find-Ast 'BinaryExpression' | Where-Object { "$($_.Operator)" -match '^I(eq|ne)$' -and "$($_.Left)" -match '\$ans\b' -and $_.Right -is [Management.Automation.Language.StringConstantExpressionAst] } | ForEach-Object { $_.Right.Value })
foreach ($s in @(Find-Ast 'StringConstantExpression') + @(Find-Ast 'ExpandableStringExpression')) {
  foreach ($m in [regex]::Matches($s.Value, '(?i)\b(?:taip|type|jawab|answer)\s+([A-Z0-9])\b(?!\\)')) {
    if ($takes -notcontains $m.Groups[1].Value) { Add-Problem $s "tells the user to '$($m.Value)', and no question takes that answer" }
  }
}

$suite = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Extra), [ref]$null, [ref]$null)
$run = "'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'"
$names = @($suite.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and "$($n.Right)" -eq $run }, $true) | ForEach-Object { "$($_.Left)" }) + $run
foreach ($c in $suite.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -match '^(Set|New)-ItemProperty$' }, $true)) {
  if (@($c.CommandElements | ForEach-Object { "$_" } | Where-Object { $names -contains $_ }).Count -and (Get-FunctionAround $c) -ne 'Set-RunValue') {
    "$(Split-Path $Extra -Leaf):$($c.Extent.StartLineNumber) a new Windows account has no Run key, so this fails on some runners: use Set-RunValue"
  }
}
