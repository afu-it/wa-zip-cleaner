# Project rules, each naming its fix. Prints one line per problem; nothing means clean. Run through ./check.
param([string]$Tool = 'wa-zip-cleaner.ps1')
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
