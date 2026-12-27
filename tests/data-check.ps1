param([string]$Root = (Split-Path $PSScriptRoot -Parent))

$ownNames = 'Public|User|Dell|Default|siti|klinik|UltraViewer|Waz\w*'
foreach ($name in git -C $Root ls-files | Where-Object { $_ -notmatch '\.(png|csv)$' }) {
  $n = 0
  foreach ($line in Get-Content -LiteralPath "$Root/$name") {
    $n++
    if ($line -match '[\w.%+-]+@[\w-]+(\.[\w-]+)+' -and $Matches[0] -notmatch '(\.example|users\.noreply\.github\.com|^cyber999@cybersecurity\.my)$') { "$($name):$n holds an e-mail address: everybody can read this file" }
    if ($line -match "(?i)\bUsers\\+(?!($ownNames)\b)(\w[\w-]+)") { "$($name):$n holds a Windows account name: write C:\Users\siti" }
  }
}

$iocs = Get-Content "$Root/IOCS.md"
$csv = Get-Content -Raw "$Root/docs/iocs.csv"
foreach ($i in 0..($iocs.Count - 1)) {
  if ($iocs[$i] -match '(?i)\bsign(ed|ature_info)\b|\breal Microsoft\b') { continue }
  foreach ($h in [regex]::Matches($iocs[$i], '(?i)\b[0-9a-f]{64}\b')) { if (-not $csv.Contains($h.Value)) { "IOCS.md:$($i + 1) $($h.Value.Substring(0, 12))... is not in docs/iocs.csv, which other tools import: add the row" } }
}
