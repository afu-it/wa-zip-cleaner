# Stand-ins for the Windows parts Wine does not have, so the real cleaner can run unchanged.
# Real in the lab: files, registry, services, processes, reg.exe, sc.exe. Everything in this file is a stand-in, with
# its state in C:\WazLab\*.json.
$State = 'C:\WazLab'
function Read-State($name) { $p = "$State\$name.json"; if (Test-Path -LiteralPath $p) { @(Get-Content -Raw -LiteralPath $p | ConvertFrom-Json) | Where-Object { $_ } } }
function Save-State($name, $value) { ConvertTo-Json -Depth 6 -InputObject @($value) | Set-Content -LiteralPath "$State\$name.json" }
function Write-Call($text) { Add-Content -LiteralPath "$State\calls.log" -Value $text }

# --- WMI: Wine's own provider over COM. Classes outside cimv2 (antivirus list, WMI subscriptions) come from state.
function Get-CimInstance {
  [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName, [string]$Namespace = 'root\cimv2', [string]$Filter)
  $ns = $Namespace -replace '/', '\'
  if ($ns -notmatch '(?i)cimv2$') { if ($ClassName -ne 'AntiVirusProduct' -or -not (Test-Path "$State\no-defender")) { Read-State "wmi-$ClassName" }; return }
  $svc = (New-Object -ComObject WbemScripting.SWbemLocator).ConnectServer('.', $ns)
  $q = "SELECT * FROM $ClassName" + $(if ($Filter) { " WHERE $Filter" })
  foreach ($o in $svc.ExecQuery($q)) {
    $h = [ordered]@{}
    foreach ($p in $o.Properties_) { $h[$p.Name] = $p.Value }
    if ($ClassName -eq 'Win32_Process') { $h.CommandLine = [LabProcess]::CommandLine($h.ProcessID) }
    [pscustomobject]$h
  }
}
function Remove-CimInstance { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject) process { Write-Call "Remove-CimInstance $($InputObject.Name)" } }

# --- Services: Wine has no WinDefend; a healthy PC does. A file C:\WazLab\no-defender makes a PC where it was removed.
function Get-Service {
  [CmdletBinding()] param([Parameter(Position = 0)][string[]]$Name)
  if ($Name -contains 'WinDefend') { if (Test-Path "$State\no-defender") { return }; return [pscustomobject]@{ Name = 'WinDefend'; Status = 'Running'; DisplayName = 'Microsoft Defender Antivirus Service' } }
  Microsoft.PowerShell.Management\Get-Service @PSBoundParameters
}

# --- Scheduled tasks
function New-ScheduledTaskAction { param($Execute, $Argument) [pscustomobject]@{ Execute = $Execute; Arguments = $Argument } }
function New-ScheduledTaskTrigger { param([switch]$AtLogOn, [switch]$Once, $At) [pscustomobject]@{ AtLogOn = [bool]$AtLogOn } }
function Get-ScheduledTask {
  [CmdletBinding()] param($TaskName, $TaskPath)
  $r = @(Read-State 'tasks' | Where-Object { (-not $TaskName -or $_.TaskName -eq $TaskName) -and (-not $TaskPath -or $_.TaskPath -eq $TaskPath) })
  if ($TaskName -and -not $r.Count) { Write-Error "No MSFT_ScheduledTask objects found with property 'TaskName' equal to '$TaskName'." -Category ObjectNotFound; return }
  $r
}
function Select-OtherTask($name, $path) { @(Read-State 'tasks' | Where-Object { -not ($_.TaskName -eq $name -and $_.TaskPath -eq $path) }) }
function Register-ScheduledTask {
  [CmdletBinding()] param($TaskName, $TaskPath = '\', $Action, $Trigger, $Xml, [switch]$Force)
  if ($Xml) { $Action = @(([xml]$Xml).Task.Actions.Exec | ForEach-Object { New-ScheduledTaskAction -Execute ([string]$_.Command) -Argument ([string]$_.Arguments) }) }
  $t = [pscustomobject]@{ TaskName = $TaskName; TaskPath = $TaskPath; Author = ''; Date = ''; Actions = @($Action) }
  Save-State 'tasks' (@(Select-OtherTask $TaskName $TaskPath) + $t)
  $t
}
function Unregister-ScheduledTask { [CmdletBinding()] param($TaskName, $TaskPath = '\', [switch]$Confirm) Save-State 'tasks' (Select-OtherTask $TaskName $TaskPath) }
function Export-ScheduledTask {
  [CmdletBinding()] param($TaskName, $TaskPath = '\')
  $x = foreach ($a in @(Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath)[0].Actions) {
    '<Exec><Command>{0}</Command><Arguments>{1}</Arguments></Exec>' -f [Security.SecurityElement]::Escape([string]$a.Execute), [Security.SecurityElement]::Escape([string]$a.Arguments)
  }
  "<Task><Actions>$($x -join '')</Actions></Task>"
}

# --- Windows Defender
$MpKinds = 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress'
function Get-MpPreference {
  [CmdletBinding()] param()
  $mp = @(Read-State 'defender')[0]
  if ($mp) { $mp } else { [pscustomobject]@{ ExclusionPath = @(); ExclusionProcess = @(); ExclusionExtension = @(); ExclusionIpAddress = @() } }
}
function Get-MpComputerStatus { [CmdletBinding()] param() [pscustomobject]@{ RealTimeProtectionEnabled = $true; AMRunningMode = 'Normal'; OnAccessProtectionEnabled = $true } }
function Edit-Mp($bound, [bool]$add) {
  $mp = Get-MpPreference
  foreach ($k in $MpKinds) {
    if (-not $bound.ContainsKey($k)) { continue }
    $mp.$k = if ($add) { @(@($mp.$k) + $bound[$k] | Where-Object { $_ } | Select-Object -Unique) } else { @($mp.$k | Where-Object { $_ -and $bound[$k] -notcontains $_ }) }
  }
  Save-State 'defender' $mp
}
function Add-MpPreference { [CmdletBinding()] param([string[]]$ExclusionPath, [string[]]$ExclusionProcess, [string[]]$ExclusionExtension, [string[]]$ExclusionIpAddress) Edit-Mp $PSBoundParameters $true }
function Remove-MpPreference { [CmdletBinding()] param([string[]]$ExclusionPath, [string[]]$ExclusionProcess, [string[]]$ExclusionExtension, [string[]]$ExclusionIpAddress) Edit-Mp $PSBoundParameters $false }
function Set-MpPreference { [CmdletBinding()] param([Parameter(ValueFromRemainingArguments)]$Rest) Write-Call "Set-MpPreference $Rest" }

# --- Mounted disk images
function Get-Disk { [CmdletBinding()] param() Read-State 'images' | ForEach-Object { [pscustomobject]@{ BusType = 'File Backed Virtual'; Location = $_.Path; Number = $_.Number } } }
function Get-Partition { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject) process { } }
function Get-Volume { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject) process { } }
function Get-DiskImage { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject, $ImagePath) process { } }
function Dismount-DiskImage { [CmdletBinding()] param($ImagePath) Save-State 'images' @(Read-State 'images' | Where-Object { $_.Path -ne $ImagePath }) }
function diskpart.exe {
  # Understands only the plant script's "create vdisk file=... / attach vdisk".
  $f = [regex]::Match((Get-Content -Raw -LiteralPath $args[1]), 'file="([^"]+)"').Groups[1].Value
  [IO.File]::WriteAllBytes($f, (New-Object byte[] 512))
  Save-State 'images' (@(Read-State 'images') + [pscustomobject]@{ Path = $f; Number = 9 })
}

# --- History, network, firewall
function Get-WinEvent {
  [CmdletBinding()] param([hashtable]$FilterHashtable, [int]$MaxEvents)
  $r = @(Read-State 'events' | Where-Object { $_.LogName -eq $FilterHashtable.LogName -and @($FilterHashtable.Id) -contains $_.Id })
  if (-not $r.Count) { throw [Management.Automation.ErrorRecord]::new([Exception]::new('No events were found that match the specified selection criteria.'), 'NoMatchingEventsFound', 'ObjectNotFound', $null) }
  foreach ($e in $r) { [pscustomobject]@{ Id = $e.Id; LogName = $e.LogName; TimeCreated = [datetime]$e.TimeCreated; Message = $e.Message; Properties = @($e.Properties | ForEach-Object { [pscustomobject]@{ Value = $_ } }) } }
}
function Get-NetTCPConnection { [CmdletBinding()] param($RemoteAddress) Read-State 'tcp' | Where-Object { -not $RemoteAddress -or $_.RemoteAddress -eq $RemoteAddress } }
function Get-DnsClientCache { [CmdletBinding()] param() Read-State 'dns' }
function Resolve-DnsName { [CmdletBinding()] param([Parameter(Position = 0)]$Name) Save-State 'dns' (@(Read-State 'dns') + [pscustomobject]@{ Entry = $Name }) }
function Get-NetFirewallProfile { [CmdletBinding()] param() Read-State 'firewall' }
function Get-NetFirewallRule { [CmdletBinding()] param($DisplayName) }
function New-NetFirewallRule { [CmdletBinding()] param($DisplayName, $Direction, $RemoteAddress, $Action) Write-Call "New-NetFirewallRule $DisplayName" }
function Remove-NetFirewallRule { [CmdletBinding()] param($DisplayName) }
function Get-BitLockerVolume { [CmdletBinding()] param($MountPoint) [pscustomobject]@{ ProtectionStatus = 'Off' } }

# --- Signatures: bytes that match one of Wine's own Windows files (copies included) count as Microsoft-signed.
$script:MsHashes = $null
function Get-AuthenticodeSignature {
  [CmdletBinding()] param([Alias('FilePath')][string]$LiteralPath)
  if ($null -eq $script:MsHashes) { $script:MsHashes = [Collections.Generic.HashSet[string]]::new([IO.File]::ReadAllLines("$State\ms-hashes.txt")) }
  $h = (Get-FileHash -LiteralPath $LiteralPath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
  if ($h -and $script:MsHashes.Contains($h.ToLower())) { return [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' } } }
  [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null }
}

# --- Programs that change how the PC starts are only written down.
foreach ($n in 'shutdown.exe', 'bcdedit.exe', 'manage-bde.exe', 'takeown.exe', 'icacls.exe') {
  Set-Item -Path "function:script:$n" -Value ([scriptblock]::Create(('Write-Call "{0} $args"; $global:LASTEXITCODE = 0' -f $n)))
}
Export-ModuleMember -Function *
