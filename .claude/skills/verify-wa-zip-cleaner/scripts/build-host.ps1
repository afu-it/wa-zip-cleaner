# Builds the lab's two programs into -Out: pwsh.dll (LabHost.cs) and curl.exe, an empty program that only carries
# curl's version details, for the "curl renamed to a Windows DLL" part of the made-up infection.
param([string]$Out)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName Microsoft.CodeAnalysis, Microsoft.CodeAnalysis.CSharp
$refs = [Collections.Generic.List[Microsoft.CodeAnalysis.MetadataReference]]::new()
foreach ($r in @(Get-ChildItem "$PSHOME/ref/*.dll") + @(Get-Item "$PSHOME/System.Management.Automation.dll")) { $refs.Add([Microsoft.CodeAnalysis.MetadataReference]::CreateFromFile($r.FullName)) }
function Build($name, $file, $source, $padding) {
  $tree = [Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree]::ParseText($source)
  $kind = [Microsoft.CodeAnalysis.CSharp.CSharpCompilationOptions]::new([Microsoft.CodeAnalysis.OutputKind]::ConsoleApplication)
  $made = [Microsoft.CodeAnalysis.CSharp.CSharpCompilation]::Create($name, [Microsoft.CodeAnalysis.SyntaxTree[]]@($tree), $refs, $kind)
  $version = $made.CreateDefaultWin32Resources($true, $false, $null, $null)
  $dll = [IO.File]::Create("$Out/$file")
  $res = $made.Emit($dll, $null, $null, $version)
  if ($padding) { $dll.SetLength($dll.Length + $padding) }
  $dll.Close()
  if (-not $res.Success) { throw ($res.Diagnostics | Where-Object Severity -eq 'Error' | Out-String) }
}
Build 'pwsh' 'pwsh.dll' ([IO.File]::ReadAllText("$PSScriptRoot/LabHost.cs"))
Build 'curl' 'curl.exe' 'public static class P { public static void Main() { } }' 200KB
