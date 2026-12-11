param([Parameter(Mandatory)][string]$ArgumentsFile, [string]$Executable)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') { throw 'The qualified native formatter requires Windows x86_64.' }
$manifest = Get-Content -Raw -LiteralPath "$PSScriptRoot/manifest.json" | ConvertFrom-Json -AsHashtable
if (!$Executable) { $Executable = [IO.Path]::GetFullPath('../../.tools/ktfmt-0.65/ktfmt.exe', $PSScriptRoot) }
$Executable = [IO.Path]::GetFullPath($Executable)
if (!(Test-Path -LiteralPath $Executable -PathType Leaf) -or (Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash.ToLowerInvariant() -cne $manifest.executableSha256) { throw 'Native formatter is missing or differs from the qualified executable. Run tooling/formatter/Prepare.ps1.' }
$ArgumentsFile = [IO.Path]::GetFullPath($ArgumentsFile)
if (!(Test-Path -LiteralPath $ArgumentsFile -PathType Leaf)) { throw 'Formatter argument file is missing.' }
& $Executable ('@' + $ArgumentsFile)
exit $LASTEXITCODE
