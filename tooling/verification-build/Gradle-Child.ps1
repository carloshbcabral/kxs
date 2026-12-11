param([Parameter(Mandatory)][string]$ArgumentsFile)
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath('../..', $PSScriptRoot)
$arguments = @(Get-Content -LiteralPath $ArgumentsFile -Raw | ConvertFrom-Json)
if ($arguments.Count -eq 0 -or @($arguments | Where-Object { $_ -isnot [string] }).Count -ne 0) { throw 'Expected explicit Gradle arguments.' }
Push-Location -LiteralPath $root
try { & "$root/gradlew.bat" @arguments; $code = $LASTEXITCODE } finally { Pop-Location }
exit $code
