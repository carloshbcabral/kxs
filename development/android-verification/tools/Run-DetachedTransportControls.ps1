param(
    [Parameter(Mandatory)][string]$PreparedInputs,[Parameter(Mandatory)][string]$ReportPath,
    [Parameter(Mandatory)][ValidateSet('api30-debug','api30-r8','api37-debug','api37-r8')][string]$Cell,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedApkSha256,
    [Parameter(Mandatory)][string]$DestinationDirectory,[switch]$SyntheticIoOnly
)
. "$PSScriptRoot/Detached-SdkFunctions.ps1"
. "$PSScriptRoot/Detached-TransportFunctions.ps1"
$result=Assert-DdTransportSet $PreparedInputs $ReportPath $Cell $ExpectedApkSha256 ([IO.Path]::GetFullPath($DestinationDirectory)) $false
$result.result=Get-FileRecord (Join-Path $DestinationDirectory 'result.json')
$result | ConvertTo-Json -Depth 20
