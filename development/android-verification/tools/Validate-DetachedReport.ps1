param(
    [Parameter(Mandatory)][string]$ReportPath,
    [Parameter(Mandatory)][ValidateSet('api30-debug','api30-r8','api37-debug','api37-r8')][string]$Cell,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedApkSha256,
    [Parameter(Mandatory)][string]$PreparedInputs
)
. "$PSScriptRoot/Detached-AndroidReport.ps1"
$context=Get-DdContext $PreparedInputs
$report=Read-DdJson $ReportPath
$admitted=Assert-DdAndroidReport $report $context $Cell $ExpectedApkSha256
$admitted.assessment | ConvertTo-Json -Depth 10
