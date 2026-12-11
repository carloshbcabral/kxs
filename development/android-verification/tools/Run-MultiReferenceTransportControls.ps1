param(
    [Parameter(Mandatory)][string]$PreparedInputs,
    [Parameter(Mandatory)][string]$ReportPath,
    [Parameter(Mandatory)][ValidateSet('api30-debug','api30-r8','api37-debug','api37-r8')][string]$Cell,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedApkSha256,
    [Parameter(Mandatory)][string]$DestinationDirectory
)
. "$PSScriptRoot/MultiReference-TransportFunctions.ps1"
$result=Assert-MrTransportSet $PreparedInputs $ReportPath $Cell $ExpectedApkSha256 $DestinationDirectory $false
@{passed=$true;negativeCount=$result.negativeCount;result=(Get-FileRecord (Join-Path $DestinationDirectory 'result.json'));scope='IO_ONLY_NO_PRODUCT_CREDIT'}|ConvertTo-Json -Depth 8
