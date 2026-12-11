param(
    [Parameter(Mandatory)][string]$PreparedInputs,
    [Parameter(Mandatory)][ValidateSet('HOST','ANDROID')][string]$Platform,
    [Parameter(Mandatory)][string]$SourceDirectory,
    [Parameter(Mandatory)][string]$NativeControllerReceipt,
    [string]$Cell='host',
    [Parameter(Mandatory)][string]$DestinationDirectory,
    [switch]$ReadOnly
)
. "$PSScriptRoot/Detached-SharedControls.ps1"
$result=Assert-DdSharedControlSet $PreparedInputs $Platform $SourceDirectory $NativeControllerReceipt $Cell ([IO.Path]::GetFullPath($DestinationDirectory)) ([bool]$ReadOnly)
@{passed=$result.allPassed;positivePassed=$result.positivePassed;controlCount=$result.controlCount;negativeCount=$result.negativeCount;subprobeCount=$result.subprobeCount;scope='IO_ONLY_NO_PRODUCT_CRYPTO_COVERAGE_OR_ANDROID_EXECUTION_CREDIT';result=(Get-FileRecord (Join-Path $DestinationDirectory 'result.json'))}|ConvertTo-Json -Depth 12
