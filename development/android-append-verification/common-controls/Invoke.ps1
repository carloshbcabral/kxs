#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$PreparedInputs,
    [Parameter(Mandatory)][ValidateSet('HOST','api30-debug','api30-r8','api37-debug','api37-r8')][string]$Cell,
    [string]$CellResult,
    [string]$NativeControllerReceipt,
    [string]$HostJavaToolOptions,
    [Parameter(Mandatory)][string]$DestinationDirectory
)
. "$PSScriptRoot/Envelope.ps1"
$inputs=Read-AppendArtJson $PreparedInputs
$null=ASdkContained $DestinationDirectory $inputs.buildRoot 'APPEND_COMMON_OWNED_OUTPUT'
$record=Invoke-AppendCommon $PreparedInputs $Cell $CellResult $NativeControllerReceipt $HostJavaToolOptions $DestinationDirectory
$record|ConvertTo-Json -Compress
