param([Parameter(Mandatory)][string]$PreparedInputs,[Parameter(Mandatory)][string]$ReportPath,[Parameter(Mandatory)][string]$Cell,[Parameter(Mandatory)][string]$ExpectedApkSha256,[Parameter(Mandatory)][string]$DestinationDirectory)
. "$PSScriptRoot/Append-ReadbackFunctions.ps1"
$context=Get-AppendArtContext $PreparedInputs
$out=ASdkContained $DestinationDirectory (Join-Path $context.build 'execution') 'APPEND_TRANSPORT_OUTPUT'
Ar-Require (!(Test-Path $out)) 'PRESERVE_TRANSPORT_OUTPUT'
$readbackRoot=Split-Path -Parent $ReportPath;$readbackRecord=ASdkRecord (Join-Path $readbackRoot 'result.json')
$readback=Read-AppendArtJson $readbackRecord.path
Ar-Require ([IO.Path]::GetFullPath($readback.reports.path) -ieq [IO.Path]::GetFullPath($ReportPath)) 'APPEND_TRANSPORT_REPORT_PATH'
$cellDirectory=Split-Path -Parent $readbackRoot
$lineage=Read-AppendCellLineage $cellDirectory $context $Cell $ExpectedApkSha256
Ar-Require ($readback.nativeParentPid -eq $PID -and $readback.nativeParentStartTicksUtc -eq (Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks) 'APPEND_TRANSPORT_ACTUAL_NATIVE_PARENT'
$saved=Assert-AppendSavedReadback $readbackRecord $lineage $context $Cell $ExpectedApkSha256
$rows=@(Test-AppendTransportSet $saved.report $context $Cell $ExpectedApkSha256)
$result=@{schema='append-android-transport-controls-v1';passed=$true;cell=$Cell;count=14;cases=$rows;report=ASdkRecord $ReportPath;nativeReport=$readbackRecord;nativeProcessesStarted=0;cryptoInteropCredit=0;releaseQualified=$false}
Save-AppendArt "$out/result.json" $result
@{passed=$true;cell=$Cell;count=14;schema=$result.schema;result=ASdkRecord "$out/result.json";releaseQualified=$false}|ConvertTo-Json -Depth 8
