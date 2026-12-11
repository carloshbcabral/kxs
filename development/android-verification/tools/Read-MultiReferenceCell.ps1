param(
    [Parameter(Mandatory)][string]$PreparedInputs,[Parameter(Mandatory)][string]$CellResult,
    [Parameter(Mandatory)][string]$NativeControllerReceipt
)
. "$PSScriptRoot/MultiReference-TransportFunctions.ps1"
$context=Get-MrContext $PreparedInputs;$cellPath=Assert-MrContained $CellResult (Join-Path $context.build 'execution') 'DD_CELL_PATH';$directory=Split-Path -Parent $cellPath;$cell=Read-DdJson $cellPath
Assert-Dd ((Test-DdTrue $cell.passed) -and (Test-DdTrue $cell.actualAndroidExecution) -and (Test-DdTrue $cell.ownerBeforeAndAfter) -and (Test-DdFalse $cell.releaseQualified)) 'DD_CELL_RESULT'
$bindings=Read-DdJson (Join-Path $directory 'input-bindings.json');$lineage=Read-MrCellLineage $directory $context $cell.cell $bindings.apk.sha256
$arguments=@('-NoLogo','-NoProfile','-File',(Join-Path $context.toolRoot 'Run-Cell.ps1'),'-Cell',$cell.cell,'-PackagingReadback',$bindings.packaging.path,'-SdkAssessment',$bindings.sdk.path,'-OwnerFile',$bindings.owner.path,'-DestinationDirectory',$directory,'-PreparedInputs',([IO.Path]::GetFullPath($PreparedInputs)))
$parent=Read-MrParentController $NativeControllerReceipt $arguments
Assert-Dd ($parent.pid -eq $lineage.parentPid -and $cell.nativeParentPid -eq $parent.pid -and $cell.nativeParentStartTicksUtc -eq $lineage.parentStartTicks) 'DD_CELL_PARENT'
$returned=ConvertFrom-DdJson $parent.stdout
Assert-Dd ((Test-DdTrue $returned.passed) -and $returned.cell -ceq $cell.cell -and $returned.result.sha256 -ceq (Get-Sha256 $cellPath) -and [IO.Path]::GetFullPath($returned.result.path) -ieq $cellPath) 'DD_CELL_PARENT_STREAMS'
Assert-MultiReferenceBoundFile $cell.report.result;$readback=Read-DdJson $cell.report.result.path
Assert-Dd ((Test-DdTrue $readback.passed) -and $readback.cell -ceq $cell.cell -and $readback.nativeParentPid -eq $parent.pid -and $readback.nativeParentStartTicksUtc -eq $lineage.parentStartTicks) 'DD_CELL_READBACK'
foreach($record in @($readback.reports,$readback.observations,$readback.keyUsage,$readback.portableArchive,$readback.opaqueArchive,$readback.nativeStdout)+@($readback.generatedFiles)+@($readback.nativeLineage)){Assert-MultiReferenceBoundFile $record}
$report=Read-DdJson $readback.reports.path
$nativeReport=Read-MrNativeBundle $lineage.receipts.instrument.stdout
Assert-Dd ([Linq.Enumerable]::SequenceEqual[byte]((ConvertTo-MrJsonBytes $report),(ConvertTo-MrJsonBytes $nativeReport))) 'DD_CELL_NATIVE_REPORT_CHANGED'
$admitted=Assert-MrAndroidReport $report $context $cell.cell $bindings.apk.sha256
Assert-Dd ([IO.File]::ReadAllText($readback.observations.path) -ceq $admitted.wire -and [IO.File]::ReadAllText($readback.keyUsage.path) -ceq $admitted.usage -and (Get-Sha256 $readback.portableArchive.path) -ceq $admitted.portable.sha256 -and (Get-Sha256 $readback.opaqueArchive.path) -ceq $admitted.opaque.sha256) 'DD_CELL_READBACK_CHANGED'
$expectedFiles=@(foreach($kind in @('portable','opaque')){foreach($name in $admitted[$kind].files.Keys){[IO.Path]::GetFullPath((Join-Path (Join-Path (Split-Path -Parent $cell.report.result.path) $kind) $name))}})
Assert-Dd (@($readback.generatedFiles).Count -eq 90 -and (@($readback.generatedFiles.path|Sort-Object)-join '|') -ceq (@($expectedFiles|Sort-Object)-join '|')) 'DD_CELL_CAPTURE_INVENTORY'
foreach($kind in @('portable','opaque')){
    $captureRoot=Join-Path (Split-Path -Parent $cell.report.result.path) $kind
    $actual=@(Get-ChildItem -LiteralPath $captureRoot -Recurse -File)
    Assert-Dd ($actual.Count -eq $admitted[$kind].count) 'DD_CELL_CAPTURE_INVENTORY'
    foreach($name in $admitted[$kind].files.Keys){Assert-Dd ([Linq.Enumerable]::SequenceEqual[byte]([byte[]]$admitted[$kind].files[$name],[IO.File]::ReadAllBytes((Join-Path $captureRoot $name)))) 'DD_CELL_CAPTURE_CHANGED'}
}
Assert-MultiReferenceBoundFile $cell.transportControls.result
$null=Assert-MrTransportSet $PreparedInputs $readback.reports.path $cell.cell $bindings.apk.sha256 (Split-Path -Parent $cell.transportControls.result.path) $true
@{schema='multireference-actual-cell-lineage-readback-v1';passed=$true;cell=$cell.cell;cellResult=(Get-FileRecord $cellPath);nativeController=(Get-FileRecord $NativeControllerReceipt);sourceBindings=$lineage.sourceBindings+$parent.records;owner=$bindings.owner;apk=$bindings.apk;rows=89;operations=146;creationCalls=71;verificationCalls=75;explicitConstructorChecks=$admitted.assessment.explicitConstructorChecks;portableFiles=87;opaqueFiles=3;transportNegatives=14;releaseQualified=$false}|ConvertTo-Json -Depth 30
