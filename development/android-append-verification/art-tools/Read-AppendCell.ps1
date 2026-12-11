param([Parameter(Mandatory)][string]$PreparedInputs,[Parameter(Mandatory)][string]$CellResult,[Parameter(Mandatory)][string]$NativeControllerReceipt)
. "$PSScriptRoot/Append-ReadbackFunctions.ps1"
$context=Get-AppendArtContext $PreparedInputs
$cellPath=ASdkContained $CellResult (Join-Path $context.build 'execution') 'APPEND_CELL_RESULT_PATH'
$directory=Split-Path -Parent $cellPath;$cell=Read-AppendArtJson $cellPath
Ar-Require ((Ar-True $cell.passed) -and (Ar-True $cell.actualAndroidExecution) -and (Ar-True $cell.ownerBeforeAndAfter) -and $cell.releaseQualified -is [bool] -and !$cell.releaseQualified) 'APPEND_CELL_RESULT'
$bindings=Read-AppendArtJson "$directory/input-bindings.json"
$lineage=Read-AppendCellLineage $directory $context $cell.cell $bindings.apk.sha256
$arguments=@('-NoLogo','-NoProfile','-File',"$PSScriptRoot/Run-Cell.ps1",'-Cell',$cell.cell,'-PackagingReadback',$bindings.packaging.path,'-SdkAssessment',$bindings.sdk.path,'-OwnerFile',$bindings.owner.path,'-DestinationDirectory',$directory,'-PreparedInputs',([IO.Path]::GetFullPath($PreparedInputs)))
$parent=Read-AppendSdkParentController $NativeControllerReceipt $arguments
Ar-Require ($parent.pid -eq $lineage.parentPid -and $cell.nativeParentPid -eq $parent.pid -and $cell.nativeParentStartTicksUtc -eq $lineage.parentStartTicks) 'APPEND_CELL_ACTUAL_PARENT'
$returned=Convert-AppendReportJson $parent.stdout
Ar-Require ((Ar-True $returned.passed) -and $returned.cell -ceq $cell.cell -and $returned.result.sha256 -ceq (ASdkHash $cellPath) -and [IO.Path]::GetFullPath($returned.result.path) -ieq $cellPath) 'APPEND_CELL_PARENT_STREAM'
$post=Assert-AppendCellPostprocessing $cell.report.result $lineage $context $cell.cell $bindings.apk.sha256 $cell.transportControls.result
$readback=$post.saved.readback;$report=$post.saved.report;$admitted=$post.saved.admitted
$result=@{schema='append-android-cell-v1';passed=$true;cell=$cell.cell;cellResult=ASdkRecord $cellPath;nativeController=ASdkRecord $NativeControllerReceipt;sourceBindings=$lineage.sourceBindings+$parent.records;preparedContext=$context.sourceConfig;preparation=$context.preparation;packaging=$context.packaging;sdk=$context.sdk;owner=$bindings.owner;apk=$bindings.apk;reports=$readback.reports;observations=$readback.observations;portableArchive=$readback.portableArchive;opaqueArchive=$readback.opaqueArchive;generatedFiles=$readback.generatedFiles;captureRoot=Split-Path -Parent $readback.reports.path;rows=43;creationCalls=35;verificationCalls=53;publicCalls=88;portableDocuments=17;opaqueDocuments=1;signatures=36;references=70;portableFiles=68;opaqueFiles=4;transportNegatives=14;nativeParentPid=$parent.pid;nativeParentStartTicksUtc=$lineage.parentStartTicks;independentCrypto='PENDING';trust='NOT_ASSESSED';releaseQualified=$false}
$result|ConvertTo-Json -Depth 35
