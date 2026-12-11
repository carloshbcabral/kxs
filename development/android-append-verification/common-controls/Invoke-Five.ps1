#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$PreparedInputs,
    [Parameter(Mandatory)][string]$ArtStageResult,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedArtStageSha256,
    [Parameter(Mandatory)][string]$HostJavaToolOptions,
    [Parameter(Mandatory)][string]$DestinationDirectory
)
. "$PSScriptRoot/Envelope.ps1"
$context=Get-AppendArtContext $PreparedInputs
$stageRecord=ASdkRecord $ArtStageResult
CRequire ($stageRecord.sha256 -ceq $ExpectedArtStageSha256) 'APPEND_COMMON_STAGE_PIN'
$stage=Read-AppendArtJson $stageRecord.path
CRequire ($stage.schema -ceq 'append-art-stage-result-v1' -and (ASdkTrue $stage.completed) -and $stage.cells.Count -eq 4 -and $stage.nativeParents.Count -eq 4 -and $stage.closures.Count -eq 2 -and $stage.closureParents.Count -eq 2) 'APPEND_COMMON_CURRENT_STAGE'
ASdkCheck $stage.configuration
. "$PSScriptRoot/../art-orchestration/AppendArt-Common.ps1"
$config=Read-AppendArtConfig $stage.configuration.path $stage.configuration.sha256
CRequire ($config.context.sha256 -ceq $context.sourceConfig.sha256 -and $config.prepared.sha256 -ceq (ASdkRecord $PreparedInputs).sha256) 'APPEND_COMMON_CURRENT_CONTEXT'
$out=Assert-NewOutput $DestinationDirectory $context.build
[IO.Directory]::CreateDirectory($out)|Out-Null
$null=& "$PSScriptRoot/../art-tools/Read-AppendFourCells.ps1" -PreparedInputs $PreparedInputs -CellResults $stage.cells -NativeControllerReceipts $stage.nativeParents -ClosureResults $stage.closures -ClosureControllerReceipts $stage.closureParents -DestinationDirectory "$out/four-cell-readback"
$results=@(Invoke-AppendCommon $PreparedInputs 'HOST' '' '' $HostJavaToolOptions "$out/HOST")
foreach($cell in @('api30-debug','api30-r8','api37-debug','api37-r8')){
    $cellMatches=@(foreach($path in $stage.cells){$value=Read-AppendArtJson $path;if($value.cell -ceq $cell){@{path=$path;value=$value}}})
    CRequire ($cellMatches.Count -eq 1) 'APPEND_COMMON_STAGE_CELL'
    $parents=@(foreach($path in $stage.nativeParents){$value=Read-AppendArtJson $path;if($value.pid -eq $cellMatches[0].value.nativeParentPid){$path}})
    CRequire ($parents.Count -eq 1) 'APPEND_COMMON_STAGE_PARENT'
    $results+=Invoke-AppendCommon $PreparedInputs $cell $cellMatches[0].path $parents[0] '' "$out/$cell"
}
$values=@(foreach($record in $results){ASdkCheck $record;$value=Read-AppendArtJson $record.path;CRequire ((ASdkTrue $value.allPassed) -and $value.controlCount -eq 24 -and $value.subprobeCount -eq 35 -and $value.nativeProcessesStarted -eq 0) 'APPEND_COMMON_FIVE_RESULTS';$value})
CRequire ($values.Count -eq 5 -and @($values.cell|Select-Object -Unique).Count -eq 5) 'APPEND_COMMON_FIVE_CONTEXTS'
Save-AppendArt "$out/result.json" @{schema='append-shared-five-context-controls-v1';allPassed=$true;contexts=$results;contextCount=$values.Count;controlCount=[int]($values.controlCount|Measure-Object -Sum).Sum;subprobeCount=[int]($values.subprobeCount|Measure-Object -Sum).Sum;stage=$stageRecord;fourCellReadback=ASdkRecord "$out/four-cell-readback/result.json";newNativeProcesses=0;coverageCredit=0;newProductCryptoOperations=0;independentCrypto='REQUIRES_SEPARATE_ORACLE';releaseQualified=$false}
ASdkRecord "$out/result.json"|ConvertTo-Json -Compress
