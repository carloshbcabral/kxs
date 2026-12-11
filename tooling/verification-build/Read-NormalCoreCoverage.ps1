param(
    [Parameter(Mandatory)][string]$CoreReport,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCoreReportSha256,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Aggregate-Mode.ps1')
. (Join-Path $PSScriptRoot 'Collection-SourceArchive.ps1')
. (Join-Path $PSScriptRoot 'Report-CoverageInputs.ps1')
. (Join-Path $PSScriptRoot 'Collection-Parent.ps1')
. (Join-Path $PSScriptRoot 'Aggregate-NativeReadback.ps1')

$CollectionMode = 'Normal'
$SourceArchive = ''
$ExpectedSourceArchiveSha256 = ''
$coreResultRecord = Get-BuildRecord $CoreReport
if ($coreResultRecord.sha256 -cne $ExpectedCoreReportSha256) {
    throw 'Explicit native reporting result pin differs.'
}
if (Test-Path -LiteralPath $OutputDirectory) { throw 'Preserve the previous core readback.' }
$coreResult = Read-ReportJson $coreResultRecord.path
. (Join-Path $PSScriptRoot 'Aggregate-CoreReadback.ps1')

$expected = @('INTELLIJ/core', 'INTELLIJ/vendor', 'JACOCO/core', 'JACOCO/vendor')
$actual = @($moduleRows | ForEach-Object { $_.engine + '/' + $_.kind } | Sort-Object)
if (($actual -join ',') -cne ($expected -join ',')) { throw 'Core report module set differs.' }
foreach ($kind in $identityRows.Keys) {
    $fields = Properties $identityRows[$kind].path
    if ($fields.kind -cne $kind) { throw 'Core report identity kind differs.' }
    foreach ($row in $moduleRows | Where-Object kind -CEQ $kind) {
        Assert-AggregateXmlOwnership $row.xml.path $fields
    }
}
$primary = @($moduleRows | Where-Object engine -CEQ 'INTELLIJ')
if ($coreResult.primaryModulesPassed -ne $true -or @($primary | Where-Object moduleQualified -NE $true).Count -ne 0) {
    throw 'Core and maintained-parser primary module gates must pass.'
}
Bind-AggregateRecord (Get-BuildRecord $PSCommandPath)
foreach ($record in $aggregateBindings.Values) { Assert-ReportRecord $record }
Write-BuildJson (Join-Path $OutputDirectory 'result.json') @{
    schema = 'normal-core-coverage-readback-v1'
    passed = $true
    collectionMode = $CollectionMode
    groupsPerEngine = $collectionAssessment.groupsPerEngine
    casesPerEngine = $collectionAssessment.enumeratedCasesPerEngine
    coreControllerExit = $collectionAssessment.originalControllerExit
    coreReport = $coreResultRecord
    coreAssessment = $assessmentRecord
    modules = $moduleRows.ToArray()
    bindings = @($aggregateBindings.Values | Sort-Object path)
    nativeProcessesStarted = 0
}
Write-Output 'NORMAL_CORE_AND_PARSER_COVERAGE_READBACK_PASSED'
