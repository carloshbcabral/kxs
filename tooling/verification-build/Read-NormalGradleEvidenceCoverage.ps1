param(
    [Parameter(Mandatory)][string]$Collection,
    [Parameter(Mandatory)][string]$ControllerDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedComparisonSha256,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')
. (Join-Path $PSScriptRoot 'Evidence-ReporterGuard.ps1')

if (Test-Path -LiteralPath $OutputDirectory) { throw 'Preserve the previous evidence readback.' }
$collectionRecord = Get-BuildRecord $Collection
$reports = Join-Path (Split-Path -Parent $collectionRecord.path) 'reports'
$comparisonRecord = Get-BuildRecord (Join-Path $reports 'intellij/engine-comparison.json')
if ($comparisonRecord.sha256 -cne $ExpectedComparisonSha256) {
    throw 'Explicit Gradle evidence comparison pin differs.'
}
$admitted = Get-EvidenceCollection $Collection $ControllerDirectory
$value = $admitted.value
if ($admitted.native.nativeExit -ne 0 -or $null -ne $value.reusedCollectorAdmission -or
    $value.collectorExecutionsInCurrentController -ne 2 * $value.groupsPerEngine) {
    throw 'Normal Gradle evidence requires a successful controller with all fresh collectors.'
}
$completedTasks = @(
    'collectPackagedEvidence', 'intellijEvidenceCoverageReport', 'intellijEvidenceCoverageVerify',
    'jacocoEvidenceCoverageReport', 'coverageEngineComparison'
)
foreach ($task in $completedTasks) {
    $pattern = '(?m)^> Task :evidence-verification:' + $task + '\r?$'
    if ([regex]::Matches($admitted.native.stdout, $pattern).Count -ne 1) {
        throw "Normal Gradle evidence task did not execute once: $task"
    }
}

$summary = Get-BuildRecord (Join-Path $reports 'intellij/evidence.properties')
$primaryXml = Get-BuildRecord (Join-Path $reports 'intellij/evidence.xml')
$primaryLog = Get-BuildRecord (Join-Path $reports 'intellij/evidence-report.log')
$reportStatus = Get-BuildRecord (Join-Path $reports 'intellij/evidence-report-status.properties')
$comparativeXml = Get-BuildRecord (Join-Path $reports 'jacoco/evidence.xml')
$status = Read-EvidenceProperties $reportStatus.path
if ($status.Count -ne 8 -or $status.schema -cne 'coverage-reporter-result-v1' -or
    $status.kind -cne 'evidence' -or $status.nativeExit -cne '0' -or $status.classification -cne 'PASS' -or
    $status.identitySha256 -cne $value.identity.sha256 -or $status.xmlSha256 -cne $primaryXml.sha256 -or
    $status.summarySha256 -cne $summary.sha256 -or $status.logSha256 -cne $primaryLog.sha256) {
    throw 'Gradle evidence reporter status disagrees with its files.'
}
$options = @([IO.File]::ReadAllLines($primaryLog.path) | Where-Object { $_ -cmatch '^Picked up JAVA_TOOL_OPTIONS:' })
if ($options.Count -ne 1 -or $options[0] -cnotmatch '^Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=(\S+)$') {
    throw 'Gradle evidence reporter socket option differs.'
}
$primary = Get-EvidenceReporterClassification 'INTELLIJ' $value.identity.path $primaryXml.path $primaryLog.path $Matches[1] 0 $summary.path -GradleLog
$comparative = Get-EvidenceNativeSummary $comparativeXml.path $value.identity.path
$comparison = Get-Content -LiteralPath $comparisonRecord.path -Raw | ConvertFrom-Json -AsHashtable
if ($comparison.schema -cne 'coverage-engine-comparison-v1' -or $comparison.kind -cne 'evidence' -or
    $comparison.completed -ne $true -or $comparison.identitySha256 -cne $value.identity.sha256 -or
    $comparison.jacocoXmlSha256 -cne $comparativeXml.sha256 -or $comparison.corpora.Count -ne $value.groupsPerEngine) {
    throw 'Gradle evidence comparison scope or identity differs.'
}
for ($index = 0; $index -lt $value.groupsPerEngine; $index++) {
    $corpus = $comparison.corpora[$index]
    $primaryRun = $value.intellij[$index]
    $comparativeRun = $value.jacoco[$index]
    $primaryReceipt = Read-EvidenceProperties $primaryRun.receipt.path
    $comparativeReceipt = Read-EvidenceProperties $comparativeRun.receipt.path
    if ($corpus.matrix -cne $primaryRun.matrix -or $corpus.matrix -cne $comparativeRun.matrix -or
        $corpus.ids.Count -ne $primaryRun.cases -or $corpus.ids.Count -ne $comparativeRun.cases -or
        ($corpus.ids -join ',') -cne $primaryReceipt.corpusIds -or
        $primaryReceipt.corpusIds -cne $comparativeReceipt.corpusIds) {
        throw 'Gradle evidence comparison workload differs.'
    }
}
$fields = Read-EvidenceProperties $summary.path
if ($comparison.intellij.Count -ne $fields.Count) { throw 'Gradle primary summary field set differs.' }
foreach ($key in $fields.Keys) {
    if ($comparison.intellij[$key] -cne $fields[$key]) { throw 'Gradle primary summary differs.' }
}
foreach ($unit in @('line', 'branch')) {
    $counters = $comparison.jacoco[$unit.ToUpperInvariant()]
    if ($counters.covered -ne $comparative[$unit + 'Covered'] -or
        [bigint]$counters.covered + [bigint]$counters.missed -ne $comparative[$unit + 'Total']) {
        throw 'Gradle comparative native counters differ.'
    }
}
$bindings = @($collectionRecord, $admitted.controller, $value.identity, $comparisonRecord, $summary, $primaryXml,
    $primaryLog, $reportStatus, $comparativeXml, (Get-BuildRecord $PSCommandPath)) + $admitted.files
foreach ($scriptName in @('Evidence-Collection.ps1', 'Evidence-Common.ps1', 'Evidence-ReporterGuard.ps1')) {
    $bindings += Get-BuildRecord (Join-Path $PSScriptRoot $scriptName)
}
foreach ($record in $bindings) { Assert-EvidenceRecord $record }
Write-BuildJson (Join-Path $OutputDirectory 'result.json') @{
    schema = 'normal-gradle-evidence-coverage-readback-v1'
    passed = $true
    groupsPerEngine = $value.groupsPerEngine
    casesPerEngine = $value.casesPerEngine
    identity = $value.identity
    primary = $primary
    comparative = $comparative
    bindings = $bindings
    nativeProcessesStarted = 0
}
Write-Output 'NORMAL_GRADLE_EVIDENCE_COVERAGE_READBACK_PASSED'
