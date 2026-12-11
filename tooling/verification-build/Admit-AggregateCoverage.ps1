param(
    [Parameter(Mandatory)][string]$CoreReport,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCoreReportSha256,
    [Parameter(Mandatory)][string]$EvidenceReport,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedEvidenceReportSha256,
    [ValidateSet('Normal', 'IO')][string]$CollectionMode = 'Normal',
    [string]$SourceArchive,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedSourceArchiveSha256,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Aggregate-Mode.ps1')
Assert-AggregateModeInputs $CollectionMode $SourceArchive $ExpectedSourceArchiveSha256
. (Join-Path $PSScriptRoot 'Collection-SourceArchive.ps1')
. (Join-Path $PSScriptRoot 'Report-CoverageInputs.ps1')
. (Join-Path $PSScriptRoot 'Collection-Parent.ps1')
. (Join-Path $PSScriptRoot 'Aggregate-NativeReadback.ps1')
$coreResultRecord = Get-BuildRecord $CoreReport
$evidenceResultRecord = Get-BuildRecord $EvidenceReport
if ($coreResultRecord.sha256 -cne $ExpectedCoreReportSha256 -or $evidenceResultRecord.sha256 -cne $ExpectedEvidenceReportSha256) { throw 'Explicit native reporting result pin differs.' }
$coreResult = Get-Content -LiteralPath $coreResultRecord.path -Raw | ConvertFrom-Json
$evidenceResult = Get-Content -LiteralPath $evidenceResultRecord.path -Raw | ConvertFrom-Json
if ($evidenceResult.schema -cne 'packaged-evidence-native-reporting-result-v1' -or !$evidenceResult.completed -or !$evidenceResult.measurementValid -or $evidenceResult.newWorkloads -ne 0 -or $evidenceResult.privateCoverageResultsTransferred -ne $false -or $evidenceResult.ownedClasses -ne 92 -or $evidenceResult.sourceFiles -ne 41 -or $evidenceResult.callerSources -ne 63 -or $evidenceResult.classifications.Count -ne 2) { throw 'Actual evidence reporting admission differs.' }
Assert-AggregateRows @(@($coreResult.classifications) + @($evidenceResult.classifications))
. (Join-Path $PSScriptRoot 'Aggregate-CoreReadback.ps1')
Bind-AggregateRecord $evidenceResultRecord
foreach ($relative in @('tooling/verification-build/Admit-AggregateCoverage.ps1', 'tooling/verification-build/Evidence-Collection.ps1', 'tooling/verification-build/Evidence-Common.ps1', 'tooling/verification-build/Evidence-ReporterGuard.ps1')) { Bind-AggregateRecord (Get-BuildRecord (Join-Path $runnerInputs.repositoryRoot $relative)) }

$evidenceAdmission = & {
    . (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')
    . (Join-Path $PSScriptRoot 'Evidence-ReporterGuard.ps1')
    Bind-AggregateRecord $evidenceResult.collection
    Bind-AggregateRecord $evidenceResult.preparation
    $prepared = Get-Content -LiteralPath $evidenceResult.preparation.path -Raw | ConvertFrom-Json -AsHashtable
    if ($prepared.collection.sha256 -cne $evidenceResult.collection.sha256 -or !(Same-PrimaryPath $prepared.collectionController (Split-Path -Parent $evidenceResult.collectionController.path))) { throw 'Evidence result/preparation collection/controller binding differs.' }
    foreach ($record in @($prepared.bindings) + @($prepared.tools, $prepared.vendorIdentity, $prepared.vendorIntellijReceipt, $prepared.vendorJacocoReceipt, $prepared.scopeAdaptation.source, $prepared.scopeAdaptation.original, $prepared.initScript, $prepared.java, $prepared.javac) + @($evidenceResult.qaResources)) { Bind-AggregateRecord $record }
    if ($evidenceResult.processes.Count -ne 6 -or @($evidenceResult.processes.path | Sort-Object -Unique).Count -ne 6) { throw 'Evidence native reporting process population differs.' }
    foreach ($record in $evidenceResult.processes) { $null = Read-AggregateNative $record @(0, 1) }
    $admitted = Get-EvidenceCollection $evidenceResult.collection.path $prepared.collectionController
    Assert-AggregateEvidenceMode $CollectionMode $admitted $prepared
    Bind-AggregateRecord $admitted.controller
    $prefixAdmission = $null
    if ($prepared.ContainsKey('reusedNativePrefix') -and $null -ne $prepared.reusedNativePrefix) {
        Bind-AggregateRecord $prepared.reusedNativePrefix
        if ($evidenceResult.reusedNativePrefix.sha256 -cne $prepared.reusedNativePrefix.sha256 -or $evidenceResult.originalPrefixParentExit -ne 1 -or $evidenceResult.originalPrefixParentProcessReceiptPresent -ne $false -or $evidenceResult.newNativeProcesses -ne 4 -or $evidenceResult.reusedNativeProcesses -ne 2) { throw 'Evidence successful-prefix reuse was not preserved explicitly.' }
        $prefixAdmission = Get-Content -LiteralPath $prepared.reusedNativePrefix.path -Raw | ConvertFrom-Json
        if ($prefixAdmission.schema -cne 'packaged-evidence-successful-reporter-prefix-v1' -or !$prefixAdmission.passed -or $prefixAdmission.nativeJobsReused -ne 2 -or $prefixAdmission.originalParentExit -ne 1 -or $prefixAdmission.originalParentProcessReceiptPresent -ne $false -or $prefixAdmission.originalPreparationValue.collection.sha256 -cne $prepared.collection.sha256 -or $prefixAdmission.originalPreparationValue.scopeAdaptation.source.sha256 -cne $prepared.scopeAdaptation.source.sha256) { throw 'Evidence successful-prefix actual-input admission differs.' }
        foreach ($record in @($prefixAdmission.bindings) + @($prefixAdmission.qaResources) + @($prefixAdmission.originalPreparation, $prefixAdmission.qaCompile, $prefixAdmission.intellijNative, $prefixAdmission.intellijXml, $prefixAdmission.intellijSummary, $prefixAdmission.intellijLog, $prefixAdmission.intellijArgumentFile)) { Bind-AggregateRecord $record }
    }
    $identityRows.evidence = $admitted.value.identity
    $tools = Get-Content -LiteralPath $prepared.tools.path -Raw | ConvertFrom-Json
    foreach ($row in $evidenceResult.classifications) {
        if ($row.identity.sha256 -cne $admitted.value.identity.sha256) { throw 'Evidence classification identity differs from the collection.' }
        $process = Read-AggregateNative $row.process $(if ($row.engine -ceq 'INTELLIJ') { @(0, 1) } else { @(0) })
        $summary = if ($row.engine -ceq 'INTELLIJ') { $row.summary.path } else { '' }
        Bind-AggregateRecord $row.diagnostic
        $log = $row.diagnostic.path
        $socketLines = @([IO.File]::ReadAllLines($log) | Where-Object { $_ -cmatch '^Picked up JAVA_TOOL_OPTIONS:' })
        if ($socketLines.Count -ne 1 -or $socketLines[0] -cnotmatch '^Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=([^\s]+)$') { throw 'Evidence reporter selected socket option differs.' }
        $actualSocketDirectory = $Matches[1]
        if (!(Same-PrimaryPath $actualSocketDirectory $runnerInputs.socketDirectory)) { throw 'Evidence reporter selected another socket directory.' }
        $actual = Get-EvidenceReporterClassification $row.engine $row.identity.path $row.xml.path $log $actualSocketDirectory $process.native.nativeExit $summary
        $counters = Get-EvidenceNativeSummary $row.xml.path $row.identity.path
        Assert-AggregateCounters $actual $counters
        if ($row.engine -ceq 'INTELLIJ') {
            Bind-AggregateRecord $row.summary
            $classpath = (@($admitted.manifest.runtimeClasspath) + @($tools.intellijLibraries | ForEach-Object path)) -join [IO.Path]::PathSeparator
            Assert-AggregateReporterArguments $process (@('-Xmx256m', '-XX:ActiveProcessorCount=1', '-cp', $classpath, 'kotlinxmlsigner.verification.coverage.CoverageReportMain', $row.identity.path, $row.xml.path, $summary) + @($admitted.value.intellij | ForEach-Object { $_.receipt.path }))
        } else {
            $taskLines = @($process.native.stdout -split '\r?\n' | Where-Object { $_ -cmatch '^> Task :evidence-verification:readPackagedEvidenceJacoco(?: |$)' })
            if ($taskLines.Count -ne 1 -or $taskLines[0] -cmatch ' (?:UP-TO-DATE|SKIPPED|NO-SOURCE|FROM-CACHE|FAILED)$' -or $process.native.stdout -cmatch '(?m)^> Task :evidence-verification:run[A-Z].*Contracts') { throw 'Evidence actual JaCoCo report-only task scope differs.' }
            $argumentsPath = Join-Path (Split-Path -Parent $row.xml.path) 'arguments.json'
            Bind-AggregateRecord (Get-BuildRecord $argumentsPath)
            $taskArguments = @(Get-Content -LiteralPath $argumentsPath -Raw | ConvertFrom-Json)
            $propertiesPath = Join-Path (Split-Path -Parent $row.xml.path) 'inputs.properties'
            $expectedArguments = @(':evidence-verification:readPackagedEvidenceJacoco', '--init-script', $prepared.initScript.path, ('-PevidenceReadbackProperties=' + $propertiesPath), '--offline', '--no-daemon', '--no-build-cache', '--max-workers=1', '--console=plain', '--warning-mode=fail', '--dependency-verification=strict')
            if (($taskArguments -join "`n") -cne ($expectedArguments -join "`n")) { throw 'Evidence actual JaCoCo strict reporter arguments differ.' }
            Bind-AggregateRecord (Get-BuildRecord $propertiesPath)
            $properties = Read-EvidenceProperties $propertiesPath
            if ($properties.Count -ne 12 -or !(Same-PrimaryPath $properties.classRoot $admitted.identity.classRoot) -or !(Same-PrimaryPath $properties.sourceRoot $admitted.identity.sourceRoot) -or !(Same-PrimaryPath $properties.xml $row.xml.path)) { throw 'Evidence JaCoCo measured class/source/XML properties differ.' }
            for ($index = 0; $index -lt 8; $index++) { if (!(Same-PrimaryPath $properties['trace' + $index] $admitted.value.jacoco[$index].trace.path)) { throw 'Evidence JaCoCo actual trace ordering differs.' } }
            $launchArguments = $process.launch.arguments
            if ($launchArguments.Count -ne 6 -or $launchArguments[0] -cne '-NoLogo' -or $launchArguments[1] -cne '-NoProfile' -or $launchArguments[2] -cne '-File' -or !(Same-PrimaryPath $launchArguments[3] (Join-Path $PSScriptRoot 'Gradle-Child.ps1')) -or $launchArguments[4] -cne '-ArgumentsFile' -or !(Same-PrimaryPath $launchArguments[5] $argumentsPath)) { throw 'Evidence JaCoCo actual owned launcher differs.' }
        }
        $moduleRows.Add((Admit-AggregateClassification $row $row.identity $counters $process $summary))
    }
    Read-AggregateIntegrityControls $evidenceResult.nativeControls $true
    return @{ prepared = $prepared; admitted = $admitted; prefixAdmission = $prefixAdmission }
}

$classNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$coverageScope = Get-ReportCoverageScope
$coreClasses = if ($coverageScope.opc) { $coverageScope.productShape.productClasses } else { 342 }
$ownedCounts = @{ core = $coreClasses; vendor = 8; evidence = 92 }
$expectedDistinctClasses = $ownedCounts.core + $ownedCounts.vendor + $ownedCounts.evidence
foreach ($kind in @('core', 'vendor', 'evidence')) {
    Bind-AggregateRecord $identityRows[$kind]
    $fields = Properties $identityRows[$kind].path
    $keys = @($fields.Keys | Where-Object { $_.StartsWith('class.', [StringComparison]::Ordinal) })
    if ($fields.kind -cne $kind -or $keys.Count -ne $ownedCounts[$kind]) { throw 'Aggregate owned module class population differs.' }
    foreach ($key in $keys) { if (!$classNames.Add($key.Substring(6))) { throw 'Aggregate modules overlap in class ownership.' } }
    foreach ($row in @($moduleRows | Where-Object kind -CEQ $kind)) { Assert-AggregateXmlOwnership $row.xml.path $fields }
}
if ($classNames.Count -ne $expectedDistinctClasses) { throw 'Aggregate distinct owned class population differs.' }
Assert-AggregateRows $moduleRows.ToArray()
if ($coreResult.primaryModulesPassed -ne (@($moduleRows | Where-Object { $_.engine -ceq 'INTELLIJ' -and $_.kind -cne 'evidence' -and !$_.moduleQualified }).Count -eq 0) -or $evidenceResult.primaryModulesPassed -ne (@($moduleRows | Where-Object { $_.engine -ceq 'INTELLIJ' -and $_.kind -ceq 'evidence' -and !$_.moduleQualified }).Count -eq 0)) { throw 'Reporting result primary flag disagrees with its actual module gates.' }
$engineResults = [Collections.Generic.List[object]]::new()
foreach ($engine in @('INTELLIJ', 'JACOCO')) {
    $rows = @($moduleRows | Where-Object engine -CEQ $engine)
    [bigint]$lineCovered = 0; [bigint]$lineTotal = 0; [bigint]$branchCovered = 0; [bigint]$branchTotal = 0
    foreach ($row in $rows) { $lineCovered += [bigint]$row.counters.lineCovered; $lineTotal += [bigint]$row.counters.lineTotal; $branchCovered += [bigint]$row.counters.branchCovered; $branchTotal += [bigint]$row.counters.branchTotal }
    $linePass = $lineCovered * 100 -ge $lineTotal * 95
    $branchPass = $branchCovered * 100 -ge $branchTotal * 90
    $allModulesPass = @($rows | Where-Object moduleQualified -NE $true).Count -eq 0
    $engineResults.Add(@{ engine = $engine; lineCovered = [string]$lineCovered; lineTotal = [string]$lineTotal; branchCovered = [string]$branchCovered; branchTotal = [string]$branchTotal; linePass = $linePass; branchPass = $branchPass; allOwnedModulesPass = $allModulesPass; aggregateNumericPass = $linePass -and $branchPass; qualified = $allModulesPass -and $linePass -and $branchPass })
}

# Three proportional IO mutations validate only this aggregator's new admission boundaries.
$negativeControls = [Collections.Generic.List[object]]::new()
foreach ($mutation in @('MISSING_MODULE', 'DUPLICATE_MODULE', 'ALTERED_COUNTER')) {
    $diagnostic = $null
    try {
        if ($mutation -ceq 'MISSING_MODULE') { Assert-AggregateRows @($moduleRows | Select-Object -SkipLast 1) }
        elseif ($mutation -ceq 'DUPLICATE_MODULE') { $duplicates = @($moduleRows.ToArray()); $duplicates[5] = $duplicates[0]; Assert-AggregateRows $duplicates }
        else { $claim = $coreResult.classifications[0].value | ConvertTo-Json | ConvertFrom-Json; $claim.lineCovered++; Assert-AggregateCounters $claim $moduleRows[0].counters }
    } catch { $diagnostic = $_.Exception.Message }
    $expected = if ($mutation -ceq 'ALTERED_COUNTER') { 'AGGREGATE_XML_COUNTER_MISMATCH' } else { 'AGGREGATE_MODULE_SET_INVALID' }
    if ($diagnostic -cne $expected) { throw 'Aggregate proportional IO control did not reject its exact mutation.' }
    $negativeControls.Add(@{ id = $mutation; passed = $true; diagnostic = $diagnostic; nativeExecuted = $false; behaviorOrCoverageCredit = 0 })
}
Assert-ReportCollection
$null = & { . (Join-Path $PSScriptRoot 'Evidence-Collection.ps1'); Get-EvidenceCollection $evidenceResult.collection.path $evidenceAdmission.prepared.collectionController }
foreach ($record in $aggregateBindings.Values) { Bind-AggregateRecord $record }
$primary = @($engineResults | Where-Object engine -CEQ 'INTELLIJ')[0]
$aggregateOutput = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $aggregateOutput) { throw 'Preserve the previous aggregate admission.' }
$evidenceCollection = Get-Content -LiteralPath $evidenceResult.collection.path -Raw | ConvertFrom-Json
Write-BuildJson (Join-Path $aggregateOutput 'result.json') @{
    schema = 'three-owned-modules-aggregate-coverage-v1'; completed = $true; measurementValid = $true; primaryPassed = $primary.qualified
    requiredLinePercent = 95; requiredBranchPercent = 90; arithmetic = 'BIG_INTEGER_CROSS_MULTIPLICATION'; aggregateCounterEncoding = 'DECIMAL_STRING'
    engines = $engineResults.ToArray(); modules = $moduleRows.ToArray(); ownedClasses = $ownedCounts; distinctOwnedClasses = $classNames.Count
    sameWorkloadsWithinEachModule = $true; groupsPerEngine = @{ core = $coverageScope.groups; vendor = $coverageScope.groups; evidence = 8 }; evidenceCasesPerEngine = 412
    collectionMode = $CollectionMode; coreControllerExit = $collectionAssessment.originalControllerExit; coreControllerExitRewritten = $false; coreAssessment = $assessmentRecord
    evidenceCollection = $evidenceResult.collection; evidenceCollectionController = $evidenceResult.collectionController
    evidenceReconciliation = $(if ($null -ne $evidenceCollection.PSObject.Properties['reconciliation']) { $evidenceCollection.reconciliation } else { $null }); evidenceReusedCollectorAdmission = $(if ($null -ne $evidenceCollection.PSObject.Properties['reusedCollectorAdmission']) { $evidenceCollection.reusedCollectorAdmission } else { $null })
    evidenceReusedReporterPrefix = $(if ($null -ne $evidenceResult.PSObject.Properties['reusedNativePrefix']) { $evidenceResult.reusedNativePrefix } else { $null }); evidenceOriginalReporterPrefixParentExit = $(if ($null -ne $evidenceResult.PSObject.Properties['originalPrefixParentExit']) { $evidenceResult.originalPrefixParentExit } else { $null }); evidenceOriginalReporterPrefixParentReceiptPresent = $(if ($null -ne $evidenceResult.PSObject.Properties['originalPrefixParentProcessReceiptPresent']) { $evidenceResult.originalPrefixParentProcessReceiptPresent } else { $false })
    sourceArchive = $script:CollectionArchiveRecord; coreReport = $coreResultRecord; evidenceReport = $evidenceResultRecord; inputs = @($aggregateBindings.Values | Sort-Object path)
    ioControls = $negativeControls.ToArray(); nativeProcessesStarted = 0; workloadsReplayed = 0; reportersReplayed = 0
    actualNativeIntegrityControls = @{ coreAndPatch = $coreResult.nativeControls; evidence = $evidenceResult.nativeControls; newControlsExecuted = $false }
    coldCIQualified = $false; AndroidEvidenceQualified = $false; allLibraryCapabilitiesPassed = $false; releaseQualified = $false
}
if (!$primary.qualified) { throw 'Valid primary module or aggregate95%/90% gates failed; measurements and comparative failures are preserved.' }
Write-Output "AGGREGATE_CORE${coreClasses}_PATCH8_EVIDENCE92_PRIMARY_PASS_JACOCO_OUTCOMES_PRESERVED_IO_ONLY"
