if ($coreResult.schema -cne 'matched-native-reporting-result-v1' -or !$coreResult.completed -or !$coreResult.measurementValid -or $coreResult.newWorkloads -ne 0 -or $coreResult.jacocoReportsReplayed -ne $false -or $coreResult.originalCollectionControllerExitRewritten -ne $false -or $coreResult.classifications.Count -ne 4) { throw 'Actual core/patch reporting admission differs.' }
$coreRoot = Split-Path -Parent $coreResultRecord.path
$coreFreezeRecord = Get-BuildRecord (Join-Path $coreRoot 'preexecution.json')
$coreFreeze = Get-Content -LiteralPath $coreFreezeRecord.path -Raw | ConvertFrom-Json
Assert-AggregateCoreMode $CollectionMode $coreResult $coreFreeze
$runnerInputPath = [IO.Path]::GetFullPath($coreFreeze.inputs.path)
$expectedRunnerInputHash = $coreFreeze.inputs.sha256
$runnerInputs = Get-Content -LiteralPath $runnerInputPath -Raw | ConvertFrom-Json
Initialize-CollectionSourceArchive $SourceArchive $ExpectedSourceArchiveSha256
$runnerRoot = Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner'
. (Resolve-CollectionToolPath (Join-Path $runnerRoot 'Bootstrap.ps1'))
. (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $runnerInputs.repositoryRoot -ReferenceAuditReport $runnerInputs.currentR70Report.path -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
. (Resolve-CollectionToolPath (Join-Path $runnerRoot 'Checks.ps1'))
if ($CollectionMode -ceq 'Normal') { Initialize-RunnerCoverageRegistry $runnerInputs $verificationRegistry }
. (Resolve-CollectionToolPath (Join-Path $runnerRoot 'Primary.ps1'))
. (Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')
Install-CollectionArchiveReaders
$assessmentRecord = $coreResult.collectionAssessment
$collectionAssessment = Get-Content -LiteralPath $assessmentRecord.path -Raw | ConvertFrom-Json
$collectionRoot = Split-Path -Parent $assessmentRecord.path
$reportingBoundFiles = @($coreFreeze.bindings)
$jacocoRoot = Split-Path -Parent (Split-Path -Parent $coreResult.jacocoController.path)
if ($coreFreeze.schema -cne 'matched-native-reporting-freeze-v1' -or $coreFreeze.mode -cne 'Execute' -or $coreFreeze.workloadReplay -ne $false -or $coreFreeze.assessment.sha256 -cne $assessmentRecord.sha256) { throw 'Actual reporter freeze differs.' }
Assert-ReportCollection
$reportGradleInit = $coreFreeze.PSObject.Properties['externalGradleInit']?.Value
if ($null -ne $reportGradleInit) {
    $initBindings = @($reportingBoundFiles | Where-Object path -CEQ $reportGradleInit.path)
    if ($initBindings.Count -ne 1 -or $initBindings[0].sha256 -cne $reportGradleInit.sha256 -or
        $initBindings[0].bytes -ne $reportGradleInit.bytes) {
        throw 'The reporting Gradle init script is missing from the frozen inputs.'
    }
    Bind-AggregateRecord $reportGradleInit
}
$null = Admit-JacocoController $reportGradleInit
Read-AggregateIntegrityControls $coreResult.nativeControls $false
foreach ($record in @($coreResultRecord, $coreFreezeRecord, $coreFreeze.inputs, $coreFreeze.assessment, $coreFreeze.tools, $script:CollectionArchiveRecord)) { if ($null -ne $record) { Bind-AggregateRecord $record } }
foreach ($relative in @('tooling/verification-build/Aggregate-Mode.ps1', 'tooling/verification-build/Aggregate-CoreReadback.ps1', 'tooling/verification-build/Aggregate-NativeReadback.ps1', 'tooling/verification-build/Collection-Parent.ps1', 'tooling/verification-build/Collection-SourceArchive.ps1', 'tooling/verification-build/Report-CoverageInputs.ps1', 'tooling/verification-build/Read-CollectionIdentity.ps1', 'tooling/coverage-reporting/Common.ps1', 'tooling/coverage-reporting/Native-Summary.ps1', 'tooling/coverage-reporting/Patch-Ownership.ps1')) { Bind-AggregateRecord (Get-BuildRecord (Join-Path $runnerInputs.repositoryRoot $relative)) }
$moduleRows = [Collections.Generic.List[object]]::new()
$identityRows = [ordered]@{ core = $runnerInputs.identities.core; vendor = $runnerInputs.identities.vendor }

# Each existing reporter guard is reused in a local scope; no reports or tests are executed.
& {
    . (Join-Path $runnerInputs.repositoryRoot 'tooling/coverage-reporting/Common.ps1')
    Initialize-ReportingContext (Split-Path -Parent $runnerInputs.identities.core.path) (Join-Path $coreRoot 'ownership-inputs.json')
    Bind-AggregateRecord (Get-BuildRecord (Join-Path $coreRoot 'ownership-inputs.json'))
    $tools = Get-Content -LiteralPath $coreFreeze.tools.path -Raw | ConvertFrom-Json
    foreach ($row in $coreResult.classifications) {
        $counters = NativeSummary $row.xml.path $row.kind $row.engine
        $process = Read-AggregateNative $row.process $(if ($row.engine -ceq 'INTELLIJ') { @(0, 1) } else { @(0) })
        $summary = [IO.Path]::ChangeExtension($row.xml.path, 'properties')
        if ($row.engine -ceq 'INTELLIJ') {
            $classpath = (@(Get-CallerRuntimePools 'legacy' | ForEach-Object path) + @($runnerInputs.productJar.path) + @($runnerInputs.runtimeJars | ForEach-Object path) + @($tools.intellijLibraries | ForEach-Object path)) -join [IO.Path]::PathSeparator
            $receipts = @($verificationRegistry.groups | ForEach-Object { Join-Path $collectionRoot ('receipts/INTELLIJ/' + $row.kind + '-' + $_.group + '.properties') })
            Assert-AggregateReporterArguments $process (@('-Xmx256m', '-XX:ActiveProcessorCount=1', '-cp', $classpath, 'kotlinxmlsigner.verification.coverage.CoverageReportMain', $identityRows[$row.kind].path, $row.xml.path, $summary) + $receipts)
        }
        $moduleRows.Add((Admit-AggregateClassification $row $identityRows[$row.kind] $counters $process $summary))
    }
}
