#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Inputs,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedInputSha256,
    [Parameter(Mandatory)][string]$CollectionDirectory,
    [Parameter(Mandatory)][string]$Assessment,
    [Parameter(Mandatory)][string]$CompilerInputs,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCompilerInputsSha256,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$RuntimeManifest,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedRuntimeManifestSha256,
    [switch]$Execute
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/Interop-DetachedCollectionChecks.ps1"
. "$PSScriptRoot/../verification-runner/ArgumentFile.ps1"
Require-InteropEnveloping (!$Execute -or (![string]::IsNullOrWhiteSpace($RuntimeManifest) -and $ExpectedRuntimeManifestSha256 -cmatch '^[a-f0-9]{64}$')) 'DD_ORACLE_EXECUTION_REQUIRES_FORMAL_RUNTIME_PIN'
$state = Get-InteropDetachedCollectionState $Inputs $ExpectedInputSha256 $CollectionDirectory $Assessment
$compiler = Get-InteropEnvelopingCompilerState $CompilerInputs $ExpectedCompilerInputsSha256 $RuntimeManifest $ExpectedRuntimeManifestSha256
if ($null -ne $compiler.quality) {
    Require-InteropEnveloping ((Same-InteropEnvelopingPath $compiler.quality.java.path $state.inputs.java.path) -and $compiler.quality.java.sha256 -ceq $state.inputs.java.sha256) 'DD_ORACLE_QUALIFIED_JAVA_DIFFERS'
}
$output = Assert-InteropDetachedOutput $OutputDirectory $state.inputs
$closure = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($record in @($state.records) + @($compiler.records) + @((Get-InteropEnvelopingRecord $PSCommandPath), (Get-InteropEnvelopingRecord "$PSScriptRoot/Interop-DetachedCollectionChecks.ps1"), (Get-InteropEnvelopingRecord "$PSScriptRoot/Interop-EnvelopingCollectionChecks.ps1"), (Get-InteropEnvelopingRecord "$PSScriptRoot/Common.ps1"), (Get-InteropEnvelopingRecord "$PSScriptRoot/../verification-runner/ArgumentFile.ps1"))) {
    if ($closure.ContainsKey($record.path)) { Require-InteropEnveloping ($closure[$record.path].sha256 -ceq $record.sha256) 'DD_ORACLE_INPUT_IDENTITY_CONFLICT' } else { $closure.Add($record.path, $record) }
}
function Assert-InteropDetachedFrozenInputs {
    foreach ($record in $closure.Values) { $null = Assert-InteropEnvelopingRecord $record '' ($record.bytes -eq 0) }
}
Assert-InteropDetachedFrozenInputs
$lineageControls = Test-InteropDetachedLineage $state
Assert-InteropDetachedFrozenInputs
[void][IO.Directory]::CreateDirectory($output)
$outputTag = ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($output))).ToLowerInvariant()).Substring(0, 16)
$datasets = @(foreach ($context in $state.contexts) {
    $directory = Join-Path $output $context.engine
    $observationDirectory = Join-Path $directory 'observations'
    $admissionDirectory = Join-Path $compiler.interopRoot ('build/full-detached-' + $outputTag + '-' + $context.engine.ToLowerInvariant())
    Require-InteropEnveloping (!(Test-Path -LiteralPath $admissionDirectory)) 'DD_ORACLE_PRESERVE_PREVIOUS_ADMISSION'
    [pscustomobject][ordered]@{
        engine = $context.engine; captureRoot = (Join-Path $context.report.wireDirectory 'portable'); collectorProcessIdentity = $context.processIdentity
        collectorNative = $context.nativeRecord; collectorLaunch = $context.launchRecord; collectorReport = $context.reportRecord
        fixtureManifest = $context.report.fixtureManifest; actualKeyUsage = $context.report.actualUsage; publicFiles = @($context.report.captures | ForEach-Object { $_.xml; $_.publicKey; $_.resource; $_.uriFile })
        directory = $directory; controllerDirectory = (Join-Path $directory 'controller'); observationDirectory = $observationDirectory; admissionDirectory = $admissionDirectory
        arguments = @('-Xmx256m', '-XX:ActiveProcessorCount=1', '-cp', $compiler.classpath, 'kotlinxmlsigner.laboratory.ecdsainterop.DetachedOracleMain', (Join-Path $context.report.wireDirectory 'portable'), $observationDirectory, 'PORTABLE40', $state.publicDeclaration.record.path, $state.publicDeclaration.record.sha256)
    }
})
Write-BuildJson "$output/lineage-controls.json" $lineageControls
$normalScope = Get-InteropNormalCollectionScope $state.inputRecord.path $state.inputRecord.sha256
Write-BuildJson "$output/preexecution.json" ([ordered]@{
    schema = 'kxs-independent-detached-collection-preexecution-v1'; scope = "CURRENT_NORMAL_$($normalScope.name)_DETACHED_CAPTURES_ONLY"; oracleMode = 'PORTABLE40'
    inputs = $state.inputRecord; collection = $state.assessmentRecord; parentPid = $state.parentPid; compilerInputs = $compiler.compilerRecord; oracleQuality = $compiler.quality
    datasets = $datasets; publicFixtureDeclaration = $state.publicDeclaration.record; detachedParity = $state.parity; expectedNativeProcesses = 2; expectedRows = 240; expectedBooleanChecks = 720; expectedNegativeWarnings = 560; expectedReaderControls = 24
    lineageControls = (Get-InteropEnvelopingRecord "$output/lineage-controls.json"); boundInputs = @($closure.Values | Sort-Object path); executeRequested = [bool]$Execute
    privateKeyFilesCopied = 0; signingRecreated = $false; collectorReplayed = $false; archivedSourcesUsed = $false; hostNotExecutedCase = 'DD192'; releaseQualified = $false
})
if (!$Execute) {
    Write-BuildJson "$output/result.json" @{ schema = 'kxs-independent-detached-collection-preflight-v1'; passed = $true; lineageRevalidated = $true; compilerClosure = 'SEVENTEEN_SOURCES_FIFTY_SEVEN_RESOURCES_TWO_DEPENDENCIES'; formalRuntimeQualified = ($null -ne $compiler.quality); datasets = 2; nativeProcessesStarted = 0; oracleExecuted = $false; preexecution = (Get-InteropEnvelopingRecord "$output/preexecution.json"); releaseQualified = $false }
    Write-Output 'DETACHED_COLLECTION_PREFLIGHT_IO_PASS_NO_ORACLE_EXECUTED'
    return
}
Require-InteropEnveloping ($env:JAVA_TOOL_OPTIONS -ceq ('-Djdk.net.unixdomain.tmpdir=' + $state.inputs.socketDirectory)) 'DD_ORACLE_EXPLICIT_SOCKET_ENVIRONMENT_REQUIRED'
$results = [Collections.Generic.List[object]]::new()
$oracleBindings = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($dataset in $datasets) {
    Assert-InteropDetachedFrozenInputs
    [void][IO.Directory]::CreateDirectory($dataset.directory)
    $argumentTransport = Write-JdkArgumentFile $dataset.arguments (Join-Path $dataset.directory 'java.args')
    $native = Invoke-VerificationChild $state.inputs.java.path @('@' + $argumentTransport.path) $dataset.controllerDirectory 120
    Require-InteropEnveloping ($native.nativeExit -eq 0 -and $native.exited -is [bool] -and $native.exited -and $native.timedOut -is [bool] -and !$native.timedOut -and $native.passed -is [bool] -and !$native.passed -and $native.warnings.Count -eq 280) 'DD_ORACLE_ACTUAL_NATIVE0_EXPECTED_GENERIC_FALSE_REQUIRED'
    $nativeRecord = Get-InteropEnvelopingRecord (Join-Path $dataset.controllerDirectory 'result.json')
    $readerOutput = (& (Join-Path $compiler.interopRoot 'tools/Read-Detached.ps1') -Mode PORTABLE40 -PublicFixtureDeclaration $state.publicDeclaration.record.path -ExpectedPublicFixtureDeclarationSha256 $state.publicDeclaration.record.sha256 -CaptureRoot $dataset.captureRoot -ObservationDirectory $dataset.observationDirectory -ControllerDirectory $dataset.controllerDirectory -CompilerInputs $compiler.compilerRecord.path -ExpectedCompilerInputsSha256 $compiler.compilerRecord.sha256 -RuntimeManifest $compiler.quality.runtime.path -ExpectedRuntimeManifestSha256 $compiler.quality.runtime.sha256 -ExpectedNativeResultSha256 $nativeRecord.sha256 -SocketDirectory $state.inputs.socketDirectory -OutputDirectory $dataset.admissionDirectory | Out-String) | ConvertFrom-Json
    Require-InteropEnveloping ($readerOutput.passed -is [bool] -and $readerOutput.passed -and $readerOutput.originalGenericPassed -is [bool] -and !$readerOutput.originalGenericPassed -and $readerOutput.rows -eq 120 -and $readerOutput.nativeBooleanChecks -eq 360 -and $readerOutput.expectedNegativeWarnings -eq 280 -and $readerOutput.ioControls -eq 12) 'DD_ORACLE_STRICT_ADMISSION_REQUIRED'
    $admission = Assert-InteropEnvelopingRecord $readerOutput.assessment (Join-Path $dataset.admissionDirectory 'assessment.json')
    $admittedObservation = Get-Content -LiteralPath $admission.path -Raw | ConvertFrom-Json -DateKind String
    foreach ($record in @($admittedObservation.bindings) + @($admission)) {
        $actual = Assert-InteropEnvelopingRecord $record '' ($record.bytes -eq 0)
        if ($oracleBindings.ContainsKey($actual.path)) { Require-InteropEnveloping ($oracleBindings[$actual.path].sha256 -ceq $actual.sha256) 'DD_ORACLE_OUTPUT_IDENTITY_CONFLICT' } else { $oracleBindings.Add($actual.path, $actual) }
    }
    $context = @($state.contexts | Where-Object engine -CEQ $dataset.engine)[0]
    Require-InteropEnveloping ($admittedObservation.controls.Count -eq 12 -and @($admittedObservation.controls|Where-Object {$_.passed -isnot [bool] -or !$_.passed -or $_.nativeExecuted -isnot [bool] -or $_.nativeExecuted -or $_.cryptoCaseCredit -ne 0 -or $_.originalFilesRewritten -isnot [bool] -or $_.originalFilesRewritten}).Count -eq 0 -and (($admittedObservation.controls.id) -join ',') -ceq ((1..12|ForEach-Object{'DR{0:D3}' -f $_}) -join ',')) 'DD_ORACLE_EXACT_READER_CONTROLS_REQUIRED'
    $transportControls=@{schema='kxs-independent-detached-reader-controls-binding-v1';passed=$true;engine=$dataset.engine;sourceAssessment=$admission;negativeControls=12;cases=$admittedObservation.controls;readerControlsReexecutedByBridge=$false;nativeProcessesStarted=0;cryptographicCaseCredit=0;coverageCredit=0;originalGenericOutcomeRewritten=$false}
    Write-BuildJson (Join-Path $dataset.directory 'transport-controls.json') $transportControls
    $controlRecord = Get-InteropEnvelopingRecord (Join-Path $dataset.directory 'transport-controls.json')
    $oracleBindings.Add($controlRecord.path, $controlRecord)
    $results.Add([pscustomobject][ordered]@{ engine = $dataset.engine; collectorProcessIdentity = $dataset.collectorProcessIdentity; captureRoot = $dataset.captureRoot; fixtureManifest = $dataset.fixtureManifest; actualKeyUsage = $dataset.actualKeyUsage; originalNativeResult = $nativeRecord; originalGenericPassed = $false; originalGenericOutcomeRewritten = $false; argumentFile = (Get-InteropEnvelopingRecord $argumentTransport.path); strictAdmission = $admission; transportControls = (Get-InteropEnvelopingRecord (Join-Path $dataset.directory 'transport-controls.json')); rows = 120; nativeBooleanChecks = 360; expectedNegativeWarnings = 280; nativeProcessesStarted = 1 })
    Assert-InteropDetachedFrozenInputs
}
$after = Get-InteropDetachedCollectionState $Inputs $ExpectedInputSha256 $CollectionDirectory $Assessment
Require-InteropEnveloping ($after.assessmentRecord.sha256 -ceq $state.assessmentRecord.sha256 -and $after.inputRecord.sha256 -ceq $state.inputRecord.sha256) 'DD_ORACLE_COLLECTION_CHANGED_DURING_EXECUTION'
$afterCompiler = Get-InteropEnvelopingCompilerState $CompilerInputs $ExpectedCompilerInputsSha256 $RuntimeManifest $ExpectedRuntimeManifestSha256
Require-InteropEnveloping ($afterCompiler.quality.sourceFingerprint -ceq $compiler.quality.sourceFingerprint -and $afterCompiler.quality.classesFingerprint -ceq $compiler.quality.classesFingerprint) 'DD_ORACLE_QUALITY_CHANGED_DURING_EXECUTION'
Assert-InteropDetachedFrozenInputs
foreach ($record in $oracleBindings.Values) { $null = Assert-InteropEnvelopingRecord $record '' ($record.bytes -eq 0) }
Write-BuildJson "$output/result.json" ([ordered]@{
    schema = 'kxs-independent-detached-collection-interop-v1'; passed = $true; collectionMode = 'Normal'; oracleMode = 'PORTABLE40'; publicFixtureDeclaration = $state.publicDeclaration.record; collection = $state.assessmentRecord; runnerInputs = $state.inputRecord
    parentPid = $state.parentPid; currentFullLineageRevalidated = $true; oracleQuality = $compiler.quality; compilerInputs = $compiler.compilerRecord; datasets = $results.ToArray()
    datasetCount = 2; originalCaptures = 80; mutationRows = 160; oracleRows = 240; nativeBooleanChecks = 720; classifiedExpectedNegativeWarnings = 560; oracleTransportNegativeControls = 24
    nativeProcessesStarted = 2; collectorReplayed = $false; originalGenericOutcomesRewritten = $false; privateKeyFilesCopied = 0; signingRecreated = $false; archivedSourcesUsed = $false
    boundInputs = @($closure.Values | Sort-Object path); boundOracleOutputs = @($oracleBindings.Values | Sort-Object path); lineageControls = (Get-InteropEnvelopingRecord "$output/lineage-controls.json"); preexecution = (Get-InteropEnvelopingRecord "$output/preexecution.json")
    hostNotExecutedCase = 'DD192'; trustAssessed = $false; coverageAssessed = $false; AndroidOracleExecuted = $false; releaseQualified = $false
})
Write-Output 'DETACHED_CURRENT_FULL_LINEAGE_TWO_ORACLES_ROWS240_BOOLEANS720_EXPECTED_WARNINGS560_PASS'
