#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Inputs,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedInputSha256,
    [Parameter(Mandatory)][string]$CollectionDirectory,
    [Parameter(Mandatory)][string]$Assessment,
    [Parameter(Mandatory)][string]$CompilerInputs,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCompilerInputsSha256,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$RuntimeManifest,
    [string]$ExpectedRuntimeManifestSha256,
    [switch]$Execute
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/Interop-EnvelopingCollectionChecks.ps1"
. "$PSScriptRoot/../verification-runner/ArgumentFile.ps1"
Require-InteropEnveloping (!$Execute -or (![string]::IsNullOrWhiteSpace($RuntimeManifest) -and $ExpectedRuntimeManifestSha256 -cmatch '^[a-f0-9]{64}$')) 'EE_ORACLE_EXECUTION_REQUIRES_FORMAL_RUNTIME_PIN'
$state = Get-InteropEnvelopingCollectionState $Inputs $ExpectedInputSha256 $CollectionDirectory $Assessment
$compiler = Get-InteropEnvelopingCompilerState $CompilerInputs $ExpectedCompilerInputsSha256 $RuntimeManifest $ExpectedRuntimeManifestSha256
if ($null -ne $compiler.quality) {
    Require-InteropEnveloping ((Same-InteropEnvelopingPath $compiler.quality.java.path $state.inputs.java.path) -and $compiler.quality.java.sha256 -ceq $state.inputs.java.sha256) 'EE_ORACLE_QUALIFIED_JAVA_DIFFERS'
}
$output = [IO.Path]::GetFullPath($OutputDirectory)
$roots = @(([IO.Path]::GetFullPath($state.inputs.outputRoot).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar), ([IO.Path]::GetFullPath((Join-Path $state.inputs.repositoryRoot 'build')).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar))
Require-InteropEnveloping ([IO.Path]::IsPathFullyQualified($OutputDirectory) -and !(Test-Path -LiteralPath $output) -and @($roots | Where-Object { $output.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count -ge 1) 'EE_ORACLE_NEW_CONFINED_OUTPUT_REQUIRED'
$ancestor = [IO.DirectoryInfo]::new($output).Parent
while ($null -ne $ancestor) { Require-InteropEnveloping (!$ancestor.Exists -or !($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'EE_ORACLE_OUTPUT_REPARSE_ANCESTOR'; $ancestor = $ancestor.Parent }
$closure = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($record in @($state.records) + @($compiler.records) + @((Get-InteropEnvelopingRecord $PSCommandPath), (Get-InteropEnvelopingRecord "$PSScriptRoot/Interop-EnvelopingCollectionChecks.ps1"), (Get-InteropEnvelopingRecord "$PSScriptRoot/Common.ps1"), (Get-InteropEnvelopingRecord "$PSScriptRoot/../verification-runner/ArgumentFile.ps1"))) {
    if ($closure.ContainsKey($record.path)) { Require-InteropEnveloping ($closure[$record.path].sha256 -ceq $record.sha256) 'EE_ORACLE_INPUT_IDENTITY_CONFLICT' } else { $closure.Add($record.path, $record) }
}
function Assert-InteropEnvelopingFrozenInputs {
    foreach ($record in $closure.Values) { $null = Assert-InteropEnvelopingRecord $record '' ($record.bytes -eq 0) }
}
Assert-InteropEnvelopingFrozenInputs
$lineageControls = Test-InteropEnvelopingLineage $state
Assert-InteropEnvelopingFrozenInputs
[void][IO.Directory]::CreateDirectory($output)
$outputTag = ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($output))).ToLowerInvariant()).Substring(0, 16)
$datasets = @(foreach ($context in $state.contexts) {
    $directory = Join-Path $output $context.engine
    $observationDirectory = Join-Path $directory 'observations'
    $admissionDirectory = Join-Path $compiler.interopRoot ('build/full-enveloping-' + $outputTag + '-' + $context.engine.ToLowerInvariant())
    Require-InteropEnveloping (!(Test-Path -LiteralPath $admissionDirectory)) 'EE_ORACLE_PRESERVE_PREVIOUS_ADMISSION'
    [pscustomobject][ordered]@{
        engine = $context.engine; captureRoot = $context.report.wireDirectory; collectorProcessIdentity = $context.processIdentity
        collectorNative = $context.nativeRecord; collectorLaunch = $context.launchRecord; collectorReport = $context.reportRecord
        fixtureManifest = $context.report.fixtureManifest; actualKeyUsage = $context.report.actualUsage; publicFiles = @($context.report.captures | ForEach-Object { $_.xml; $_.publicKey })
        directory = $directory; controllerDirectory = (Join-Path $directory 'controller'); observationDirectory = $observationDirectory; admissionDirectory = $admissionDirectory
        arguments = @('-Xmx256m', '-XX:ActiveProcessorCount=1', '-cp', $compiler.classpath, 'kotlinxmlsigner.laboratory.ecdsainterop.EnvelopingOracleMain', $context.report.wireDirectory, $observationDirectory)
    }
})
Write-BuildJson "$output/lineage-controls.json" $lineageControls
$normalScope = Get-InteropNormalCollectionScope $state.inputRecord.path $state.inputRecord.sha256
Write-BuildJson "$output/preexecution.json" ([ordered]@{
    schema = 'kxs-independent-enveloping-collection-preexecution-v1'; scope = "CURRENT_NORMAL_$($normalScope.name)_ENVELOPING_CAPTURES_ONLY"
    inputs = $state.inputRecord; collection = $state.assessmentRecord; parentPid = $state.parentPid; compilerInputs = $compiler.compilerRecord; oracleQuality = $compiler.quality
    datasets = $datasets; envelopingParity = $state.parity; expectedNativeProcesses = 2; expectedRows = 120; expectedBooleanChecks = 360; expectedNegativeWarnings = 280
    lineageControls = (Get-InteropEnvelopingRecord "$output/lineage-controls.json"); boundInputs = @($closure.Values | Sort-Object path); executeRequested = [bool]$Execute
    privateKeyFilesCopied = 0; signingRecreated = $false; collectorReplayed = $false; archivedSourcesUsed = $false; hostNotExecutedCase = 'EE092'; releaseQualified = $false
})
if (!$Execute) {
    Write-BuildJson "$output/result.json" @{ schema = 'kxs-independent-enveloping-collection-preflight-v1'; passed = $true; lineageRevalidated = $true; compilerClosure = 'SEVENTEEN_SOURCES_FIFTY_SEVEN_RESOURCES_TWO_DEPENDENCIES'; formalRuntimeQualified = ($null -ne $compiler.quality); datasets = 2; nativeProcessesStarted = 0; oracleExecuted = $false; preexecution = (Get-InteropEnvelopingRecord "$output/preexecution.json"); releaseQualified = $false }
    Write-Output 'ENVELOPING_COLLECTION_PREFLIGHT_IO_PASS_NO_ORACLE_EXECUTED'
    return
}
Require-InteropEnveloping ($env:JAVA_TOOL_OPTIONS -ceq ('-Djdk.net.unixdomain.tmpdir=' + $state.inputs.socketDirectory)) 'EE_ORACLE_EXPLICIT_SOCKET_ENVIRONMENT_REQUIRED'
$results = [Collections.Generic.List[object]]::new()
$oracleBindings = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($dataset in $datasets) {
    Assert-InteropEnvelopingFrozenInputs
    [void][IO.Directory]::CreateDirectory($dataset.directory)
    $argumentTransport = Write-JdkArgumentFile $dataset.arguments (Join-Path $dataset.directory 'java.args')
    $native = Invoke-VerificationChild $state.inputs.java.path @('@' + $argumentTransport.path) $dataset.controllerDirectory 120
    Require-InteropEnveloping ($native.nativeExit -eq 0 -and $native.exited -is [bool] -and $native.exited -and $native.timedOut -is [bool] -and !$native.timedOut -and $native.passed -is [bool] -and !$native.passed -and $native.warnings.Count -eq 140) 'EE_ORACLE_ACTUAL_NATIVE0_EXPECTED_GENERIC_FALSE_REQUIRED'
    $nativeRecord = Get-InteropEnvelopingRecord (Join-Path $dataset.controllerDirectory 'result.json')
    $readerOutput = (& (Join-Path $compiler.interopRoot 'tools/Read-Enveloping.ps1') -CaptureRoot $dataset.captureRoot -ObservationDirectory $dataset.observationDirectory -ControllerDirectory $dataset.controllerDirectory -CompilerInputs $compiler.compilerRecord.path -ExpectedCompilerInputsSha256 $compiler.compilerRecord.sha256 -ExpectedNativeResultSha256 $nativeRecord.sha256 -SocketDirectory $state.inputs.socketDirectory -OutputDirectory $dataset.admissionDirectory | Out-String) | ConvertFrom-Json
    Require-InteropEnveloping ($readerOutput.passed -is [bool] -and $readerOutput.passed -and $readerOutput.originalGenericPassed -is [bool] -and !$readerOutput.originalGenericPassed -and $readerOutput.rows -eq 60 -and $readerOutput.nativeBooleanChecks -eq 180 -and $readerOutput.expectedNegativeWarnings -eq 140) 'EE_ORACLE_STRICT_ADMISSION_REQUIRED'
    $admission = Assert-InteropEnvelopingRecord $readerOutput.assessment (Join-Path $dataset.admissionDirectory 'assessment.json')
    $admittedObservation = Get-Content -LiteralPath $admission.path -Raw | ConvertFrom-Json -DateKind String
    foreach ($record in @($admittedObservation.bindings) + @($admission)) {
        $actual = Assert-InteropEnvelopingRecord $record '' ($record.bytes -eq 0)
        if ($oracleBindings.ContainsKey($actual.path)) { Require-InteropEnveloping ($oracleBindings[$actual.path].sha256 -ceq $actual.sha256) 'EE_ORACLE_OUTPUT_IDENTITY_CONFLICT' } else { $oracleBindings.Add($actual.path, $actual) }
    }
    $context = @($state.contexts | Where-Object engine -CEQ $dataset.engine)[0]
    $transportControls = Test-InteropEnvelopingOracleTransport $context $dataset.controllerDirectory $dataset.observationDirectory $state.inputs.socketDirectory
    Write-BuildJson (Join-Path $dataset.directory 'transport-controls.json') $transportControls
    $controlRecord = Get-InteropEnvelopingRecord (Join-Path $dataset.directory 'transport-controls.json')
    $oracleBindings.Add($controlRecord.path, $controlRecord)
    $results.Add([pscustomobject][ordered]@{ engine = $dataset.engine; collectorProcessIdentity = $dataset.collectorProcessIdentity; captureRoot = $dataset.captureRoot; fixtureManifest = $dataset.fixtureManifest; actualKeyUsage = $dataset.actualKeyUsage; originalNativeResult = $nativeRecord; originalGenericPassed = $false; originalGenericOutcomeRewritten = $false; argumentFile = (Get-InteropEnvelopingRecord $argumentTransport.path); strictAdmission = $admission; transportControls = (Get-InteropEnvelopingRecord (Join-Path $dataset.directory 'transport-controls.json')); rows = 60; nativeBooleanChecks = 180; expectedNegativeWarnings = 140; nativeProcessesStarted = 1 })
    Assert-InteropEnvelopingFrozenInputs
}
$after = Get-InteropEnvelopingCollectionState $Inputs $ExpectedInputSha256 $CollectionDirectory $Assessment
Require-InteropEnveloping ($after.assessmentRecord.sha256 -ceq $state.assessmentRecord.sha256 -and $after.inputRecord.sha256 -ceq $state.inputRecord.sha256) 'EE_ORACLE_COLLECTION_CHANGED_DURING_EXECUTION'
$afterCompiler = Get-InteropEnvelopingCompilerState $CompilerInputs $ExpectedCompilerInputsSha256 $RuntimeManifest $ExpectedRuntimeManifestSha256
Require-InteropEnveloping ($afterCompiler.quality.sourceFingerprint -ceq $compiler.quality.sourceFingerprint -and $afterCompiler.quality.classesFingerprint -ceq $compiler.quality.classesFingerprint) 'EE_ORACLE_QUALITY_CHANGED_DURING_EXECUTION'
Assert-InteropEnvelopingFrozenInputs
foreach ($record in $oracleBindings.Values) { $null = Assert-InteropEnvelopingRecord $record '' ($record.bytes -eq 0) }
Write-BuildJson "$output/result.json" ([ordered]@{
    schema = 'kxs-independent-enveloping-collection-interop-v1'; passed = $true; collectionMode = 'Normal'; collection = $state.assessmentRecord; runnerInputs = $state.inputRecord
    parentPid = $state.parentPid; currentFullLineageRevalidated = $true; oracleQuality = $compiler.quality; compilerInputs = $compiler.compilerRecord; datasets = $results.ToArray()
    datasetCount = 2; originalCaptures = 40; mutationRows = 80; oracleRows = 120; nativeBooleanChecks = 360; classifiedExpectedNegativeWarnings = 280; oracleTransportNegativeControls = 24
    nativeProcessesStarted = 2; collectorReplayed = $false; originalGenericOutcomesRewritten = $false; privateKeyFilesCopied = 0; signingRecreated = $false; archivedSourcesUsed = $false
    boundInputs = @($closure.Values | Sort-Object path); boundOracleOutputs = @($oracleBindings.Values | Sort-Object path); lineageControls = (Get-InteropEnvelopingRecord "$output/lineage-controls.json"); preexecution = (Get-InteropEnvelopingRecord "$output/preexecution.json")
    hostNotExecutedCase = 'EE092'; trustAssessed = $false; coverageAssessed = $false; AndroidOracleExecuted = $false; releaseQualified = $false
})
Write-Output 'ENVELOPING_CURRENT_FULL_LINEAGE_TWO_ORACLES_ROWS120_BOOLEANS360_EXPECTED_WARNINGS280_PASS'
