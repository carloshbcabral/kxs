param(
    [Parameter(Mandatory)][string]$Inputs,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedInputSha256,
    [string]$InputControls,
    [string]$AppendInputControls,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedAppendInputControlsSha256,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedInputControlsSha256,
    [ValidateSet('Preflight', 'Pilot', 'Full')][string]$Phase = 'Preflight',
    [ValidatePattern('^attempt-[0-9]{3}$')][string]$Attempt = 'attempt-001'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$runnerInputPath = [IO.Path]::GetFullPath($Inputs)
$expectedRunnerInputHash = $ExpectedInputSha256
if ((Get-FileHash -LiteralPath $runnerInputPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedRunnerInputHash) { throw 'Expected generated runner manifest differs.' }
$runnerInputs = Get-Content -LiteralPath $runnerInputPath -Raw | ConvertFrom-Json
. (Join-Path $PSScriptRoot 'Bootstrap.ps1')
Assert-BootstrapFiles
. (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $runnerInputs.repositoryRoot -ReferenceAuditReport $runnerInputs.currentR70Report.path -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
. (Join-Path $PSScriptRoot 'Checks.ps1')
Initialize-RunnerCoverageRegistry $runnerInputs $verificationRegistry
. (Join-Path $PSScriptRoot 'Primary.ps1')
. (Join-Path $PSScriptRoot 'ArgumentFile.ps1')
. (Join-Path $PSScriptRoot 'Process.ps1')
. (Join-Path $PSScriptRoot 'Collectors.ps1')
Assert-RunnerInputs
. $runnerInputs.processIdentityHelper.path
. (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-build/Read-InputControls.ps1')
$inputControlProof = if ($Phase -ceq 'Full') { Read-VerificationInputControls $InputControls $ExpectedInputControlsSha256 $runnerInputPath $expectedRunnerInputHash } else { $null }
. (Join-Path $PSScriptRoot 'Append-Inputs.ps1')
$appendInputControlProof = if ($Phase -ceq 'Full') { Read-AppendInputControls $AppendInputControls $ExpectedAppendInputControlsSha256 $runnerInputPath $expectedRunnerInputHash } else { $null }
$groups = if ($Phase -ceq 'Pilot') { @($verificationRegistry.groups | Where-Object group -CIn @('legacy-canonical-document', 'ecdsa-codec165', 'ecdsa-engine167')) } else { @($verificationRegistry.groups) }
$output = Join-Path $runnerInputs.outputRoot ($Phase.ToLowerInvariant() + '/' + $Attempt)
Require ([IO.Path]::IsPathFullyQualified($output) -and !(Test-Path -LiteralPath $output)) 'Fresh absolute run output is required.'
[void][IO.Directory]::CreateDirectory($output)
$transformInputs = $null
$transformGroups = @($groups | Where-Object group -CEQ 'publicTransforms18')
Require ($transformGroups.Count -le 1) 'Duplicate public transform collector group.'
if ($transformGroups.Count -eq 1) {
    . (Get-CollectorTransformAdapterPath $runnerInputs $PSScriptRoot)
    $context = Get-TransformPublicCollectionInputs $transformGroups[0] $runnerInputs.repositoryRoot
    $manifestPath = Join-Path $output 'transform-inputs.json'
    Write-CollectionJson $manifestPath $context.manifest
    $transformInputs = [pscustomobject]@{path = $manifestPath; bytes = (Get-Item -LiteralPath $manifestPath).Length; sha256 = Hash $manifestPath}
}
$freeze = [ordered]@{
    schema = 'portable-verification-run-freeze-v1'
    phase = $Phase
    inputs = @{ path = $runnerInputPath; sha256 = $expectedRunnerInputHash }
    recipe = $runnerInputs.runnerRecipe
    testInputs = $runnerInputs.testInputs
    registry = $runnerInputs.registry
    inputControls = if ($Phase -ceq 'Full') { $inputControlProof.record } else { $null }
    inputControlPolicy = if ($Phase -ceq 'Full') { $inputControlProof.policy } else { $null }
    appendInputControls = if ($Phase -ceq 'Full') { $appendInputControlProof.record } else { $null }
    groups = @($groups | ForEach-Object group)
    expectedProcesses = if ($Phase -ceq 'Preflight') { 0 } else { 2 * $groups.Count }
    expectedModuleReceipts = if ($Phase -ceq 'Preflight') { 0 } else { 4 * $groups.Count }
    newPilotRequiredBeforeFull = $false
    oldTracesReused = $false
    reportersExecuted = $false
}
if ($null -ne $transformInputs) { $freeze.transformInputs = $transformInputs }
Write-CollectionJson (Join-Path $output 'preexecution.json') $freeze
if ($Phase -ceq 'Preflight') {
    Write-CollectionJson (Join-Path $output 'assessment.json') @{ schema = 'portable-verification-preflight-v1'; completed = $true; passed = $true; childrenStarted = 0; inputsSha256 = $expectedRunnerInputHash; reportersExecuted = $false }
    Write-Output 'VERIFICATION_PREFLIGHT_IO_PASS_NO_JVM_OR_COVERAGE_EXECUTED'
    return
}

# Build local aliases required by the collector protocol adapters.
$dataRoot = Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs'
$collectionInputs = [pscustomobject]@{
    callerPools = $runnerInputs.callerPools
    callerRuntimeProfiles = $runnerInputs.callerRuntimeProfiles
    productJarPath = $runnerInputs.productJar.path
    runtimeJars = $runnerInputs.runtimeJars
    measuredClasses = $runnerInputs.measuredClasses
    originAgent = $runnerInputs.originAgent
    resourceManifest = $runnerInputs.resourceManifest
    intellijAgent = $runnerInputs.agents.INTELLIJ
    pairedFixture = $runnerInputs.pairedFixture
    envelopingInputsRoot = $dataRoot
    detachedInputsRoot = Join-Path $dataRoot 'detached/assets'
    multireferenceInputsRoot = Join-Path $dataRoot 'multireference'
    multisignatureInputsRoot = Join-Path $dataRoot 'multisignature'
    legacyInputsRoot = Join-Path $dataRoot 'signatures/inputs'
    legacyProjectRoot = Join-Path $dataRoot 'signatures'
    interopDataRoot = Join-Path $dataRoot 'ecdsa-interop'
    gapFixture = [pscustomobject]@{ xml = [pscustomobject]@{ path = Join-Path $dataRoot 'signatures/inputs/fixtures/BASE_A2048/source.xml' }; publicKey = [pscustomobject]@{ path = Join-Path $dataRoot 'signatures/inputs/fixtures/A2048.public.x509' } }
    engineExpectedObservations = [pscustomobject]@{ path = Join-Path $dataRoot 'matrices/ecdsa-engine167-expected.json' }
    engineMatrix = [pscustomobject]@{ path = Join-Path $dataRoot 'matrices/ecdsa-engine167.json' }
    currentR70Report = $runnerInputs.currentR70Report
    creation = [pscustomobject]@{
        preservationFixtures = @([pscustomobject]@{ id = 'BASE'; path = Join-Path $dataRoot 'creation/BASE.xml' }, [pscustomobject]@{ id = 'PREFIX_SHADOW'; path = Join-Path $dataRoot 'creation/PREFIX_SHADOW.xml' })
        boundaryFixture = [pscustomobject]@{ path = Join-Path $dataRoot 'creation/BASE.xml' }
        boundaryIds = @(1..25 | ForEach-Object { 'CB{0:D3}' -f $_ })
        keyExpected = @([pscustomobject]@{ id = 'KP001'; expected = 'SIGNATURE.VALUE_LIMIT' }, [pscustomobject]@{ id = 'KP002'; expected = 'SIGNATURE.VALUE_LIMIT' }, [pscustomobject]@{ id = 'KP003'; expected = 'XML.OUTPUT_LIMIT' })
    }
}
$nativeTools = [pscustomobject]@{ jacocoAgent = $runnerInputs.agents.JACOCO }
foreach ($specification in $groups) {
    if ($null -ne $specification.PSObject.Properties['sharedData']) {
        $specification | Add-Member -NotePropertyName commonFixture -NotePropertyValue ([pscustomobject]@{
            data = $runnerInputs.creationSharedData
            systemProperties = [pscustomobject]@{ recipe = $specification.sharedData.recipe }
        })
    }
}
$processes = [Collections.Generic.List[object]]::new()
$processIdentities = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($engine in @('INTELLIJ', 'JACOCO')) {
    foreach ($specification in $groups) {
        Invoke-FreshCollector $specification $engine $output
        $directory = Join-Path $output ('processes/' + $engine + '/' + $specification.group)
        $record = Join-Path $directory 'java/result.json'
        $actual = Json $record
        if ($null -ne $specification.PSObject.Properties['sharedData']) { Assert-CreationContext $specification (Join-Path $directory 'common-data.tsv') $actual.pid $engine }
        $launchPath = Join-Path $directory 'java/launch.json'
        $identity = Read-CollectionProcessIdentity (Json $launchPath) $actual $specification.expectedNativeExit $processIdentities
        $processes.Add(@{ engine = $engine; group = $specification.group; pid = $identity.pid; startedUtc = $identity.startedUtc; processIdentity = $identity.key; nativeExit = $actual.nativeExit; processReceipt = @{ path = $record; bytes = (Get-Item -LiteralPath $record).Length; sha256 = Hash $record }; launch = @{ path = $launchPath; bytes = (Get-Item -LiteralPath $launchPath).Length; sha256 = Hash $launchPath } })
    }
}
$parity = Compare-PairedEngineCaptures $output
foreach ($opcSpec in @($groups | Where-Object { $_.group -cin @('opc13','opc33','opcSupplemental','opcCertificate25','opcPositive4') })) {
    $null = Read-MatchedOpcWorkloadInputs $opcSpec $output $runnerInputs.repositoryRoot
}
if ($Phase -ceq 'Full') { $envelopingParity = Compare-EnvelopingEngineCaptures $output; $detachedParity = Compare-DetachedEngineCaptures $output; $multireferenceParity = Compare-MultiReferenceEngineCaptures $output; $appendParity = Compare-AppendEngineCaptures $output }
if ($Phase -ceq 'Full') {
    & (Join-Path $dataRoot 'validators/Test-EcdsaProtocol.ps1') -ProjectRoot $runnerInputs.repositoryRoot -OutputRoot $output
    & (Join-Path $dataRoot 'validators/Test-Raw150Protocol.ps1') -ProjectRoot $runnerInputs.repositoryRoot -OutputRoot $output
    & (Join-Path $dataRoot 'validators/Test-EnvelopingProtocol.ps1') -ProjectRoot $runnerInputs.repositoryRoot -OutputRoot $output -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
    & (Join-Path $dataRoot 'validators/Test-DetachedProtocol.ps1') -ProjectRoot $runnerInputs.repositoryRoot -OutputRoot $output -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
    & (Join-Path $dataRoot 'validators/Test-MultiReferenceProtocol.ps1') -ProjectRoot $runnerInputs.repositoryRoot -OutputRoot $output -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
    & (Join-Path $dataRoot 'validators/Test-AppendProtocol.ps1') -ProjectRoot $runnerInputs.repositoryRoot -OutputRoot $output -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
}
$traces = @(Get-ChildItem -LiteralPath (Join-Path $output 'native') -Recurse -File)
$receipts = @(Get-ChildItem -LiteralPath (Join-Path $output 'receipts') -Recurse -File -Filter '*.properties')
Require ($processes.Count -eq 2 * $groups.Count -and $traces.Count -eq 2 * $groups.Count -and $receipts.Count -eq 4 * $groups.Count) 'Actual process/trace/receipt count differs.'
Require ($processIdentities.Count -eq $processes.Count) 'An owned child PID/start pair was repeated.'
if ($null -ne $transformInputs) {
    $null = Assert-TransformPublicCollectionInputs $transformGroups[0] $runnerInputs.repositoryRoot $output $transformInputs
}
Assert-RunnerInputs
if ($Phase -ceq 'Full') { $null = Read-VerificationInputControls $InputControls $ExpectedInputControlsSha256 $runnerInputPath $expectedRunnerInputHash; $null = Read-AppendInputControls $AppendInputControls $ExpectedAppendInputControlsSha256 $runnerInputPath $expectedRunnerInputHash }
Write-CollectionJson (Join-Path $output 'assessment.json') @{
    schema = 'portable-verification-collection-v1'; completed = $true; collectionPassed = $true
    status = 'WORKLOADS_COMPLETED_PARENT_ADMISSION_PENDING'; parentOwnedProcessReceiptAvailable = $false
    inputs = @{ path = $runnerInputPath; sha256 = $expectedRunnerInputHash }
    processIdentityRule = 'PID_AND_STARTED_UTC_FROM_ACTUAL_LAUNCH'; ownedProcessIdentities = $processIdentities.Count
    phase = $Phase; groupsPerEngine = $groups.Count; processes = $processes.ToArray(); inputControls = if ($Phase -ceq 'Full') { $inputControlProof.record } else { $null }
    freshTraces = $traces.Count; freshModuleReceipts = $receipts.Count
    reports = @($traces + $receipts | ForEach-Object { @{ path = $_.FullName; bytes = $_.Length; sha256 = Hash $_.FullName } })
    parity = $parity; thresholdsEvaluated = $false; reportersExecuted = $false
    envelopingParity = if ($Phase -ceq 'Full') { $envelopingParity } else { 'NOT_IN_PILOT' }
    detachedParity = if ($Phase -ceq 'Full') { $detachedParity } else { 'NOT_IN_PILOT' }
    multireferenceParity = if ($Phase -ceq 'Full') { $multireferenceParity } else { 'NOT_IN_PILOT' }
    appendParity = if ($Phase -ceq 'Full') { $appendParity } else { 'NOT_IN_PILOT' }
    appendInputControls = if ($Phase -ceq 'Full') { $appendInputControlProof.record } else { $null }
    rawFailuresPreserved = if ($Phase -ceq 'Full') { 14 } else { 'NOT_IN_PILOT' }
    hostKeyStoreNotExecuted = if ($Phase -ceq 'Full') { @('ecdsa-engine167/EI167', 'enveloping92/EE092', 'detached192/DD192', 'multireference88/K01', 'append42/K01') } else { @('EI167') }; additionalOVRowsNotExecuted = $verificationRegistry.additionalPendingOVIds
    allLibraryCapabilitiesPassed = $false; AndroidQualifiedByThisRun = $false; releaseQualified = $false
}
Write-Output ('VERIFICATION_' + $Phase.ToUpperInvariant() + '_COLLECTION_PASS_NATIVE_REPORTERS_AND_THRESHOLDS_SEPARATE')
