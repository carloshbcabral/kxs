function Require-Report([bool]$Condition, [string]$Message) { if (!$Condition) { throw $Message } }
function Read-ReportJson([string]$Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -DateKind String }
function Report-Record([string]$Path) {
    $file = Get-Item -LiteralPath $Path
    Require-Report (!$file.PSIsContainer) 'A reporting input file is required.'
    [ordered]@{ path = $file.FullName; bytes = $file.Length; sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
}
function Assert-ReportRecord($Record) {
    $actual = Report-Record (Resolve-CollectionBoundRecord $Record)
    Require-Report ($actual.bytes -eq $Record.bytes -and $actual.sha256 -ceq $Record.sha256) ('Reporting input changed: ' + $Record.path)
}
function Get-ReportCoverageScope {
    if ($CollectionMode -ceq 'Normal') { return Get-RunnerCoverageScope $runnerInputs }
    # Archived Full37 tooling predates the scope helpers.
    $legacyRegistry = Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/registry.json'
    Require-Report ($null -eq $runnerInputs.PSObject.Properties['coverageScope'] -and
        (Same-PrimaryPath $runnerInputs.registry.path $legacyRegistry)) 'Historical IO reporting requires the original Full37 registry.'
    return @{ opc = $false; groups = 37; cases = 2209; passing = 2190 }
}
function Assert-ReportCollection {
    $coverageScope = Get-ReportCoverageScope
    $expectedGroups = $coverageScope.groups
    $expectedProcesses = 2 * $expectedGroups
    $expectedReceipts = 4 * $expectedGroups
    Assert-BootstrapFiles
    Assert-RunnerInputs
    Assert-ReportRecord $assessmentRecord
    Require-Report ($verificationRegistry.groups.Count -eq $expectedGroups -and
        $verificationRegistry.executableIdsPerEngine -eq $coverageScope.cases) 'Reporting registry differs from the selected scope.'
    $expectedSchema = if ($CollectionMode -ceq 'Normal') { 'portable-verification-collection-owned-v1' } else { 'portable-verification-collection-io-reconciled-v1' }
    Require-Report ($collectionAssessment.schema -ceq $expectedSchema -and $collectionAssessment.completed -eq $true -and $collectionAssessment.collectionPassed -eq $true -and $collectionAssessment.phase -ceq 'Full' -and $collectionAssessment.groupsPerEngine -eq $expectedGroups -and $collectionAssessment.freshTraces -eq $expectedProcesses -and $collectionAssessment.freshModuleReceipts -eq $expectedReceipts -and $collectionAssessment.ownedProcessIdentities -eq $expectedProcesses -and $collectionAssessment.originResourcesPerProcess -eq $runnerInputs.measuredClasses.Count) 'Admitted full collection differs from the selected coverage scope.'
    Require-Report ($collectionAssessment.originalControllerExitRewritten -eq $false -and $collectionAssessment.originalArtifactsModified -eq $false -and $collectionAssessment.parentReceiptOrTimestampsInvented -eq $false -and $collectionAssessment.reportersExecuted -eq $false -and $collectionAssessment.thresholdsEvaluated -eq $false -and $collectionAssessment.newNativeProcessesStarted -eq 0) 'The original controller/admission evidence was changed.'
    Require-Report ($collectionAssessment.inputs.sha256 -ceq $expectedRunnerInputHash -and (Same-PrimaryPath $collectionAssessment.inputs.path $runnerInputPath)) 'Collection input binding differs.'
    Assert-ReportRecord $collectionAssessment.preexecution
    $transformInputsSha256 = $null
    if ($CollectionMode -ceq 'Normal' -and $coverageScope.ContainsKey('publicTransforms') -and $coverageScope.publicTransforms) {
        $transformSpecs = @($verificationRegistry.groups | Where-Object group -CEQ 'publicTransforms18')
        Require-Report ($transformSpecs.Count -eq 1) 'Expected the scoped public transform group.'
        . (Join-Path $runnerRoot 'Collectors.ps1')
        . (Get-CollectorTransformAdapterPath $runnerInputs $runnerRoot)
        $transformInputs = Assert-TransformPublicCollectionInputs $transformSpecs[0] $runnerInputs.repositoryRoot $collectionRoot $collectionAssessment.transformInputs
        $preexecution = Read-ReportJson $collectionAssessment.preexecution.path
        Require-Report ($preexecution.transformInputs.sha256 -ceq $transformInputs.record.sha256 -and
            $preexecution.transformInputs.bytes -eq $transformInputs.record.bytes -and
            (Same-PrimaryPath $preexecution.transformInputs.path $transformInputs.record.path)) 'Transform fixture binding differs from the collection freeze.'
        $transformInputsSha256 = $transformInputs.record.sha256
    }
    foreach ($file in $collectionAssessment.files) { Assert-ReportRecord $file }
    if ($CollectionMode -ceq 'IO') {
        Require-Report ($collectionAssessment.originalControllerExit -eq 1 -and $collectionAssessment.parentOwnedProcessReceiptAvailable -eq $false) 'The original controller failure/reconciliation was changed.'
        Assert-ReportRecord $collectionAssessment.originalControllerObservation
        $controller = Read-ReportJson $collectionAssessment.originalControllerObservation.path
        Require-Report ($controller.schema -ceq 'external-controller-tool-result-transcription-v1' -and $controller.observedExit -eq 1 -and $controller.nativeCallsReplayed -eq $false -and $controller.executionTimestampsReconstructed -eq $false -and $controller.ownedParentProcessReceiptAvailable -eq $false -and $null -eq $controller.parentPid) 'Original controller observation differs.'
    } else {
        Require-Report ($collectionAssessment.status -ceq 'PARENT_ADMITTED' -and $collectionAssessment.originalControllerExit -eq 0 -and $collectionAssessment.parentOwnedProcessReceiptAvailable -eq $true) 'Normal collection parent admission differs.'
        foreach ($record in @($collectionAssessment.parentInvocation, $collectionAssessment.parentLaunch, $collectionAssessment.parentProcessReceipt, $collectionAssessment.rawCollectorAssessment)) { Assert-ReportRecord $record }
        $parent = Read-CollectionParent $collectionAssessment.parentDirectory $collectionRoot
        Require-Report ((Same-PrimaryPath $parent.invocation $collectionAssessment.parentInvocation.path) -and (Same-PrimaryPath $parent.launch $collectionAssessment.parentLaunch.path) -and (Same-PrimaryPath $parent.result $collectionAssessment.parentProcessReceipt.path)) 'Normal assessment references another controller.'
    }
    . (Join-Path $PSScriptRoot 'Read-InputControls.ps1')
    $inputControls = Read-VerificationInputControls $collectionAssessment.inputControls.path $collectionAssessment.inputControls.sha256 $runnerInputPath $expectedRunnerInputHash
    Require-Report ($inputControls.count -eq 64 -and $collectionAssessment.inputControlCount -eq 64 -and $inputControls.policy.sha256 -ceq $collectionAssessment.inputControlPolicy.sha256) 'Current PC64 receipt differs.'
    Assert-ReportRecord $collectionAssessment.inputControls
    Assert-ReportRecord $collectionAssessment.inputControlPolicy
    . (Join-Path $runnerRoot 'Append-Inputs.ps1')
    $appendInputs=Read-AppendInputControls $collectionAssessment.appendInputControls.path $collectionAssessment.appendInputControls.sha256 $runnerInputPath $expectedRunnerInputHash
    Require-Report ($appendInputs.count -eq 8 -and $collectionAssessment.appendInputControlCount -eq 8) 'Current supplemental append input proof differs.'
    Assert-ReportRecord $collectionAssessment.appendInputControls
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($engine in @('INTELLIJ', 'JACOCO')) {
        foreach ($spec in $verificationRegistry.groups) {
            $rows = @($collectionAssessment.processes | Where-Object { $_.engine -ceq $engine -and $_.group -ceq $spec.group })
            Require-Report ($rows.Count -eq 1) 'Missing or duplicate reconciled workload process.'
            $row = $rows[0]
            foreach ($record in @($row.launch, $row.processReceipt, $row.trace)) { Assert-ReportRecord $record }
            $identity = Read-CollectionProcessIdentity (Read-ReportJson $row.launch.path) (Read-ReportJson $row.processReceipt.path) $spec.expectedNativeExit $seen
            Require-Report ($identity.key -ceq $row.processIdentity -and $identity.pid -eq $row.pid) 'Stored process identity differs.'
            if ($spec.group -ceq 'publicTransforms18') {
                Require-Report ($null -ne $transformInputsSha256) 'Public transform group lacks a pinned fixture manifest.'
            }
            foreach ($kind in @('core', 'vendor')) {
                $path = Join-Path $collectionRoot ('receipts/' + $engine + '/' + $kind + '-' + $spec.group + '.properties')
                $receipt = Properties $path
                if ($spec.group -ceq 'publicTransforms18') {
                    Require-Report ($receipt.transformInputsSha256 -ceq $transformInputsSha256) 'Public transform module receipt differs from the fixture manifest.'
                }
                Require-Report ($receipt.identity -ceq (Hash $runnerInputs.identities.$kind.path) -and $receipt.engine -ceq $engine -and $receipt.corpus -ceq $spec.matrix -and $receipt.dataSha256 -ceq $row.trace.sha256 -and (Same-PrimaryPath $receipt.data $row.trace.path) -and $receipt.inputManifestSha256 -ceq $expectedRunnerInputHash) 'Current module receipt binding differs.'
            }
        }
        $extension = if ($engine -ceq 'INTELLIJ') { '*.ic' } else { '*.exec' }
        Require-Report (@(Get-ChildItem -LiteralPath (Join-Path $collectionRoot "native/$engine") -File).Count -eq $expectedGroups -and @(Get-ChildItem -LiteralPath (Join-Path $collectionRoot "native/$engine") -File -Filter $extension).Count -eq $expectedGroups) 'Extra or missing native workload trace.'
    }
    Require-Report ($seen.Count -eq $expectedProcesses -and $collectionAssessment.uniqueNumericPids -eq @($collectionAssessment.processes | ForEach-Object pid | Sort-Object -Unique).Count -and $collectionAssessment.rawFailuresPreservedPerEngine -eq 14 -and $collectionAssessment.additionalOVRowsNotExecuted.Count -eq 12 -and ($collectionAssessment.hostKeyStoreNotExecuted -join '|') -ceq 'ecdsa-engine167/EI167|enveloping92/EE092|detached192/DD192|multireference88/K01|append42/K01' -and $collectionAssessment.enumeratedCasesPerEngine -eq $coverageScope.cases -and $collectionAssessment.expectedExecutablePassPerEngine -eq $coverageScope.passing) 'Workload process/outcome population changed.'
    $classOwnership = @{
        core = @($runnerInputs.measuredClasses | Where-Object relativePath -CLike 'kotlinxmlsigner/*')
        vendor = @($runnerInputs.measuredClasses | Where-Object relativePath -CLike 'nl/adaptivity/xmlutil/core/*')
    }
    $coreSourceFiles = @(if ($CollectionMode -ceq 'Normal') {
        Get-CoreKotlinSources (Join-Path $runnerInputs.repositoryRoot 'core/src')
    })
    foreach ($kind in @('core', 'vendor')) {
        Assert-ReportRecord $runnerInputs.identities.$kind
        $fields = Properties $runnerInputs.identities.$kind.path
        foreach ($class in $classOwnership[$kind]) {
            Require-Report ($fields['class.' + $class.relativePath] -ceq $class.sha256) 'Coverage class does not match the admitted runtime resource.'
        }
        if ($kind -ceq 'core') {
            $sourceKeys = [Collections.Generic.HashSet[string]]::new([string[]]$fields.Keys, [StringComparer]::Ordinal)
            foreach ($source in $coreSourceFiles) {
                $key = 'source.' + $source.name
                Require-Report ($sourceKeys.Contains($key) -and $fields[$key] -ceq (Hash $source.path)) 'Coverage source does not match the current product source.'
            }
        }
        foreach ($prefix in @('class.', 'source.')) {
            $root = if ($prefix -ceq 'class.') { $fields.classRoot } else { $fields.sourceRoot }
            $keys = @($fields.Keys | Where-Object { $_.StartsWith($prefix, [StringComparison]::Ordinal) })
            $expected = if ($prefix -ceq 'class.') {
                $classOwnership[$kind].Count
            } elseif ($kind -ceq 'vendor') {
                1
            } elseif ($CollectionMode -ceq 'IO') {
                165
            } else {
                $coreSourceFiles.Count
            }
            Require-Report ($keys.Count -eq $expected) 'Measured class/source ownership differs.'
            $pattern = if ($prefix -ceq 'class.') { '*.class' } else { '*.kt' }
            Require-Report (@(Get-ChildItem -LiteralPath $root -Recurse -File -Filter $pattern).Count -eq $expected) 'Measured tree contains extra or missing class/source files.'
            foreach ($key in $keys) { Require-Report ((Hash (Join-Path $root $key.Substring($prefix.Length))) -ceq $fields[$key]) 'Measured class/source bytes changed.' }
        }
    }
    Require-Report ($collectionAssessment.ioProtocolControls.ecdsa -eq 38 -and $collectionAssessment.ioProtocolControls.raw150 -eq 24 -and $collectionAssessment.ioProtocolControls.enveloping -eq 52 -and $collectionAssessment.ioProtocolControls.detached -eq 80 -and $collectionAssessment.ioProtocolControls.multireference -eq 50 -and $collectionAssessment.ioProtocolControls.append -eq 54 -and $collectionAssessment.ioProtocolControls.originalTotal -eq 244 -and $collectionAssessment.ioProtocolControls.total -eq 298) 'Full protocol control populations differ.'
    $collectionInputs = [pscustomobject]@{ pairedFixture = $runnerInputs.pairedFixture }
    $envelopingControls = Assert-EnvelopingProtocolControls $collectionRoot
    Require-Report ($envelopingControls.count -eq 52 -and $envelopingControls.passed -eq $true -and $envelopingControls.result.sha256 -ceq $collectionAssessment.ioProtocolControls.envelopingReapplied.result.sha256) 'Admitted enveloping protocol result differs.'
    $detachedControls = Assert-DetachedProtocolControls $collectionRoot
    Require-Report ($detachedControls.count -eq 80 -and $detachedControls.passed -eq $true -and $detachedControls.nativeExecuted -eq $false -and $detachedControls.wireMutationsReappliedReadOnly -eq $true -and $detachedControls.result.sha256 -ceq $collectionAssessment.ioProtocolControls.detachedReapplied.result.sha256) 'Admitted detached protocol result differs.'
    $multiControls = Assert-MultiReferenceProtocolControls $collectionRoot
    Require-Report ($multiControls.count -eq 50 -and $multiControls.passed -eq $true -and $multiControls.nativeExecuted -eq $false -and $multiControls.wireMutationsReappliedReadOnly -eq $true -and $multiControls.result.sha256 -ceq $collectionAssessment.ioProtocolControls.multireferenceReapplied.result.sha256) 'Admitted multi-reference protocol result differs.'
    $multiParity = Compare-MultiReferenceEngineCaptures $collectionRoot
    $appendControls=Assert-AppendProtocolControls $collectionRoot
    Require-Report ($appendControls.count -eq 54 -and $appendControls.passed -eq $true -and $appendControls.nativeExecuted -eq $false -and $appendControls.wireMutationsReappliedReadOnly -eq $true -and $appendControls.result.sha256 -ceq $collectionAssessment.ioProtocolControls.appendReapplied.result.sha256) 'Admitted append protocol result differs.'
    $appendParity=Compare-AppendEngineCaptures $collectionRoot
    Require-Report ((ConvertTo-AppendStableJson $appendParity) -ceq (ConvertTo-AppendStableJson $collectionAssessment.appendParity)) 'Admitted append paired facts differ.'
    Require-Report ((ConvertTo-MultiReferenceStableJson $multiParity) -ceq (ConvertTo-MultiReferenceStableJson $collectionAssessment.multireferenceParity)) 'Admitted multi-reference paired facts differ.'
    $detachedParity = Compare-DetachedEngineCaptures $collectionRoot
    Require-Report ((ConvertTo-Json -InputObject $detachedParity -Depth 20 -Compress) -ceq (ConvertTo-Json -InputObject $collectionAssessment.detachedParity -Depth 20 -Compress)) 'Admitted detached paired capture facts differ.'
    Require-Report ($collectionAssessment.verifiedEmptyOpaqueFiles.Count -eq 436) 'Admitted detached empty-resource provenance population differs.'
    $expectedEmptyPaths = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($engine in @('INTELLIJ','JACOCO')) {
        $reportPath = Join-Path $collectionRoot "reports/$engine/detached192.json"
        $report = Json $reportPath
        foreach ($file in @($report.files | Where-Object bytes -EQ 0)) {
            Require-Report ($expectedEmptyPaths.TryAdd([IO.Path]::GetFullPath($file.path),@{kind='VERIFIED_DETACHED_EMPTY_RESOURCE';proofPath=$reportPath})) 'Duplicate expected detached empty resource.'
        }
    }
    foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $collectionRoot 'detached-protocol-controls-initial') -Recurse -File | Where-Object Length -EQ 0)) {
        Require-Report ($expectedEmptyPaths.TryAdd($file.FullName,@{kind='VERIFIED_DETACHED_PROTOCOL_EMPTY_RESOURCE';proofPath=$detachedControls.result.path})) 'Duplicate expected detached empty mutation resource.'
    }
    Require-Report ($expectedEmptyPaths.Count -eq 436) 'Actual detached empty-resource population differs.'
    $emptyPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $collectionAssessment.verifiedEmptyOpaqueFiles) {
        Require-Report ($entry.body -ceq 'EMPTY' -and $entry.provenance.kind -cin @('VERIFIED_DETACHED_EMPTY_RESOURCE','VERIFIED_DETACHED_PROTOCOL_EMPTY_RESOURCE') -and $entry.record.bytes -eq 0 -and $entry.record.sha256 -ceq 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' -and $emptyPaths.Add([IO.Path]::GetFullPath($entry.record.path))) 'Admitted detached empty-resource identity differs.'
        $path = [IO.Path]::GetFullPath($entry.record.path)
        Require-Report ($expectedEmptyPaths.ContainsKey($path)) 'Admitted empty resource is outside the actual detached wire/control set.'
        $expected = $expectedEmptyPaths[$path]
        Require-Report ($entry.provenance.kind -ceq $expected.kind -and (Same-PrimaryPath $entry.provenance.proof.path $expected.proofPath)) 'Admitted detached empty-resource proof differs.'
        Assert-ReportRecord $entry.record
        Assert-ReportRecord $entry.provenance.proof
    }
    foreach ($record in $reportingBoundFiles) { Assert-ReportRecord $record }
}
function Admit-JacocoController($reportGradleInit = $null) {
    $argumentsPath = Join-Path $jacocoRoot 'jacoco-arguments.json'
    $launchPath = Join-Path $jacocoRoot 'jacoco-controller/launch.json'
    $resultPath = Join-Path $jacocoRoot 'jacoco-controller/result.json'
    $arguments = @(Read-ReportJson $argumentsPath)
    $launch = Read-ReportJson $launchPath
    $native = Read-ReportJson $resultPath
    Require-Report ($native.passed -eq $true -and $native.nativeExit -eq 0 -and $native.exited -eq $true -and $native.timedOut -eq $false -and $native.warnings.Count -eq 0 -and $launch.pid -eq $native.pid) 'Actual JaCoCo reporter controller did not pass.'
    $coverageScope = Get-ReportCoverageScope
    $expectedArguments = if ($coverageScope.opc) { 13 } else { 11 }
    $initArgumentCount = if ($null -ne $reportGradleInit) { 2 } else { 0 }
    Require-Report ($arguments.Count -eq ($expectedArguments + $initArgumentCount) -and $arguments[0] -ceq ':verification:matchedCoreJacocoReport' -and $arguments[1] -ceq ':verification:matchedVendorJacocoReport') 'Unexpected JaCoCo reporter tasks.'
    $collectionOption = '-PmatchedCollectionRoot='
    $reportOption = '-PmatchedReportRoot='
    Require-Report ($arguments[2].StartsWith($collectionOption, [StringComparison]::Ordinal) -and (Same-PrimaryPath $arguments[2].Substring($collectionOption.Length) $collectionRoot) -and $arguments[3].StartsWith($reportOption, [StringComparison]::Ordinal) -and (Same-PrimaryPath $arguments[3].Substring($reportOption.Length) $jacocoRoot)) 'JaCoCo task input/output roots differ.'
    $required = @('--offline', '--no-daemon', '--no-build-cache', '--max-workers=1', '--console=plain', '--warning-mode=fail', '--dependency-verification=strict')
    for ($index = 0; $index -lt $required.Count; $index++) { Require-Report ($arguments[$index + 4] -ceq $required[$index]) 'JaCoCo strict task options differ.' }
    if ($coverageScope.opc) {
        $attemptOption = '-PcoreVerificationAttempt=' + $coverageScope.declaration.attempt
        $scopeOption = '-PcoreVerificationScopeSha256=' + $runnerInputs.coverageScope.sha256
        Require-Report ($arguments[11] -ceq $attemptOption -and $arguments[12] -ceq $scopeOption) 'JaCoCo attempt and scope pin differ.'
    }
    if ($null -ne $reportGradleInit) {
        Assert-ReportRecord $reportGradleInit
        Require-Report ($arguments[$expectedArguments] -ceq '--init-script' -and (Same-PrimaryPath $arguments[$expectedArguments + 1] $reportGradleInit.path)) 'JaCoCo Gradle init script differs.'
    }
    Require-Report ($launch.arguments.Count -eq 6 -and $launch.arguments[0] -ceq '-NoLogo' -and $launch.arguments[1] -ceq '-NoProfile' -and $launch.arguments[2] -ceq '-File' -and (Same-PrimaryPath $launch.arguments[3] (Join-Path $PSScriptRoot 'Gradle-Child.ps1')) -and $launch.arguments[4] -ceq '-ArgumentsFile' -and (Same-PrimaryPath $launch.arguments[5] $argumentsPath)) 'Actual JaCoCo launcher differs.'
    Assert-ReportRecord $launch.executable
    $stdout = [IO.File]::ReadAllText((Join-Path $jacocoRoot 'jacoco-controller/stdout.log'))
    $stderr = [IO.File]::ReadAllText((Join-Path $jacocoRoot 'jacoco-controller/stderr.log'))
    Require-Report ($stdout -ceq $native.stdout -and $stderr -ceq $native.stderr -and @(Get-EnabledToolWarnings ($stdout + "`n" + $stderr)).Count -eq 0 -and ($stdout + $stderr) -notmatch '(?im)Some classes do not match with execution data|Execution data for class .+ does not match|For report generation the same class files must be used|pom metadata warnings') 'JaCoCo task log differs or contains a blocking diagnostic.'
    $options = @($stderr -split '\r?\n' | Where-Object { $_ -ne '' })
    Require-Report ($options.Count -eq 1 -and $options[0] -cmatch '^Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=([^\s]+)$') 'JaCoCo task socket option differs.'
    $selected = $Matches[1]
    Require-Report (Same-PrimaryPath $selected $runnerInputs.socketDirectory) 'JaCoCo task selected another socket directory.'
    return [pscustomobject]@{ native = $native; socket = $selected; controller = Report-Record $resultPath; arguments = Report-Record $argumentsPath; launch = Report-Record $launchPath }
}
