# Reuses the established IO record/argfile/Normal-parent primitives; no collector replay.
. (Join-Path $PSScriptRoot 'Interop-EnvelopingCollectionChecks.ps1')
function Assert-InteropMultiReferenceCollectionHeader($Assessment, $Inputs, [string]$InputPath, [string]$InputHash, [string]$CollectionRoot, [string]$AssessmentPath) {
    foreach ($name in @('completed', 'collectionPassed', 'parentOwnedProcessReceiptAvailable')) { Require-InteropEnveloping ($Assessment.$name -is [bool] -and $Assessment.$name) 'MR_COLLECTION_NORMAL_TYPED_SUCCESS_REQUIRED' }
    foreach ($name in @('parentReceiptOrTimestampsInvented', 'originalControllerExitRewritten')) { Require-InteropEnveloping ($Assessment.$name -is [bool] -and !$Assessment.$name) 'MR_COLLECTION_ORIGINAL_PARENT_REQUIRED' }
    Require-InteropEnveloping ($Assessment.inputs.sha256 -ceq $InputHash -and (Same-InteropEnvelopingPath $Assessment.inputs.path $InputPath)) 'MR_COLLECTION_INPUT_BINDING_CHANGED'
    $coverageScope = Get-InteropNormalCollectionScope $InputPath $InputHash
    Require-InteropEnveloping ($Assessment.schema -ceq 'portable-verification-collection-owned-v1' -and $Assessment.status -ceq 'PARENT_ADMITTED' -and $Assessment.phase -ceq 'Full' -and $Assessment.originalControllerExit -eq 0 -and $Assessment.groupsPerEngine -eq $coverageScope.groups -and $Assessment.processes.Count -eq $coverageScope.processes -and $Assessment.freshTraces -eq $coverageScope.processes -and $Assessment.freshModuleReceipts -eq $coverageScope.receipts -and $Assessment.PSObject.Properties.Name -cnotcontains 'sourceArchive') 'MR_COLLECTION_NORMAL_FULL_REQUIRED'
    Assert-InteropProtectedOriginScope $Assessment $Inputs $coverageScope.productClasses
    Require-InteropEnveloping ((Same-InteropEnvelopingPath $AssessmentPath (Join-Path $CollectionRoot 'assessment-owned.json')) -and (Same-InteropEnvelopingPath (Split-Path -Parent (Split-Path -Parent $CollectionRoot)) $Inputs.outputRoot) -and (Split-Path -Leaf (Split-Path -Parent $CollectionRoot)) -ceq 'full' -and (Split-Path -Leaf $CollectionRoot) -cmatch '^attempt-[0-9]{3}$') 'MR_COLLECTION_ROOT_BINDING_CHANGED'
    Require-InteropEnveloping (($Inputs.callerRuntimeProfiles.enveloping -join ',') -ceq 'enveloping' -and ($Inputs.callerRuntimeProfiles.legacy -join ',') -ceq 'internal,public,ecdsa-codec,ecdsa-engine-paired') 'MR_COLLECTION_CLOSED_CALLER_PROFILES_REQUIRED'
    $profileNames = if ($coverageScope.as4Pools) { 'as4-multipart,detached,enveloping,legacy,multireference,multisignature' }
        else { 'detached,enveloping,legacy,multireference,multisignature' }
    Require-InteropEnveloping ((@($Inputs.callerRuntimeProfiles.PSObject.Properties.Name|Sort-Object) -join ',') -ceq $profileNames -and ($Inputs.callerRuntimeProfiles.detached -join ',') -ceq 'detached' -and ($Inputs.callerRuntimeProfiles.multireference -join ',') -ceq 'multireference') 'MR_COLLECTION_CLOSED_CALLER_PROFILES_REQUIRED'
    if ($coverageScope.as4Pools) {
        Require-InteropEnveloping (($Inputs.callerRuntimeProfiles.'as4-multipart' -join '|') -ceq 'as4-transport|as4-bridge') 'AS4_COLLECTION_CLOSED_CALLER_PROFILE_REQUIRED'
    }
    Require-InteropEnveloping ($Assessment.ioProtocolControls.detached -eq 80 -and $Assessment.ioProtocolControls.total -eq 298 -and $Assessment.ioProtocolControls.originalTotal -eq 244 -and $Assessment.ioProtocolControls.append -eq 54 -and $Assessment.ioProtocolControls.multireference -eq 50 -and $Assessment.ioProtocolControls.nativeExecuted -is [bool] -and !$Assessment.ioProtocolControls.nativeExecuted -and ($Assessment.hostKeyStoreNotExecuted -join ',') -ceq 'ecdsa-engine167/EI167,enveloping92/EE092,detached192/DD192,multireference88/K01,append42/K01') 'MR_COLLECTION_PROTOCOL_AND_CURRENT_SCOPE_REQUIRED'
}
function Assert-InteropMultiReferenceEngineValues($Context) {
    Require-InteropEnveloping ($Context.engine -cin @('INTELLIJ', 'JACOCO')) 'MR_COLLECTION_UNKNOWN_ENGINE'
    $expectedProcess = Join-Path $Context.collectionRoot ('processes/' + $Context.engine + '/multireference88')
    Require-InteropEnveloping ((Same-InteropEnvelopingPath $Context.processRoot $expectedProcess) -and (Same-InteropEnvelopingPath $Context.report.wireDirectory (Join-Path $expectedProcess 'observations'))) 'MR_COLLECTION_ENGINE_CAPTURE_ROOT_CHANGED'
    Require-InteropEnveloping ($Context.spec.group -ceq 'multireference88' -and $Context.spec.callerRuntimeProfile -ceq 'multireference') 'MR_COLLECTION_MULTIREFERENCE_PROFILE_REQUIRED'
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $identity = Read-CollectionProcessIdentity $Context.launch $Context.native 0 $seen
    $rows = @($Context.assessment.processes | Where-Object { $_.engine -ceq $Context.engine -and $_.group -ceq 'multireference88' })
    Require-InteropEnveloping ($rows.Count -eq 1 -and $rows[0].processIdentity -ceq $identity.key -and $rows[0].pid -eq $identity.pid -and $rows[0].nativeExit -eq 0 -and $rows[0].processReceipt.sha256 -ceq $Context.nativeRecord.sha256 -and $rows[0].launch.sha256 -ceq $Context.launchRecord.sha256) 'MR_COLLECTION_NATIVE_IDENTITY_CHANGED'
    Require-InteropEnveloping ($Context.native.stdout -is [string] -and ($Context.native.stdout -cin @("MULTIREFERENCE_HOST_SHARED88_PASS_K01_ANDROID_OPAQUE_NEX`n", "MULTIREFERENCE_HOST_SHARED88_PASS_K01_ANDROID_OPAQUE_NEX`r`n")) -and $Context.native.stdout -ceq [IO.File]::ReadAllText($Context.stdout.path) -and $Context.native.stderr -ceq [IO.File]::ReadAllText($Context.stderr.path)) 'MR_COLLECTION_NATIVE_LOG_BYTES_CHANGED'
    Require-InteropEnveloping ($Context.launch.arguments.Count -eq 1 -and $Context.launch.arguments[0] -ceq ('@' + (Join-Path $expectedProcess 'java.args')) -and $Context.launch.deadlineSeconds -eq $Context.inputs.deadlineSeconds -and $Context.actualArguments.Count -eq $Context.expectedArguments.Count) 'MR_COLLECTION_NATIVE_ARGUMENTS_CHANGED'
    for ($index = 0; $index -lt $Context.actualArguments.Count; $index++) { Require-InteropEnveloping ($Context.actualArguments[$index] -ceq $Context.expectedArguments[$index]) 'MR_COLLECTION_NATIVE_ARGUMENTS_CHANGED' }
    $null = Assert-InteropEnvelopingRecord $Context.report.process (Join-Path $expectedProcess 'java/result.json')
    Require-InteropEnveloping ($Context.report.process.sha256 -ceq $Context.nativeRecord.sha256 -and $Context.report.fixtureManifest.sha256 -ceq $Context.fixture.manifest.sha256 -and (Same-InteropEnvelopingPath $Context.report.fixtureManifest.path $Context.fixture.manifest.path)) 'MR_COLLECTION_CURRENT_FIXTURE_BINDING_CHANGED'
    Validate-MultiReferenceReport $Context.spec $Context.report
    Require-InteropEnveloping ($Context.report.files.Count -eq 91 -and $Context.report.captures.Count -eq 29) 'MR_COLLECTION_CAPTURE_POPULATION_CHANGED'
    Assert-InteropMultiReferenceRecipePins $Context
    foreach ($record in @($Context.nativeRecord, $Context.launchRecord, $Context.stdout, $Context.stderr, $Context.argumentFile, $Context.reportRecord, $Context.report.fixtureManifest, $Context.actualUsage) + @($Context.report.files)) {
        $actual = Assert-InteropEnvelopingRecord $record '' ($record.bytes -eq 0)
        Require-InteropEnveloping ($Context.admittedFiles.ContainsKey($actual.path) -and $Context.admittedFiles[$actual.path].sha256 -ceq $actual.sha256 -and $Context.admittedFiles[$actual.path].bytes -eq $actual.bytes) 'MR_COLLECTION_CAPTURE_NOT_PARENT_ADMITTED'
    }
    return $identity
}

function Get-InteropMultiReferenceCollectionState([string]$InputPath, [string]$InputHash, [string]$CollectionDirectory, [string]$AssessmentPath) {
    & {
        param($InputPath, $InputHash, $CollectionDirectory, $AssessmentPath)
        $runnerInputPath = [IO.Path]::GetFullPath($InputPath); $expectedRunnerInputHash = $InputHash
        $inputRecord = Get-InteropEnvelopingRecord $runnerInputPath
        Require-InteropEnveloping ($inputRecord.sha256 -ceq $InputHash) 'MR_COLLECTION_INPUT_PIN_CHANGED'
        $runnerInputs = Get-Content -LiteralPath $runnerInputPath -Raw | ConvertFrom-Json -DateKind String
        $assessmentRecord = Get-InteropEnvelopingRecord $AssessmentPath
        $assessment = Get-Content -LiteralPath $AssessmentPath -Raw | ConvertFrom-Json -DateKind String
        $collectionRoot = [IO.Path]::GetFullPath($CollectionDirectory)
        Assert-InteropMultiReferenceCollectionHeader $assessment $runnerInputs $runnerInputPath $InputHash $collectionRoot $assessmentRecord.path
        . (Join-Path $PSScriptRoot 'Interop-CollectionAdmission.ps1')
        $normal = Get-InteropOwnedCollectionRecords $assessmentRecord.path $runnerInputPath
        Require-InteropEnveloping ($normal.fullCollectionRevalidated -is [bool] -and $normal.fullCollectionRevalidated -and $normal.archivedSourcesUsed -is [bool] -and !$normal.archivedSourcesUsed -and $normal.parentNativeExit -eq 0 -and $normal.nativeProcessesStarted -eq 0) 'MR_COLLECTION_CURRENT_NORMAL_ADMISSION_REQUIRED'
        . (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $runnerInputs.repositoryRoot -ReferenceAuditReport $runnerInputs.currentR70Report.path -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/Checks.ps1')
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/Primary.ps1')
        . (Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')
        $specifications = @($verificationRegistry.groups | Where-Object group -CEQ 'multireference88')
        Require-InteropEnveloping ($specifications.Count -eq 1) 'MR_COLLECTION_REGISTRY_GROUP_REQUIRED'
        $spec = $specifications[0]
        $fixture = Get-Content -LiteralPath $runnerInputs.pairedFixture.assessment.path -Raw | ConvertFrom-Json -DateKind String
        $policyRecord=Assert-InteropEnvelopingRecord $runnerInputs.pairedFixture.publicFixturePolicy (Join-Path $runnerInputs.repositoryRoot 'development/interop-verification/tools/Detached-PublicFixture.ps1')
        . $policyRecord.path
        $declarationRecord=Assert-InteropEnvelopingRecord $runnerInputs.pairedFixture.publicFixtureDeclaration
        $publicDeclaration=Read-DetachedPublicFixtureDeclaration $declarationRecord.path $declarationRecord.sha256
        Require-InteropEnveloping ($publicDeclaration.sourceSyntheticManifestSha256 -ceq $fixture.manifest.sha256 -and $fixture.publicFixtureDeclaration.sha256 -ceq $declarationRecord.sha256 -and (Same-InteropEnvelopingPath $fixture.publicFixtureDeclaration.path $declarationRecord.path)) 'MR_COLLECTION_PREDECLARED_FIXTURE_SOURCE_REQUIRED'
        $admitted = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($record in $assessment.files) { Require-InteropEnveloping ($admitted.TryAdd([IO.Path]::GetFullPath($record.path), $record)) 'MR_COLLECTION_DUPLICATE_ADMITTED_FILE' }
        foreach($record in @($policyRecord,$declarationRecord)){Require-InteropEnveloping ($admitted.ContainsKey($record.path) -and $admitted[$record.path].sha256 -ceq $record.sha256) 'MR_COLLECTION_PUBLIC_FIXTURE_NOT_PARENT_ADMITTED'}
        $contexts = @(foreach ($engine in @('INTELLIJ', 'JACOCO')) {
            $processRoot = Join-Path $collectionRoot "processes/$engine/multireference88"
            $nativeRecord = Get-InteropEnvelopingRecord (Join-Path $processRoot 'java/result.json')
            $launchRecord = Get-InteropEnvelopingRecord (Join-Path $processRoot 'java/launch.json')
            $argumentFile = Get-InteropEnvelopingRecord (Join-Path $processRoot 'java.args')
            $reportRecord = Get-InteropEnvelopingRecord (Join-Path $collectionRoot "reports/$engine/multireference88.json")
            $native = Get-Content -LiteralPath $nativeRecord.path -Raw | ConvertFrom-Json -DateKind String
            $launch = Get-Content -LiteralPath $launchRecord.path -Raw | ConvertFrom-Json -DateKind String
            $report = Get-Content -LiteralPath $reportRecord.path -Raw | ConvertFrom-Json -DateKind String
            $data = Join-Path $collectionRoot "native/$engine/multireference88.$(if ($engine -ceq 'INTELLIJ') { 'ic' } else { 'exec' })"
            $resource = Join-Path $collectionRoot "resources/$engine/multireference88.tsv"
            $arguments = @('-Xmx256m', '-XX:ActiveProcessorCount=1', ('-javaagent:' + $runnerInputs.originAgent.path + '=' + $runnerInputs.resourceManifest.path + '|' + $resource))
            if ($engine -ceq 'INTELLIJ') {
                $options = Join-Path $processRoot 'intellij.options'
                $expressions = @($runnerInputs.measuredClasses | ForEach-Object { '^' + [regex]::Escape($_.relativePath.Substring(0, $_.relativePath.Length - 6).Replace('/', '.')) + '$' })
                Require-InteropEnveloping ([IO.File]::ReadAllText($options) -ceq (((@($data, 'false', 'false', 'false', 'false') + $expressions) -join "`n") + "`n")) 'MR_COLLECTION_INTELLIJ_FILTER_CHANGED'
                $arguments += '-javaagent:' + $runnerInputs.agents.INTELLIJ.path + '=' + $options
            } else {
                $includes = @($runnerInputs.measuredClasses | ForEach-Object { $_.relativePath.Substring(0, $_.relativePath.Length - 6).Replace('/', '.') }) -join ':'
                $arguments += '-javaagent:' + $runnerInputs.agents.JACOCO.path + '=destfile=' + $data + ',append=false,dumponexit=true,includes=' + $includes
            }
            $cp = @(Get-CallerRuntimePools 'multireference' | ForEach-Object path) + @($runnerInputs.productJar.path) + @($runnerInputs.runtimeJars.path)
            $arguments += @('-cp', ($cp -join [IO.Path]::PathSeparator), 'kotlinxmlsigner.privatefixtures.multireference.MultiHostProbe', (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/multireference'), (Join-Path $processRoot 'observations'), $runnerInputs.pairedFixture.root)
            . (Join-Path $runnerInputs.repositoryRoot 'development/interop-verification/tools/Read-MultiReferenceChecks.ps1')
            $usage=@($report.files|Where-Object {Same-InteropEnvelopingPath $_.path (Join-Path $processRoot 'observations/paired-key-usage.tsv')});Require-InteropEnveloping ($usage.Count -eq 1) 'MR_COLLECTION_KEY_USAGE_REQUIRED'
            $context = [pscustomobject]@{ actualUsage=$usage[0]; engine = $engine; collectionRoot = $collectionRoot; processRoot = $processRoot; assessment = $assessment; inputs = $runnerInputs; spec = $spec; fixture = $fixture; publicDeclaration = $publicDeclaration; admittedFiles = $admitted; native = $native; launch = $launch; nativeRecord = $nativeRecord; launchRecord = $launchRecord; stdout = (Get-InteropEnvelopingRecord (Join-Path $processRoot 'java/stdout.log') $true); stderr = (Get-InteropEnvelopingRecord (Join-Path $processRoot 'java/stderr.log') $true); argumentFile = $argumentFile; actualArguments = @(Read-InteropEnvelopingArguments $argumentFile.path); expectedArguments = $arguments; report = $report; reportRecord = $reportRecord }
            $identity = Assert-InteropMultiReferenceEngineValues $context
            $context | Add-Member -NotePropertyName processIdentity -NotePropertyValue $identity.key
            $context
        })
        $parity = Compare-MultiReferenceCaptureValues $contexts[0].report $contexts[1].report
        foreach ($name in $parity.Keys) { Require-InteropEnveloping ($parity[$name] -ceq $assessment.multireferenceParity.$name) 'MR_COLLECTION_ADMITTED_PARITY_CHANGED' }
        $protocol=Assert-MultiReferenceProtocolControls $collectionRoot
        Require-InteropEnveloping ($protocol.count -eq 50 -and $protocol.passed -is [bool] -and $protocol.passed -and $protocol.nativeExecuted -is [bool] -and !$protocol.nativeExecuted -and $protocol.wireMutationsReappliedReadOnly -is [bool] -and $protocol.wireMutationsReappliedReadOnly) 'MR_COLLECTION_PROTOCOL_READONLY_REPLAY_REQUIRED'
        $protocolRecord=Assert-InteropEnvelopingRecord $protocol.result
        Require-InteropEnveloping ($admitted.ContainsKey($protocolRecord.path) -and $admitted[$protocolRecord.path].sha256 -ceq $protocolRecord.sha256) 'MR_COLLECTION_PROTOCOL_NOT_PARENT_ADMITTED'
        $records = @($normal.records) + @($inputRecord, $assessmentRecord, (Get-InteropEnvelopingRecord $runnerInputs.pairedFixture.assessment.path), (Get-InteropEnvelopingRecord $runnerInputs.java.path))
        $closure = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($record in $records) {
            $actual = Assert-InteropEnvelopingRecord $record '' ($record.bytes -eq 0)
            if ($closure.ContainsKey($actual.path)) { Require-InteropEnveloping ($closure[$actual.path].sha256 -ceq $actual.sha256) 'MR_COLLECTION_FILE_IDENTITY_CONFLICT' } else { $closure.Add($actual.path, $actual) }
        }
        [pscustomobject]@{ inputs = $runnerInputs; inputRecord = $inputRecord; assessment = $assessment; assessmentRecord = $assessmentRecord; collectionRoot = $collectionRoot; contexts = $contexts; parity = $parity; publicDeclaration = $publicDeclaration; parentPid = $normal.parentPid; records = @($closure.Values | Sort-Object path); scope = "CURRENT_NORMAL_$($normal.scope)_NO_ARCHIVE_OR_REPLAY" }
    } $InputPath $InputHash $CollectionDirectory $AssessmentPath
}

function Test-InteropMultiReferenceLineage($State) {
    & {
        param($State)
        . (Join-Path $State.inputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $State.inputs.repositoryRoot -ReferenceAuditReport $State.inputs.currentR70Report.path -PairedFixtureAssessment $State.inputs.pairedFixture.assessment.path
        . (Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')
        . (Join-Path $State.inputs.repositoryRoot 'development/interop-verification/tools/Read-MultiReferenceChecks.ps1')
        $cases = [Collections.Generic.List[object]]::new()
        foreach ($context in $State.contexts) {
            $null = Assert-InteropMultiReferenceEngineValues $context
            $cases.Add([pscustomobject][ordered]@{ id = ('POSITIVE_' + $context.engine); expected = 'ACCEPT'; passed = $true; diagnostic = $null; scope = 'IO_ONLY_NO_NEW_PROCESS' })
        }
        $matrix = @(
            @{ id = 'UNKNOWN_ENGINE'; reason = 'MR_COLLECTION_UNKNOWN_ENGINE' },
            @{ id = 'ENGINE_ROOT'; reason = 'MR_COLLECTION_ENGINE_CAPTURE_ROOT_CHANGED' },
            @{ id = 'CAPTURE_ROOT'; reason = 'MR_COLLECTION_ENGINE_CAPTURE_ROOT_CHANGED' },
            @{ id = 'REPORT_HASH'; reason = 'Multi-reference derived index differs from actual wire.' },
            @{ id = 'FIXTURE'; reason = 'MR_COLLECTION_CURRENT_FIXTURE_BINDING_CHANGED' },
            @{ id = 'NATIVE_PID'; reason = 'COLLECTION_PROCESS_PID_MISMATCH' },
            @{ id = 'NATIVE_BOOLEAN'; reason = 'COLLECTION_PROCESS_EXIT_MISMATCH' },
            @{ id = 'ARGUMENTS'; reason = 'MR_COLLECTION_NATIVE_ARGUMENTS_CHANGED' },
            @{ id = 'PROFILE'; reason = 'MR_COLLECTION_MULTIREFERENCE_PROFILE_REQUIRED' },
            @{ id = 'EXTRA_CAPTURE'; reason = 'Multi-reference derived index differs from actual wire.' },
            @{ id = 'ASSESSMENT_BOOLEAN'; reason = 'MR_COLLECTION_NORMAL_TYPED_SUCCESS_REQUIRED' },
            @{ id = 'ASSESSMENT_INPUT_HASH'; reason = 'MR_COLLECTION_INPUT_BINDING_CHANGED' }
        )
        foreach ($test in $matrix) {
            $values = [ordered]@{}
            foreach ($property in $State.contexts[0].PSObject.Properties) { $values.Add($property.Name, $property.Value) }
            $copy = [pscustomobject]$values
            foreach ($property in @('report', 'spec', 'native')) { $copy.$property = $copy.$property | ConvertTo-Json -Depth 30 | ConvertFrom-Json -DateKind String }
            $patch = [ordered]@{ mutation = $test.id; syntheticProtocolCopy = $true; actualFilesModified = $false }
            switch ($test.id) {
                UNKNOWN_ENGINE { $copy.engine = 'UNKNOWN'; $patch.value = 'UNKNOWN' }
                ENGINE_ROOT { $copy.engine = 'JACOCO'; $patch.value = 'JACOCO with the INTELLIJ process root' }
                CAPTURE_ROOT { $copy.report.wireDirectory = Join-Path $State.collectionRoot 'processes/JACOCO/multireference88/observations'; $patch.value = $copy.report.wireDirectory }
                REPORT_HASH { $copy.report.files[0].sha256 = '0' * 64; $patch.value = $copy.report.files[0] }
                FIXTURE { $copy.report.fixtureManifest.sha256 = '0' * 64; $patch.value = $copy.report.fixtureManifest }
                NATIVE_PID { $copy.native.pid++; $patch.value = $copy.native.pid }
                NATIVE_BOOLEAN { $copy.native.exited = 'true'; $patch.value = 'exited string instead of Boolean' }
                ARGUMENTS { $copy.actualArguments = [string[]]$copy.actualArguments.Clone(); $copy.actualArguments[5] = 'unadmitted-classpath'; $patch.value = 'unadmitted-classpath' }
                PROFILE { $copy.spec.callerRuntimeProfile = 'legacy'; $patch.value = 'legacy' }
                EXTRA_CAPTURE { $copy.report.captures += @($copy.report.captures[0]); $patch.value = 'thirtieth duplicate capture' }
                ASSESSMENT_BOOLEAN { $copy.assessment = $State.assessment | ConvertTo-Json -Depth 40 | ConvertFrom-Json -DateKind String; $copy.assessment.completed = 'true'; $patch.value = 'completed string instead of Boolean' }
                ASSESSMENT_INPUT_HASH { $copy.assessment = $State.assessment | ConvertTo-Json -Depth 40 | ConvertFrom-Json -DateKind String; $copy.assessment.inputs.sha256 = '0' * 64; $patch.value = '0' * 64 }
            }
            $reason = $null
            try {
                Assert-InteropMultiReferenceCollectionHeader $copy.assessment $State.inputs $State.inputRecord.path $State.inputRecord.sha256 $State.collectionRoot $State.assessmentRecord.path
                $null = Assert-InteropMultiReferenceEngineValues $copy
            } catch { $reason = $_.Exception.Message }
            Require-InteropEnveloping ($reason -ceq $test.reason) ('MR_COLLECTION_LINEAGE_CONTROL_FAILED: ' + $test.id + ': ' + $reason)
            $cases.Add([pscustomobject][ordered]@{ id = $test.id; expected = 'REJECT'; passed = $true; diagnostic = $reason; patch = $patch; scope = 'EXPLICIT_MUTATED_COPY_NO_ACTUAL_NATIVE_CLAIM' })
        }
        return [pscustomobject][ordered]@{ schema = 'kxs-independent-multireference-lineage-controls-v1'; passed = $true; count = 14; positive = 2; negative = 12; cases = $cases.ToArray(); nativeProcessesStarted = 0; actualFilesModified = $false; cryptographicCaseCredit = 0; coverageCredit = 0 }
    } $State
}

function Assert-InteropMultiReferenceRecipePins($Context) {
    Require-InteropEnveloping ($Context.report.fixtureManifest.sha256 -ceq $Context.publicDeclaration.sourceSyntheticManifestSha256) 'MR_COLLECTION_PREDECLARED_FIXTURE_SOURCE_REQUIRED'
    $plan=@(Get-MultiPlan 'PORTABLE29')
    Require-InteropEnveloping ($plan.Count -eq 29 -and $Context.report.captures.Count -eq 29) 'MR_COLLECTION_PREDECLARED_ORACLE_RECIPE_REQUIRED'
    for($index=0;$index -lt 29;$index++){
        $recipe=$plan[$index];$capture=$Context.report.captures[$index]
        Require-InteropEnveloping ($capture.id -ceq $recipe.id -and $capture.role -ceq $recipe.role -and $capture.algorithm -ceq $recipe.algorithm -and $capture.publicKey.sha256 -ceq $Context.publicDeclaration.publicKeyHashes[$recipe.role] -and (ConvertTo-MultiReferenceStableJson @($capture.targets)) -ceq (ConvertTo-MultiReferenceStableJson @($recipe.targets))) 'MR_COLLECTION_PREDECLARED_ORACLE_RECIPE_REQUIRED'
    }
}
function Assert-InteropMultiReferenceOutput([string]$OutputDirectory,$Inputs) {
    Require-InteropEnveloping ([IO.Path]::IsPathFullyQualified($OutputDirectory)) 'MR_ORACLE_ABSOLUTE_OUTPUT_REQUIRED'
    $output=[IO.Path]::GetFullPath($OutputDirectory)
    $roots=@([IO.Path]::GetFullPath($Inputs.outputRoot),[IO.Path]::GetFullPath((Join-Path $Inputs.repositoryRoot 'build')))
    Require-InteropEnveloping (!(Test-Path -LiteralPath $output) -and @($roots|Where-Object{$output.StartsWith(($_.TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)}).Count -ge 1) 'MR_ORACLE_NEW_CONFINED_OUTPUT_REQUIRED'
    $ancestor=[IO.DirectoryInfo]::new($output).Parent
    while($null -ne $ancestor){Require-InteropEnveloping (!$ancestor.Exists -or !($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'MR_ORACLE_OUTPUT_REPARSE_ANCESTOR';$ancestor=$ancestor.Parent}
    return $output
}

function Get-InteropMultiReferenceOracleInputs($Context) {
    return @(foreach($capture in $Context.report.captures){
        $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=1048576
        $reader=[Xml.XmlReader]::Create($capture.xml.path,$settings)
        try{$document=[Xml.XmlDocument]::new();$document.XmlResolver=$null;$document.Load($reader)}finally{$reader.Dispose()}
        $ns=[Xml.XmlNamespaceManager]::new($document.NameTable);$ns.AddNamespace('ds','http://www.w3.org/2000/09/xmldsig#')
        $signatures=@($document.SelectNodes('//ds:Signature',$ns));Require-InteropEnveloping ($signatures.Count -eq 1) 'MR_ORACLE_CAPTURE_SIGNATURE_REQUIRED'
        $references=@($signatures[0].SelectNodes('ds:SignedInfo/ds:Reference',$ns))
        Require-InteropEnveloping ($references.Count -eq $capture.targets.Count) 'MR_ORACLE_ORDERED_REFERENCE_COUNT_REQUIRED'
        $digests=@(for($n=0;$n -lt $references.Count;$n++){
            Require-InteropEnveloping ($references[$n].GetAttribute('URI') -ceq ('#'+$capture.targets[$n])) 'MR_ORACLE_ORDERED_REFERENCE_URI_REQUIRED'
            $value=@($references[$n].SelectNodes('ds:DigestValue',$ns));Require-InteropEnveloping ($value.Count -eq 1 -and $value[0].InnerText -cmatch '^[A-Za-z0-9+/]{43}=$') 'MR_ORACLE_CAPTURE_DIGEST_SHAPE';$value[0].InnerText
        })
        $signature=@($signatures[0].SelectNodes('ds:SignatureValue',$ns));Require-InteropEnveloping ($signature.Count -eq 1) 'MR_ORACLE_CAPTURE_SIGNATURE_VALUE_REQUIRED'
        @{id=$capture.id;xml=$capture.xml;publicKey=$capture.publicKey;targets=(Get-InteropEnvelopingRecord (Join-Path $Context.report.wireDirectory ('portable/'+$capture.id+'/targets.tsv')));expectedDigests=$digests;signatureSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Convert]::FromBase64String($signature[0].InnerText))).ToLowerInvariant()}
    })
}

function Test-InteropMultiReferenceOracleTransport($Context,[string]$ControllerDirectory,[string]$ObservationDirectory,[string]$SocketDirectory) {
    . (Join-Path $Context.inputs.repositoryRoot 'development/interop-verification/tools/Read-MultiReferenceChecks.ps1')
    $native=Get-Content -LiteralPath (Join-Path $ControllerDirectory 'result.json') -Raw|ConvertFrom-Json
    $assessment=Get-Content -LiteralPath (Join-Path $ObservationDirectory 'assessment.json') -Raw|ConvertFrom-Json
    $text=[IO.File]::ReadAllText((Join-Path $ObservationDirectory 'observations.tsv'))
    $inputs=@(Get-InteropMultiReferenceOracleInputs $Context)
    $result=Get-InteropMultiReferenceTransportControlValues $Context $native $assessment $text $inputs $SocketDirectory
    $result|Add-Member -NotePropertyName positiveActualNative0GenericFalse -NotePropertyValue ($result.positiveFrameAccepted -and $native.nativeExit -eq 0 -and $native.passed -eq $false)
    return $result
}

# Pure transport checks: synthetic callers receive frame validation only, never native credit.
function Get-InteropMultiReferenceTransportControlValues($Context,$Native,$Assessment,[string]$Text,$Inputs,[string]$SocketDirectory) {
    . (Join-Path $Context.inputs.repositoryRoot 'development/interop-verification/tools/Read-MultiReferenceChecks.ps1')
    $native=$Native;$assessment=$Assessment;$text=$Text;$inputs=$Inputs
    $positive=Assert-MultiObservations $native $inputs $assessment $text 'PORTABLE29' $Context.publicDeclaration.record.sha256 $SocketDirectory
    $matrix=[ordered]@{
        MISSING_ROW='MULTI_READER_WIRE_POPULATION';DUPLICATE_ROW='MULTI_READER_ROW_IDENTITY';UNKNOWN_ID='MULTI_READER_ROW_IDENTITY'
        CAPTURE_HASH_MISMATCH='MULTI_READER_CAPTURE_BINDING';WRONG_BOOLEAN='MULTI_READER_BOOLEAN_VECTOR'
        EXTRA_WARNING='MULTI_READER_REFERENCE_DIAGNOSTIC';MISSING_WARNING='MULTI_READER_REFERENCE_DIAGNOSTIC';WRONG_EXPECTED_DIGEST='MULTI_READER_REFERENCE_DIAGNOSTIC'
        UNKNOWN_CONTEXT='MULTI_READER_CONTEXT_IDENTITY';PROVIDER_MARKER_MISSING='MULTI_READER_STDOUT';OBSERVATION_HASH_MISMATCH='MULTI_READER_WIRE_HASH';ACTUAL_DIGEST_DISAGREEMENT='MULTI_READER_REFERENCE_DIAGNOSTIC'
    }
    $header=([regex]::Match($native.stderr,'(?m)^.+ org\.apache\.xml\.security\.signature\.Reference verify\r?$')).Value.TrimEnd([char]13)
    Require-InteropEnveloping ($header.Length -gt 0) 'MR_ORACLE_TRANSPORT_HEADER_REQUIRED'
    $ending=if($native.stderr.Contains("`r`n",[StringComparison]::Ordinal)){"`r`n"}else{"`n"}
    $zero=[Convert]::ToBase64String([byte[]]::new(32))
    $cases=@(foreach($id in $matrix.Keys){
        $n=$native|ConvertTo-Json -Depth 20|ConvertFrom-Json;$a=$assessment|ConvertTo-Json -Depth 20|ConvertFrom-Json
        $mutated=$text;$lines=@($text -split '\r?\n'|Where-Object {$_ -cne ''})
        switch($id){
            MISSING_ROW {$mutated=(@($lines|Select-Object -SkipLast 1) -join "`n")+"`n"}
            DUPLICATE_ROW {$lines[1]=$lines[0];$mutated=($lines -join "`n")+"`n"}
            UNKNOWN_ID {$fields=$lines[0].Split([char]9);$fields[0]='UNKNOWN';$lines[0]=$fields -join [char]9;$mutated=($lines -join "`n")+"`n"}
            CAPTURE_HASH_MISMATCH {$fields=$lines[0].Split([char]9);$fields[6]='0'*64;$lines[0]=$fields -join [char]9;$mutated=($lines -join "`n")+"`n"}
            WRONG_BOOLEAN {$fields=$lines[0].Split([char]9);$fields[2]='false';$lines[0]=$fields -join [char]9;$mutated=($lines -join "`n")+"`n"}
            EXTRA_WARNING {$end="ORACLE_CASE_END`tA01`tFIRST_TARGET_TAMPER";$n.stderr=$n.stderr.Replace($end,$header+$ending+'WARNING: synthetic unexpected diagnostic'+$ending+$end)}
            MISSING_WARNING {$pattern=[regex]::Escape($header)+'\r?\n'+[regex]::Escape('WARNING: Verification failed for URI "#A"')+'\r?\n';$n.stderr=[regex]::new($pattern).Replace($n.stderr,'',1)}
            WRONG_EXPECTED_DIGEST {$line='WARNING: Expected Digest: '+$inputs[0].expectedDigests[0];$n.stderr=[regex]::new([regex]::Escape($line)).Replace($n.stderr,('WARNING: Expected Digest: '+$zero),1)}
            UNKNOWN_CONTEXT {$n.stderr=$n.stderr.Replace("ORACLE_CASE_BEGIN`tA01`tORIGINAL","ORACLE_CASE_BEGIN`tUNKNOWN`tORIGINAL")}
            PROVIDER_MARKER_MISSING {$n.stdout=$n.stdout.Replace('PROVIDERS_UNCHANGED','PROVIDERS_CHANGED')}
            OBSERVATION_HASH_MISMATCH {$a.observationsSha256='0'*64}
            ACTUAL_DIGEST_DISAGREEMENT {$actual=([regex]::Match($n.stderr,'WARNING: Actual Digest: [A-Za-z0-9+/]{43}=')).Value;$n.stderr=[regex]::new([regex]::Escape($actual)).Replace($n.stderr,('WARNING: Actual Digest: '+$zero),1)}
        }
        if($id -cne 'OBSERVATION_HASH_MISMATCH'){$a.observationsSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($mutated))).ToLowerInvariant()}
        $reason=$null;try{$null=Assert-MultiObservations $n $inputs $a $mutated 'PORTABLE29' $Context.publicDeclaration.record.sha256 $SocketDirectory}catch{$reason=$_.Exception.Message}
        Require-InteropEnveloping ($reason -ceq $matrix[$id]) ('MR_ORACLE_TRANSPORT_CONTROL_FAILED: '+$id+': '+$reason)
        [pscustomobject][ordered]@{id=$id;passed=$true;expected='REJECT';diagnostic=$reason;scope='SYNTHETIC_IN_MEMORY_COPY_NO_ACTUAL_NATIVE_CLAIM'}
    })
    return [pscustomobject][ordered]@{schema='kxs-independent-multireference-current-transport-controls-v1';passed=$true;engine=$Context.engine;positiveFrameAccepted=($positive.originalGenericPassed -eq $false);negativeControls=12;cases=$cases;nativeProcessesStarted=0;originalGenericOutcomeRewritten=$false;cryptographicCaseCredit=0;coverageCredit=0}
}
