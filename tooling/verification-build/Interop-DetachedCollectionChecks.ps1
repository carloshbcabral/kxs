# Reuses the established IO record/argfile/Normal-parent primitives; no collector replay.
. (Join-Path $PSScriptRoot 'Interop-EnvelopingCollectionChecks.ps1')
function Assert-InteropDetachedCollectionHeader($Assessment, $Inputs, [string]$InputPath, [string]$InputHash, [string]$CollectionRoot, [string]$AssessmentPath) {
    foreach ($name in @('completed', 'collectionPassed', 'parentOwnedProcessReceiptAvailable')) { Require-InteropEnveloping ($Assessment.$name -is [bool] -and $Assessment.$name) 'DD_COLLECTION_NORMAL_TYPED_SUCCESS_REQUIRED' }
    foreach ($name in @('parentReceiptOrTimestampsInvented', 'originalControllerExitRewritten')) { Require-InteropEnveloping ($Assessment.$name -is [bool] -and !$Assessment.$name) 'DD_COLLECTION_ORIGINAL_PARENT_REQUIRED' }
    Require-InteropEnveloping ($Assessment.inputs.sha256 -ceq $InputHash -and (Same-InteropEnvelopingPath $Assessment.inputs.path $InputPath)) 'DD_COLLECTION_INPUT_BINDING_CHANGED'
    $coverageScope = Get-InteropNormalCollectionScope $InputPath $InputHash
    Require-InteropEnveloping ($Assessment.schema -ceq 'portable-verification-collection-owned-v1' -and $Assessment.status -ceq 'PARENT_ADMITTED' -and $Assessment.phase -ceq 'Full' -and $Assessment.originalControllerExit -eq 0 -and $Assessment.groupsPerEngine -eq $coverageScope.groups -and $Assessment.processes.Count -eq $coverageScope.processes -and $Assessment.freshTraces -eq $coverageScope.processes -and $Assessment.freshModuleReceipts -eq $coverageScope.receipts -and $Assessment.PSObject.Properties.Name -cnotcontains 'sourceArchive') 'DD_COLLECTION_NORMAL_FULL_REQUIRED'
    Assert-InteropProtectedOriginScope $Assessment $Inputs $coverageScope.productClasses
    Require-InteropEnveloping ((Same-InteropEnvelopingPath $AssessmentPath (Join-Path $CollectionRoot 'assessment-owned.json')) -and (Same-InteropEnvelopingPath (Split-Path -Parent (Split-Path -Parent $CollectionRoot)) $Inputs.outputRoot) -and (Split-Path -Leaf (Split-Path -Parent $CollectionRoot)) -ceq 'full' -and (Split-Path -Leaf $CollectionRoot) -cmatch '^attempt-[0-9]{3}$') 'DD_COLLECTION_ROOT_BINDING_CHANGED'
    Require-InteropEnveloping (($Inputs.callerRuntimeProfiles.enveloping -join ',') -ceq 'enveloping' -and ($Inputs.callerRuntimeProfiles.legacy -join ',') -ceq 'internal,public,ecdsa-codec,ecdsa-engine-paired') 'DD_COLLECTION_CLOSED_CALLER_PROFILES_REQUIRED'
    $profileNames = if ($coverageScope.as4Pools) { 'as4-multipart,detached,enveloping,legacy,multireference,multisignature' }
        else { 'detached,enveloping,legacy,multireference,multisignature' }
    Require-InteropEnveloping ((@($Inputs.callerRuntimeProfiles.PSObject.Properties.Name|Sort-Object) -join ',') -ceq $profileNames -and ($Inputs.callerRuntimeProfiles.detached -join ',') -ceq 'detached' -and ($Inputs.callerRuntimeProfiles.multireference -join ',') -ceq 'multireference') 'DD_COLLECTION_CLOSED_CALLER_PROFILES_REQUIRED'
    if ($coverageScope.as4Pools) {
        Require-InteropEnveloping (($Inputs.callerRuntimeProfiles.'as4-multipart' -join '|') -ceq 'as4-transport|as4-bridge') 'AS4_COLLECTION_CLOSED_CALLER_PROFILE_REQUIRED'
    }
    Require-InteropEnveloping ($Assessment.ioProtocolControls.detached -eq 80 -and $Assessment.ioProtocolControls.total -eq 298 -and $Assessment.ioProtocolControls.originalTotal -eq 244 -and $Assessment.ioProtocolControls.append -eq 54 -and $Assessment.ioProtocolControls.multireference -eq 50 -and $Assessment.ioProtocolControls.nativeExecuted -is [bool] -and !$Assessment.ioProtocolControls.nativeExecuted -and ($Assessment.hostKeyStoreNotExecuted -join ',') -ceq 'ecdsa-engine167/EI167,enveloping92/EE092,detached192/DD192,multireference88/K01,append42/K01') 'DD_COLLECTION_PROTOCOL_AND_CURRENT_SCOPE_REQUIRED'
}
function Assert-InteropDetachedEngineValues($Context) {
    Require-InteropEnveloping ($Context.engine -cin @('INTELLIJ', 'JACOCO')) 'DD_COLLECTION_UNKNOWN_ENGINE'
    $expectedProcess = Join-Path $Context.collectionRoot ('processes/' + $Context.engine + '/detached192')
    Require-InteropEnveloping ((Same-InteropEnvelopingPath $Context.processRoot $expectedProcess) -and (Same-InteropEnvelopingPath $Context.report.wireDirectory (Join-Path $expectedProcess 'observations'))) 'DD_COLLECTION_ENGINE_CAPTURE_ROOT_CHANGED'
    Require-InteropEnveloping ($Context.spec.group -ceq 'detached192' -and $Context.spec.callerRuntimeProfile -ceq 'detached') 'DD_COLLECTION_DETACHED_PROFILE_REQUIRED'
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $identity = Read-CollectionProcessIdentity $Context.launch $Context.native 0 $seen
    $rows = @($Context.assessment.processes | Where-Object { $_.engine -ceq $Context.engine -and $_.group -ceq 'detached192' })
    Require-InteropEnveloping ($rows.Count -eq 1 -and $rows[0].processIdentity -ceq $identity.key -and $rows[0].pid -eq $identity.pid -and $rows[0].nativeExit -eq 0 -and $rows[0].processReceipt.sha256 -ceq $Context.nativeRecord.sha256 -and $rows[0].launch.sha256 -ceq $Context.launchRecord.sha256) 'DD_COLLECTION_NATIVE_IDENTITY_CHANGED'
    Require-InteropEnveloping ($Context.native.stdout -is [string] -and ($Context.native.stdout -cin @("DETACHED_HOST_REQUIRED191_PASS_ROW192_KEYSTORE_NEX`n", "DETACHED_HOST_REQUIRED191_PASS_ROW192_KEYSTORE_NEX`r`n")) -and $Context.native.stdout -ceq [IO.File]::ReadAllText($Context.stdout.path) -and $Context.native.stderr -ceq [IO.File]::ReadAllText($Context.stderr.path)) 'DD_COLLECTION_NATIVE_LOG_BYTES_CHANGED'
    Require-InteropEnveloping ($Context.launch.arguments.Count -eq 1 -and $Context.launch.arguments[0] -ceq ('@' + (Join-Path $expectedProcess 'java.args')) -and $Context.launch.deadlineSeconds -eq $Context.inputs.deadlineSeconds -and $Context.actualArguments.Count -eq $Context.expectedArguments.Count) 'DD_COLLECTION_NATIVE_ARGUMENTS_CHANGED'
    for ($index = 0; $index -lt $Context.actualArguments.Count; $index++) { Require-InteropEnveloping ($Context.actualArguments[$index] -ceq $Context.expectedArguments[$index]) 'DD_COLLECTION_NATIVE_ARGUMENTS_CHANGED' }
    $null = Assert-InteropEnvelopingRecord $Context.report.process (Join-Path $expectedProcess 'java/result.json')
    Require-InteropEnveloping ($Context.report.process.sha256 -ceq $Context.nativeRecord.sha256 -and $Context.report.fixtureManifest.sha256 -ceq $Context.fixture.manifest.sha256 -and (Same-InteropEnvelopingPath $Context.report.fixtureManifest.path $Context.fixture.manifest.path)) 'DD_COLLECTION_CURRENT_FIXTURE_BINDING_CHANGED'
    Validate-DetachedReport $Context.spec $Context.report
    Require-InteropEnveloping ($Context.report.files.Count -eq 163 -and $Context.report.captures.Count -eq 40) 'DD_COLLECTION_CAPTURE_POPULATION_CHANGED'
    Assert-InteropDetachedRecipePins $Context
    foreach ($record in @($Context.nativeRecord, $Context.launchRecord, $Context.stdout, $Context.stderr, $Context.argumentFile, $Context.reportRecord, $Context.report.fixtureManifest, $Context.report.actualUsage) + @($Context.report.files)) {
        $actual = Assert-InteropEnvelopingRecord $record '' ($record.bytes -eq 0)
        Require-InteropEnveloping ($Context.admittedFiles.ContainsKey($actual.path) -and $Context.admittedFiles[$actual.path].sha256 -ceq $actual.sha256 -and $Context.admittedFiles[$actual.path].bytes -eq $actual.bytes) 'DD_COLLECTION_CAPTURE_NOT_PARENT_ADMITTED'
    }
    return $identity
}

function Get-InteropDetachedCollectionState([string]$InputPath, [string]$InputHash, [string]$CollectionDirectory, [string]$AssessmentPath) {
    & {
        param($InputPath, $InputHash, $CollectionDirectory, $AssessmentPath)
        $runnerInputPath = [IO.Path]::GetFullPath($InputPath); $expectedRunnerInputHash = $InputHash
        $inputRecord = Get-InteropEnvelopingRecord $runnerInputPath
        Require-InteropEnveloping ($inputRecord.sha256 -ceq $InputHash) 'DD_COLLECTION_INPUT_PIN_CHANGED'
        $runnerInputs = Get-Content -LiteralPath $runnerInputPath -Raw | ConvertFrom-Json -DateKind String
        $assessmentRecord = Get-InteropEnvelopingRecord $AssessmentPath
        $assessment = Get-Content -LiteralPath $AssessmentPath -Raw | ConvertFrom-Json -DateKind String
        $collectionRoot = [IO.Path]::GetFullPath($CollectionDirectory)
        Assert-InteropDetachedCollectionHeader $assessment $runnerInputs $runnerInputPath $InputHash $collectionRoot $assessmentRecord.path
        . (Join-Path $PSScriptRoot 'Interop-CollectionAdmission.ps1')
        $normal = Get-InteropOwnedCollectionRecords $assessmentRecord.path $runnerInputPath
        Require-InteropEnveloping ($normal.fullCollectionRevalidated -is [bool] -and $normal.fullCollectionRevalidated -and $normal.archivedSourcesUsed -is [bool] -and !$normal.archivedSourcesUsed -and $normal.parentNativeExit -eq 0 -and $normal.nativeProcessesStarted -eq 0) 'DD_COLLECTION_CURRENT_NORMAL_ADMISSION_REQUIRED'
        . (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $runnerInputs.repositoryRoot -ReferenceAuditReport $runnerInputs.currentR70Report.path -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/Checks.ps1')
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/Primary.ps1')
        . (Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')
        $specifications = @($verificationRegistry.groups | Where-Object group -CEQ 'detached192')
        Require-InteropEnveloping ($specifications.Count -eq 1) 'DD_COLLECTION_REGISTRY_GROUP_REQUIRED'
        $spec = $specifications[0]
        $fixture = Get-Content -LiteralPath $runnerInputs.pairedFixture.assessment.path -Raw | ConvertFrom-Json -DateKind String
        $policyRecord=Assert-InteropEnvelopingRecord $runnerInputs.pairedFixture.publicFixturePolicy (Join-Path $runnerInputs.repositoryRoot 'development/interop-verification/tools/Detached-PublicFixture.ps1')
        . $policyRecord.path
        $declarationRecord=Assert-InteropEnvelopingRecord $runnerInputs.pairedFixture.publicFixtureDeclaration
        $publicDeclaration=Read-DetachedPublicFixtureDeclaration $declarationRecord.path $declarationRecord.sha256
        Require-InteropEnveloping ($publicDeclaration.sourceSyntheticManifestSha256 -ceq $fixture.manifest.sha256 -and $fixture.publicFixtureDeclaration.sha256 -ceq $declarationRecord.sha256 -and (Same-InteropEnvelopingPath $fixture.publicFixtureDeclaration.path $declarationRecord.path)) 'DD_COLLECTION_PREDECLARED_FIXTURE_SOURCE_REQUIRED'
        $admitted = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($record in $assessment.files) { Require-InteropEnveloping ($admitted.TryAdd([IO.Path]::GetFullPath($record.path), $record)) 'DD_COLLECTION_DUPLICATE_ADMITTED_FILE' }
        foreach($record in @($policyRecord,$declarationRecord)){Require-InteropEnveloping ($admitted.ContainsKey($record.path) -and $admitted[$record.path].sha256 -ceq $record.sha256) 'DD_COLLECTION_PUBLIC_FIXTURE_NOT_PARENT_ADMITTED'}
        $contexts = @(foreach ($engine in @('INTELLIJ', 'JACOCO')) {
            $processRoot = Join-Path $collectionRoot "processes/$engine/detached192"
            $nativeRecord = Get-InteropEnvelopingRecord (Join-Path $processRoot 'java/result.json')
            $launchRecord = Get-InteropEnvelopingRecord (Join-Path $processRoot 'java/launch.json')
            $argumentFile = Get-InteropEnvelopingRecord (Join-Path $processRoot 'java.args')
            $reportRecord = Get-InteropEnvelopingRecord (Join-Path $collectionRoot "reports/$engine/detached192.json")
            $native = Get-Content -LiteralPath $nativeRecord.path -Raw | ConvertFrom-Json -DateKind String
            $launch = Get-Content -LiteralPath $launchRecord.path -Raw | ConvertFrom-Json -DateKind String
            $report = Get-Content -LiteralPath $reportRecord.path -Raw | ConvertFrom-Json -DateKind String
            $data = Join-Path $collectionRoot "native/$engine/detached192.$(if ($engine -ceq 'INTELLIJ') { 'ic' } else { 'exec' })"
            $resource = Join-Path $collectionRoot "resources/$engine/detached192.tsv"
            $arguments = @('-Xmx256m', '-XX:ActiveProcessorCount=1', ('-javaagent:' + $runnerInputs.originAgent.path + '=' + $runnerInputs.resourceManifest.path + '|' + $resource))
            if ($engine -ceq 'INTELLIJ') {
                $options = Join-Path $processRoot 'intellij.options'
                $expressions = @($runnerInputs.measuredClasses | ForEach-Object { '^' + [regex]::Escape($_.relativePath.Substring(0, $_.relativePath.Length - 6).Replace('/', '.')) + '$' })
                Require-InteropEnveloping ([IO.File]::ReadAllText($options) -ceq (((@($data, 'false', 'false', 'false', 'false') + $expressions) -join "`n") + "`n")) 'DD_COLLECTION_INTELLIJ_FILTER_CHANGED'
                $arguments += '-javaagent:' + $runnerInputs.agents.INTELLIJ.path + '=' + $options
            } else {
                $includes = @($runnerInputs.measuredClasses | ForEach-Object { $_.relativePath.Substring(0, $_.relativePath.Length - 6).Replace('/', '.') }) -join ':'
                $arguments += '-javaagent:' + $runnerInputs.agents.JACOCO.path + '=destfile=' + $data + ',append=false,dumponexit=true,includes=' + $includes
            }
            $cp = @(Get-CallerRuntimePools 'detached' | ForEach-Object path) + @($runnerInputs.productJar.path) + @($runnerInputs.runtimeJars.path)
            $arguments += @('-cp', ($cp -join [IO.Path]::PathSeparator), 'kotlinxmlsigner.privatefixtures.detached.DetachedHostProbe', (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/detached/assets'), (Join-Path $processRoot 'observations'), $runnerInputs.pairedFixture.root)
            . (Join-Path $runnerInputs.repositoryRoot 'development/interop-verification/tools/Read-DetachedChecks.ps1')
            $context = [pscustomobject]@{ engine = $engine; collectionRoot = $collectionRoot; processRoot = $processRoot; assessment = $assessment; inputs = $runnerInputs; spec = $spec; fixture = $fixture; publicDeclaration = $publicDeclaration; admittedFiles = $admitted; native = $native; launch = $launch; nativeRecord = $nativeRecord; launchRecord = $launchRecord; stdout = (Get-InteropEnvelopingRecord (Join-Path $processRoot 'java/stdout.log') $true); stderr = (Get-InteropEnvelopingRecord (Join-Path $processRoot 'java/stderr.log') $true); argumentFile = $argumentFile; actualArguments = @(Read-InteropEnvelopingArguments $argumentFile.path); expectedArguments = $arguments; report = $report; reportRecord = $reportRecord }
            $identity = Assert-InteropDetachedEngineValues $context
            $context | Add-Member -NotePropertyName processIdentity -NotePropertyValue $identity.key
            $context
        })
        $parity = Compare-DetachedCaptureValues $contexts[0].report $contexts[1].report
        foreach ($name in $parity.Keys) { Require-InteropEnveloping ($parity[$name] -ceq $assessment.detachedParity.$name) 'DD_COLLECTION_ADMITTED_PARITY_CHANGED' }
        $protocol=Assert-DetachedProtocolControls $collectionRoot
        Require-InteropEnveloping ($protocol.count -eq 80 -and $protocol.passed -is [bool] -and $protocol.passed -and $protocol.nativeExecuted -is [bool] -and !$protocol.nativeExecuted -and $protocol.wireMutationsReappliedReadOnly -is [bool] -and $protocol.wireMutationsReappliedReadOnly) 'DD_COLLECTION_PROTOCOL_READONLY_REPLAY_REQUIRED'
        $protocolRecord=Assert-InteropEnvelopingRecord $protocol.result
        Require-InteropEnveloping ($admitted.ContainsKey($protocolRecord.path) -and $admitted[$protocolRecord.path].sha256 -ceq $protocolRecord.sha256) 'DD_COLLECTION_PROTOCOL_NOT_PARENT_ADMITTED'
        $records = @($normal.records) + @($inputRecord, $assessmentRecord, (Get-InteropEnvelopingRecord $runnerInputs.pairedFixture.assessment.path), (Get-InteropEnvelopingRecord $runnerInputs.java.path))
        $closure = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($record in $records) {
            $actual = Assert-InteropEnvelopingRecord $record '' ($record.bytes -eq 0)
            if ($closure.ContainsKey($actual.path)) { Require-InteropEnveloping ($closure[$actual.path].sha256 -ceq $actual.sha256) 'DD_COLLECTION_FILE_IDENTITY_CONFLICT' } else { $closure.Add($actual.path, $actual) }
        }
        [pscustomobject]@{ inputs = $runnerInputs; inputRecord = $inputRecord; assessment = $assessment; assessmentRecord = $assessmentRecord; collectionRoot = $collectionRoot; contexts = $contexts; parity = $parity; publicDeclaration = $publicDeclaration; parentPid = $normal.parentPid; records = @($closure.Values | Sort-Object path); scope = "CURRENT_NORMAL_$($normal.scope)_NO_ARCHIVE_OR_REPLAY" }
    } $InputPath $InputHash $CollectionDirectory $AssessmentPath
}

function Test-InteropDetachedLineage($State) {
    & {
        param($State)
        . (Join-Path $State.inputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $State.inputs.repositoryRoot -ReferenceAuditReport $State.inputs.currentR70Report.path -PairedFixtureAssessment $State.inputs.pairedFixture.assessment.path
        . (Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')
        . (Join-Path $State.inputs.repositoryRoot 'development/interop-verification/tools/Read-DetachedChecks.ps1')
        $cases = [Collections.Generic.List[object]]::new()
        foreach ($context in $State.contexts) {
            $null = Assert-InteropDetachedEngineValues $context
            $cases.Add([pscustomobject][ordered]@{ id = ('POSITIVE_' + $context.engine); expected = 'ACCEPT'; passed = $true; diagnostic = $null; scope = 'IO_ONLY_NO_NEW_PROCESS' })
        }
        $matrix = @(
            @{ id = 'UNKNOWN_ENGINE'; reason = 'DD_COLLECTION_UNKNOWN_ENGINE' },
            @{ id = 'ENGINE_ROOT'; reason = 'DD_COLLECTION_ENGINE_CAPTURE_ROOT_CHANGED' },
            @{ id = 'CAPTURE_ROOT'; reason = 'DD_COLLECTION_ENGINE_CAPTURE_ROOT_CHANGED' },
            @{ id = 'REPORT_HASH'; reason = 'Detached derived wire index differs from the original typed wire.' },
            @{ id = 'FIXTURE'; reason = 'DD_COLLECTION_CURRENT_FIXTURE_BINDING_CHANGED' },
            @{ id = 'NATIVE_PID'; reason = 'COLLECTION_PROCESS_PID_MISMATCH' },
            @{ id = 'NATIVE_BOOLEAN'; reason = 'COLLECTION_PROCESS_EXIT_MISMATCH' },
            @{ id = 'ARGUMENTS'; reason = 'DD_COLLECTION_NATIVE_ARGUMENTS_CHANGED' },
            @{ id = 'PROFILE'; reason = 'DD_COLLECTION_DETACHED_PROFILE_REQUIRED' },
            @{ id = 'EXTRA_CAPTURE'; reason = 'Detached derived wire index differs from the original typed wire.' },
            @{ id = 'ASSESSMENT_BOOLEAN'; reason = 'DD_COLLECTION_NORMAL_TYPED_SUCCESS_REQUIRED' },
            @{ id = 'ASSESSMENT_INPUT_HASH'; reason = 'DD_COLLECTION_INPUT_BINDING_CHANGED' }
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
                CAPTURE_ROOT { $copy.report.wireDirectory = Join-Path $State.collectionRoot 'processes/JACOCO/detached192/observations'; $patch.value = $copy.report.wireDirectory }
                REPORT_HASH { $copy.report.files[0].sha256 = '0' * 64; $patch.value = $copy.report.files[0] }
                FIXTURE { $copy.report.fixtureManifest.sha256 = '0' * 64; $patch.value = $copy.report.fixtureManifest }
                NATIVE_PID { $copy.native.pid++; $patch.value = $copy.native.pid }
                NATIVE_BOOLEAN { $copy.native.exited = 'true'; $patch.value = 'exited string instead of Boolean' }
                ARGUMENTS { $copy.actualArguments = [string[]]$copy.actualArguments.Clone(); $copy.actualArguments[5] = 'unadmitted-classpath'; $patch.value = 'unadmitted-classpath' }
                PROFILE { $copy.spec.callerRuntimeProfile = 'legacy'; $patch.value = 'legacy' }
                EXTRA_CAPTURE { $copy.report.captures += @($copy.report.captures[0]); $patch.value = 'forty-first duplicate capture' }
                ASSESSMENT_BOOLEAN { $copy.assessment = $State.assessment | ConvertTo-Json -Depth 40 | ConvertFrom-Json -DateKind String; $copy.assessment.completed = 'true'; $patch.value = 'completed string instead of Boolean' }
                ASSESSMENT_INPUT_HASH { $copy.assessment = $State.assessment | ConvertTo-Json -Depth 40 | ConvertFrom-Json -DateKind String; $copy.assessment.inputs.sha256 = '0' * 64; $patch.value = '0' * 64 }
            }
            $reason = $null
            try {
                Assert-InteropDetachedCollectionHeader $copy.assessment $State.inputs $State.inputRecord.path $State.inputRecord.sha256 $State.collectionRoot $State.assessmentRecord.path
                $null = Assert-InteropDetachedEngineValues $copy
            } catch { $reason = $_.Exception.Message }
            Require-InteropEnveloping ($reason -ceq $test.reason) ('DD_COLLECTION_LINEAGE_CONTROL_FAILED: ' + $test.id + ': ' + $reason)
            $cases.Add([pscustomobject][ordered]@{ id = $test.id; expected = 'REJECT'; passed = $true; diagnostic = $reason; patch = $patch; scope = 'EXPLICIT_MUTATED_COPY_NO_ACTUAL_NATIVE_CLAIM' })
        }
        return [pscustomobject][ordered]@{ schema = 'kxs-independent-detached-lineage-controls-v1'; passed = $true; count = 14; positive = 2; negative = 12; cases = $cases.ToArray(); nativeProcessesStarted = 0; actualFilesModified = $false; cryptographicCaseCredit = 0; coverageCredit = 0 }
    } $State
}

function Assert-InteropDetachedRecipePins($Context) {
    Require-InteropEnveloping ($Context.report.fixtureManifest.sha256 -ceq $Context.publicDeclaration.sourceSyntheticManifestSha256) 'DD_COLLECTION_PREDECLARED_FIXTURE_SOURCE_REQUIRED'
    for($index=0;$index -lt 40;$index++){
        $recipe=Get-DetachedRecipe $index 'PORTABLE40' $Context.publicDeclaration.publicKeyHashes;$capture=$Context.report.captures[$index]
        Require-InteropEnveloping ($capture.id -ceq $recipe.id -and $capture.publicKey.sha256 -ceq $recipe.publicKeySha256 -and $capture.resource.bytes -eq $recipe.resourceBytes -and $capture.resource.sha256 -ceq $recipe.resourceSha256 -and $capture.uriFile.sha256 -ceq $recipe.uriSha256 -and $capture.referenceUri -ceq $recipe.uri -and $capture.signatureMethod -ceq $recipe.signatureMethod) 'DD_COLLECTION_PREDECLARED_ORACLE_RECIPE_REQUIRED'
    }
}
function Assert-InteropDetachedOutput([string]$OutputDirectory,$Inputs) {
    Require-InteropEnveloping ([IO.Path]::IsPathFullyQualified($OutputDirectory)) 'DD_ORACLE_ABSOLUTE_OUTPUT_REQUIRED'
    $output=[IO.Path]::GetFullPath($OutputDirectory)
    $roots=@([IO.Path]::GetFullPath($Inputs.outputRoot),[IO.Path]::GetFullPath((Join-Path $Inputs.repositoryRoot 'build')))
    Require-InteropEnveloping (!(Test-Path -LiteralPath $output) -and @($roots|Where-Object{$output.StartsWith(($_.TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)}).Count -ge 1) 'DD_ORACLE_NEW_CONFINED_OUTPUT_REQUIRED'
    $ancestor=[IO.DirectoryInfo]::new($output).Parent
    while($null -ne $ancestor){Require-InteropEnveloping (!$ancestor.Exists -or !($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'DD_ORACLE_OUTPUT_REPARSE_ANCESTOR';$ancestor=$ancestor.Parent}
    return $output
}
