# IO-only lineage and closure checks for the current admitted Normal Full collection.
# This adapter never reconciles an unsuccessful parent or uses archived sources.
. (Join-Path $PSScriptRoot 'Interop-CollectionAdmission.ps1')
function Require-InteropEnveloping([bool]$Condition, [string]$Code) { if (!$Condition) { throw $Code } }
function Same-InteropEnvelopingPath([string]$Left, [string]$Right) {
    return [string]::Equals([IO.Path]::GetFullPath($Left), [IO.Path]::GetFullPath($Right), [StringComparison]::OrdinalIgnoreCase)
}
function Get-InteropEnvelopingRecord([string]$Path, [bool]$AllowEmpty = $false) {
    Require-InteropEnveloping ([IO.Path]::IsPathFullyQualified($Path)) 'EE_COLLECTION_ABSOLUTE_FILE_REQUIRED'
    $file = Get-Item -LiteralPath $Path
    Require-InteropEnveloping (!$file.PSIsContainer -and !($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and ($AllowEmpty -or $file.Length -gt 0)) 'EE_COLLECTION_REGULAR_FILE_REQUIRED'
    $ancestor = $file.Directory
    while ($null -ne $ancestor) { Require-InteropEnveloping (!($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'EE_COLLECTION_REPARSE_ANCESTOR'; $ancestor = $ancestor.Parent }
    return [pscustomobject][ordered]@{ path = $file.FullName; bytes = $file.Length; sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
}
function Assert-InteropEnvelopingRecord($Record, [string]$ExpectedPath = '', [bool]$AllowEmpty = $false) {
    Require-InteropEnveloping ($Record.sha256 -cmatch '^[a-f0-9]{64}$' -and ($ExpectedPath -ceq '' -or (Same-InteropEnvelopingPath $Record.path $ExpectedPath))) 'EE_COLLECTION_RECORD_PATH_OR_PIN'
    $actual = Get-InteropEnvelopingRecord $Record.path $AllowEmpty
    Require-InteropEnveloping ($Record.bytes -eq $actual.bytes -and $Record.sha256 -ceq $actual.sha256) 'EE_COLLECTION_RECORD_BYTES_CHANGED'
    return $actual
}
function Assert-InteropProtectedOriginScope($Assessment, $Inputs, [int]$ExpectedProductClasses) {
    $classes = @($Inputs.measuredClasses)
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($class in $classes) {
        Require-InteropEnveloping ($class.sha256 -cmatch '^[a-f0-9]{64}$' -and $names.Add($class.relativePath)) 'INTEROP_COLLECTION_DUPLICATE_OR_UNPINNED_ORIGIN'
    }
    $product = @($classes | Where-Object relativePath -CLike 'kotlinxmlsigner/*.class')
    $parser = @($classes | Where-Object relativePath -CMatch '^nl/adaptivity/xmlutil/core/KtXmlReader(?:\$.*)?\.class$')
    $expectedOrigins = $ExpectedProductClasses + 8
    Require-InteropEnveloping ($Assessment.originResourcesPerProcess -eq $expectedOrigins -and $classes.Count -eq $expectedOrigins -and
        $product.Count -eq $ExpectedProductClasses -and $parser.Count -eq 8) 'INTEROP_COLLECTION_CURRENT_ORIGIN_SCOPE_REQUIRED'
}
function Assert-InteropEnvelopingCollectionHeader($Assessment, $Inputs, [string]$InputPath, [string]$InputHash, [string]$CollectionRoot, [string]$AssessmentPath) {
    foreach ($name in @('completed', 'collectionPassed', 'parentOwnedProcessReceiptAvailable')) { Require-InteropEnveloping ($Assessment.$name -is [bool] -and $Assessment.$name) 'EE_COLLECTION_NORMAL_TYPED_SUCCESS_REQUIRED' }
    foreach ($name in @('parentReceiptOrTimestampsInvented', 'originalControllerExitRewritten')) { Require-InteropEnveloping ($Assessment.$name -is [bool] -and !$Assessment.$name) 'EE_COLLECTION_ORIGINAL_PARENT_REQUIRED' }
    Require-InteropEnveloping ($Assessment.inputs.sha256 -ceq $InputHash -and (Same-InteropEnvelopingPath $Assessment.inputs.path $InputPath)) 'EE_COLLECTION_INPUT_BINDING_CHANGED'
    $coverageScope = Get-InteropNormalCollectionScope $InputPath $InputHash
    Require-InteropEnveloping ($Assessment.schema -ceq 'portable-verification-collection-owned-v1' -and $Assessment.status -ceq 'PARENT_ADMITTED' -and $Assessment.phase -ceq 'Full' -and $Assessment.originalControllerExit -eq 0 -and $Assessment.groupsPerEngine -eq $coverageScope.groups -and $Assessment.processes.Count -eq $coverageScope.processes -and $Assessment.freshTraces -eq $coverageScope.processes -and $Assessment.freshModuleReceipts -eq $coverageScope.receipts -and $Assessment.PSObject.Properties.Name -cnotcontains 'sourceArchive') 'EE_COLLECTION_NORMAL_FULL_REQUIRED'
    Assert-InteropProtectedOriginScope $Assessment $Inputs $coverageScope.productClasses
    Require-InteropEnveloping ((Same-InteropEnvelopingPath $AssessmentPath (Join-Path $CollectionRoot 'assessment-owned.json')) -and (Same-InteropEnvelopingPath (Split-Path -Parent (Split-Path -Parent $CollectionRoot)) $Inputs.outputRoot) -and (Split-Path -Leaf (Split-Path -Parent $CollectionRoot)) -ceq 'full' -and (Split-Path -Leaf $CollectionRoot) -cmatch '^attempt-[0-9]{3}$') 'EE_COLLECTION_ROOT_BINDING_CHANGED'
    Require-InteropEnveloping (($Inputs.callerRuntimeProfiles.enveloping -join ',') -ceq 'enveloping' -and ($Inputs.callerRuntimeProfiles.legacy -join ',') -ceq 'internal,public,ecdsa-codec,ecdsa-engine-paired') 'EE_COLLECTION_CLOSED_CALLER_PROFILES_REQUIRED'
}
function Read-InteropEnvelopingArguments([string]$Path) {
    $text = [IO.File]::ReadAllText($Path)
    Require-InteropEnveloping ($text.Length -le 2097152 -and $text.EndsWith("`n", [StringComparison]::Ordinal)) 'EE_COLLECTION_ARGUMENT_TRANSPORT_BOUND'
    return @(foreach ($line in [IO.File]::ReadAllLines($Path)) {
        Require-InteropEnveloping ($line.Length -ge 2 -and $line[0] -ceq '"' -and $line[-1] -ceq '"' -and $line -cnotmatch '[^\x20-\x7e]') 'EE_COLLECTION_ARGUMENT_TRANSPORT_MALFORMED'
        $value = $line.Substring(1, $line.Length - 2).Replace('\\', '\').Replace('\"', '"')
        Require-InteropEnveloping (!$value.StartsWith('@', [StringComparison]::Ordinal) -and $line -ceq ('"' + $value.Replace('\', '\\').Replace('"', '\"') + '"')) 'EE_COLLECTION_ARGUMENT_TRANSPORT_MALFORMED'
        $value
    })
}
function Assert-InteropEnvelopingEngineValues($Context) {
    Require-InteropEnveloping ($Context.engine -cin @('INTELLIJ', 'JACOCO')) 'EE_COLLECTION_UNKNOWN_ENGINE'
    $expectedProcess = Join-Path $Context.collectionRoot ('processes/' + $Context.engine + '/enveloping92')
    Require-InteropEnveloping ((Same-InteropEnvelopingPath $Context.processRoot $expectedProcess) -and (Same-InteropEnvelopingPath $Context.report.wireDirectory (Join-Path $expectedProcess 'observations'))) 'EE_COLLECTION_ENGINE_CAPTURE_ROOT_CHANGED'
    Require-InteropEnveloping ($Context.spec.group -ceq 'enveloping92' -and $Context.spec.callerRuntimeProfile -ceq 'enveloping') 'EE_COLLECTION_ENVELOPING_PROFILE_REQUIRED'
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $identity = Read-CollectionProcessIdentity $Context.launch $Context.native 0 $seen
    $rows = @($Context.assessment.processes | Where-Object { $_.engine -ceq $Context.engine -and $_.group -ceq 'enveloping92' })
    Require-InteropEnveloping ($rows.Count -eq 1 -and $rows[0].processIdentity -ceq $identity.key -and $rows[0].pid -eq $identity.pid -and $rows[0].nativeExit -eq 0 -and $rows[0].processReceipt.sha256 -ceq $Context.nativeRecord.sha256 -and $rows[0].launch.sha256 -ceq $Context.launchRecord.sha256) 'EE_COLLECTION_NATIVE_IDENTITY_CHANGED'
    Require-InteropEnveloping ($Context.native.stdout -is [string] -and $Context.native.stdout.Length -eq 0 -and $Context.native.stdout -ceq [IO.File]::ReadAllText($Context.stdout.path) -and $Context.native.stderr -ceq [IO.File]::ReadAllText($Context.stderr.path)) 'EE_COLLECTION_NATIVE_LOG_BYTES_CHANGED'
    Require-InteropEnveloping ($Context.launch.arguments.Count -eq 1 -and $Context.launch.arguments[0] -ceq ('@' + (Join-Path $expectedProcess 'java.args')) -and $Context.launch.deadlineSeconds -eq $Context.inputs.deadlineSeconds -and $Context.actualArguments.Count -eq $Context.expectedArguments.Count) 'EE_COLLECTION_NATIVE_ARGUMENTS_CHANGED'
    for ($index = 0; $index -lt $Context.actualArguments.Count; $index++) { Require-InteropEnveloping ($Context.actualArguments[$index] -ceq $Context.expectedArguments[$index]) 'EE_COLLECTION_NATIVE_ARGUMENTS_CHANGED' }
    $null = Assert-InteropEnvelopingRecord $Context.report.process (Join-Path $expectedProcess 'java/result.json')
    Require-InteropEnveloping ($Context.report.process.sha256 -ceq $Context.nativeRecord.sha256 -and $Context.report.fixtureManifest.sha256 -ceq $Context.fixture.manifest.sha256 -and (Same-InteropEnvelopingPath $Context.report.fixtureManifest.path $Context.fixture.manifest.path)) 'EE_COLLECTION_CURRENT_FIXTURE_BINDING_CHANGED'
    Validate-EnvelopingReport $Context.spec $Context.report
    Require-InteropEnveloping ($Context.report.files.Count -eq 43 -and $Context.report.captures.Count -eq 20) 'EE_COLLECTION_CAPTURE_POPULATION_CHANGED'
    foreach ($record in @($Context.nativeRecord, $Context.launchRecord, $Context.stdout, $Context.stderr, $Context.argumentFile, $Context.reportRecord, $Context.report.fixtureManifest, $Context.report.actualUsage) + @($Context.report.files)) {
        $actual = Assert-InteropEnvelopingRecord $record '' ($record.bytes -eq 0)
        Require-InteropEnveloping ($Context.admittedFiles.ContainsKey($actual.path) -and $Context.admittedFiles[$actual.path].sha256 -ceq $actual.sha256 -and $Context.admittedFiles[$actual.path].bytes -eq $actual.bytes) 'EE_COLLECTION_CAPTURE_NOT_PARENT_ADMITTED'
    }
    return $identity
}

function Get-InteropEnvelopingCollectionState([string]$InputPath, [string]$InputHash, [string]$CollectionDirectory, [string]$AssessmentPath) {
    & {
        param($InputPath, $InputHash, $CollectionDirectory, $AssessmentPath)
        $runnerInputPath = [IO.Path]::GetFullPath($InputPath); $expectedRunnerInputHash = $InputHash
        $inputRecord = Get-InteropEnvelopingRecord $runnerInputPath
        Require-InteropEnveloping ($inputRecord.sha256 -ceq $InputHash) 'EE_COLLECTION_INPUT_PIN_CHANGED'
        $runnerInputs = Get-Content -LiteralPath $runnerInputPath -Raw | ConvertFrom-Json -DateKind String
        $assessmentRecord = Get-InteropEnvelopingRecord $AssessmentPath
        $assessment = Get-Content -LiteralPath $AssessmentPath -Raw | ConvertFrom-Json -DateKind String
        $collectionRoot = [IO.Path]::GetFullPath($CollectionDirectory)
        Assert-InteropEnvelopingCollectionHeader $assessment $runnerInputs $runnerInputPath $InputHash $collectionRoot $assessmentRecord.path
        $normal = Get-InteropOwnedCollectionRecords $assessmentRecord.path $runnerInputPath
        Require-InteropEnveloping ($normal.fullCollectionRevalidated -is [bool] -and $normal.fullCollectionRevalidated -and $normal.archivedSourcesUsed -is [bool] -and !$normal.archivedSourcesUsed -and $normal.parentNativeExit -eq 0 -and $normal.nativeProcessesStarted -eq 0) 'EE_COLLECTION_CURRENT_NORMAL_ADMISSION_REQUIRED'
        . (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $runnerInputs.repositoryRoot -ReferenceAuditReport $runnerInputs.currentR70Report.path -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/Checks.ps1')
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/Primary.ps1')
        . (Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')
        $specifications = @($verificationRegistry.groups | Where-Object group -CEQ 'enveloping92')
        Require-InteropEnveloping ($specifications.Count -eq 1) 'EE_COLLECTION_REGISTRY_GROUP_REQUIRED'
        $spec = $specifications[0]
        $fixture = Get-Content -LiteralPath $runnerInputs.pairedFixture.assessment.path -Raw | ConvertFrom-Json -DateKind String
        $admitted = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($record in $assessment.files) { Require-InteropEnveloping ($admitted.TryAdd([IO.Path]::GetFullPath($record.path), $record)) 'EE_COLLECTION_DUPLICATE_ADMITTED_FILE' }
        $contexts = @(foreach ($engine in @('INTELLIJ', 'JACOCO')) {
            $processRoot = Join-Path $collectionRoot "processes/$engine/enveloping92"
            $nativeRecord = Get-InteropEnvelopingRecord (Join-Path $processRoot 'java/result.json')
            $launchRecord = Get-InteropEnvelopingRecord (Join-Path $processRoot 'java/launch.json')
            $argumentFile = Get-InteropEnvelopingRecord (Join-Path $processRoot 'java.args')
            $reportRecord = Get-InteropEnvelopingRecord (Join-Path $collectionRoot "reports/$engine/enveloping92.json")
            $native = Get-Content -LiteralPath $nativeRecord.path -Raw | ConvertFrom-Json -DateKind String
            $launch = Get-Content -LiteralPath $launchRecord.path -Raw | ConvertFrom-Json -DateKind String
            $report = Get-Content -LiteralPath $reportRecord.path -Raw | ConvertFrom-Json -DateKind String
            $data = Join-Path $collectionRoot "native/$engine/enveloping92.$(if ($engine -ceq 'INTELLIJ') { 'ic' } else { 'exec' })"
            $resource = Join-Path $collectionRoot "resources/$engine/enveloping92.tsv"
            $arguments = @('-Xmx256m', '-XX:ActiveProcessorCount=1', ('-javaagent:' + $runnerInputs.originAgent.path + '=' + $runnerInputs.resourceManifest.path + '|' + $resource))
            if ($engine -ceq 'INTELLIJ') {
                $options = Join-Path $processRoot 'intellij.options'
                $expressions = @($runnerInputs.measuredClasses | ForEach-Object { '^' + [regex]::Escape($_.relativePath.Substring(0, $_.relativePath.Length - 6).Replace('/', '.')) + '$' })
                Require-InteropEnveloping ([IO.File]::ReadAllText($options) -ceq (((@($data, 'false', 'false', 'false', 'false') + $expressions) -join "`n") + "`n")) 'EE_COLLECTION_INTELLIJ_FILTER_CHANGED'
                $arguments += '-javaagent:' + $runnerInputs.agents.INTELLIJ.path + '=' + $options
            } else {
                $includes = @($runnerInputs.measuredClasses | ForEach-Object { $_.relativePath.Substring(0, $_.relativePath.Length - 6).Replace('/', '.') }) -join ':'
                $arguments += '-javaagent:' + $runnerInputs.agents.JACOCO.path + '=destfile=' + $data + ',append=false,dumponexit=true,includes=' + $includes
            }
            $cp = @(Get-CallerRuntimePools 'enveloping' | ForEach-Object path) + @($runnerInputs.productJar.path) + @($runnerInputs.runtimeJars.path)
            $arguments += @('-cp', ($cp -join [IO.Path]::PathSeparator), 'kotlinxmlsigner.privatefixtures.enveloping.EnvelopingHostProbe', (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs'), (Join-Path $processRoot 'observations'), $runnerInputs.pairedFixture.root)
            $context = [pscustomobject]@{ engine = $engine; collectionRoot = $collectionRoot; processRoot = $processRoot; assessment = $assessment; inputs = $runnerInputs; spec = $spec; fixture = $fixture; admittedFiles = $admitted; native = $native; launch = $launch; nativeRecord = $nativeRecord; launchRecord = $launchRecord; stdout = (Get-InteropEnvelopingRecord (Join-Path $processRoot 'java/stdout.log') $true); stderr = (Get-InteropEnvelopingRecord (Join-Path $processRoot 'java/stderr.log') $true); argumentFile = $argumentFile; actualArguments = @(Read-InteropEnvelopingArguments $argumentFile.path); expectedArguments = $arguments; report = $report; reportRecord = $reportRecord }
            $identity = Assert-InteropEnvelopingEngineValues $context
            $context | Add-Member -NotePropertyName processIdentity -NotePropertyValue $identity.key
            $context
        })
        $parity = Compare-EnvelopingCaptureValues $contexts[0].report $contexts[1].report
        foreach ($name in $parity.Keys) { Require-InteropEnveloping ($parity[$name] -ceq $assessment.envelopingParity.$name) 'EE_COLLECTION_ADMITTED_PARITY_CHANGED' }
        $records = @($normal.records) + @($inputRecord, $assessmentRecord, (Get-InteropEnvelopingRecord $runnerInputs.pairedFixture.assessment.path), (Get-InteropEnvelopingRecord $runnerInputs.java.path))
        $closure = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($record in $records) {
            $actual = Assert-InteropEnvelopingRecord $record '' ($record.bytes -eq 0)
            if ($closure.ContainsKey($actual.path)) { Require-InteropEnveloping ($closure[$actual.path].sha256 -ceq $actual.sha256) 'EE_COLLECTION_FILE_IDENTITY_CONFLICT' } else { $closure.Add($actual.path, $actual) }
        }
        [pscustomobject]@{ inputs = $runnerInputs; inputRecord = $inputRecord; assessment = $assessment; assessmentRecord = $assessmentRecord; collectionRoot = $collectionRoot; contexts = $contexts; parity = $parity; parentPid = $normal.parentPid; records = @($closure.Values | Sort-Object path); scope = "CURRENT_NORMAL_$($normal.scope)_NO_ARCHIVE_OR_REPLAY" }
    } $InputPath $InputHash $CollectionDirectory $AssessmentPath
}

function Get-InteropEnvelopingCompilerState([string]$CompilerInputs, [string]$ExpectedHash, [string]$RuntimeManifest, [string]$RuntimeHash) {
    & {
        param($CompilerInputs, $ExpectedHash, $RuntimeManifest, $RuntimeHash)
        $project = [IO.Path]::GetFullPath('../..', $PSScriptRoot)
        $interop = Join-Path $project 'development/interop-verification'
        . (Join-Path $interop 'tools/Common.ps1')
        $package = Assert-Package
        $compilerRecord = Get-InteropEnvelopingRecord $CompilerInputs
        Require-InteropEnveloping ($compilerRecord.sha256 -ceq $ExpectedHash -and (Same-InteropEnvelopingPath $compilerRecord.path (Join-Path $interop 'build/reports/interop-compiler-inputs.json'))) 'EE_ORACLE_COMPILER_EXPORT_PIN_CHANGED'
        $typed = Get-Content -LiteralPath $compilerRecord.path -Raw | ConvertFrom-Json -DateKind String
        Require-InteropEnveloping ($typed.schema -ceq 'kxs-independent-interop-compiler-inputs-v1' -and $typed.sources.Count -eq 17 -and $typed.resources.Count -eq 57 -and $typed.dependencies.Count -eq 2 -and $typed.warningsAsErrors -is [bool] -and $typed.warningsAsErrors -and $typed.explicitApiStrict -is [bool] -and $typed.explicitApiStrict -and $typed.productDependency -is [bool] -and !$typed.productDependency -and $typed.friendFlags.Count -eq 0 -and $typed.jvmTarget -ceq '17' -and $typed.languageVersion -ceq '2.4' -and $typed.apiVersion -ceq '2.4' -and (Same-InteropEnvelopingPath $typed.classesDirectory (Join-Path $interop 'build/classes/kotlin/main'))) 'EE_ORACLE_CLOSED_COMPILER_PROFILE_REQUIRED'
        $sourceNames = @('AppendOracleInputs.kt', 'AppendOracleMain.kt', 'AppendOracleModel.kt', 'AppendOracleResolver.kt', 'AppendOracleShape.kt', 'AppendOracleVerification.kt', 'CreationModel.kt', 'CreationReceipts.kt', 'CreationVerification.kt', 'DetachedOracleMain.kt', 'DetachedVerification.kt', 'EnvelopingOracleMain.kt', 'EnvelopingVerification.kt', 'InteropXml.kt', 'MultiOracleInputs.kt', 'MultiOracleVerification.kt', 'MultiReferenceOracleMain.kt')
        $classNames = @('AppendOracleCapture', 'AppendOracleFacts', 'AppendOracleGolden', 'AppendOracleInputsKt', 'AppendOracleMain', 'AppendOracleMainKt', 'AppendOracleModelKt', 'AppendOracleRecipe', 'AppendOracleResolver', 'AppendOracleResolverKt', 'AppendOracleShapeKt', 'AppendOracleSigner', 'AppendOracleVerificationKt', 'ClosedDetachedResolver', 'CreationAlgorithms', 'CreationColumn', 'CreationFiles', 'CreationInput', 'CreationIntegrity', 'CreationModelKt', 'CreationObservation', 'CreationReceipts', 'CreationReceiptsKt', 'CreationScenario', 'CreationVerificationKt$WhenMappings', 'CreationVerificationKt', 'DetachedCapture', 'DetachedCaptureFiles', 'DetachedCaptureHashes', 'DetachedKeyRecipe', 'DetachedNativeCheck', 'DetachedNativeObservation', 'DetachedNativeOperation', 'DetachedOracleMain', 'DetachedOracleMode', 'DetachedOracleWork', 'DetachedPayloadRecipe', 'DetachedRecipe', 'DetachedResolverReceipt', 'DetachedScenario', 'DetachedVerificationKt$WhenMappings', 'DetachedVerificationKt', 'EnvelopingNativeObservation', 'EnvelopingOracleMain', 'EnvelopingScenario', 'EnvelopingVerificationKt$WhenMappings', 'EnvelopingVerificationKt', 'InteropXmlKt', 'MultiClosedResolver', 'MultiOracleCapture', 'MultiOracleInputsKt', 'MultiOracleVerificationKt', 'MultiReferenceOracleMain', 'MultiReferenceOracleMainKt', 'NativeObservation', 'RejectingXmlErrors')
        $resources = @($classNames | ForEach-Object { 'kotlinxmlsigner/laboratory/ecdsainterop/' + $_ + '.class' }) + @('META-INF/ecdsa_independent_creation.kotlin_module')
        $records = [Collections.Generic.List[object]]::new()
        $records.Add($compilerRecord); $records.Add((Get-InteropEnvelopingRecord $package.path))
        $provenance = Get-Content -LiteralPath (Join-Path $interop 'source-provenance.json') -Raw | ConvertFrom-Json
        $pins = Get-Content -LiteralPath (Join-Path $interop 'dependencies.json') -Raw | ConvertFrom-Json
        foreach ($relative in @('source-provenance.json', 'dependencies.json', 'tools/Common.ps1', 'tools/Read-Enveloping.ps1', 'tools/Read-EnvelopingChecks.ps1', 'tools/Read-Detached.ps1', 'tools/Read-DetachedChecks.ps1', 'tools/Detached-PublicFixture.ps1', 'tools/Read-MultiReference.ps1', 'tools/Read-MultiReferenceChecks.ps1', 'build.gradle.kts')) { $records.Add((Get-InteropEnvelopingRecord (Join-Path $interop $relative))) }
        $sourceSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($source in $typed.sources) {
            $expectedRelative = 'src/main/kotlin/kotlinxmlsigner/laboratory/ecdsainterop/' + [IO.Path]::GetFileName($source.relativePath)
            Require-InteropEnveloping ([IO.Path]::GetFileName($source.relativePath) -cin $sourceNames -and $source.relativePath -ceq $expectedRelative -and $sourceSet.Add($source.relativePath)) 'EE_ORACLE_SOURCE_MEMBERSHIP_CHANGED'
            $actual = Assert-InteropEnvelopingRecord $source (Join-Path $interop $source.relativePath)
            $declared = @($provenance.sources | Where-Object path -CEQ $source.relativePath)
            Require-InteropEnveloping ($declared.Count -eq 1 -and $declared[0].originalSourceSha256 -ceq $actual.sha256) 'EE_ORACLE_SOURCE_PROVENANCE_CHANGED'
            $records.Add($actual)
        }
        $actualSources = @(Get-ChildItem -LiteralPath (Join-Path $interop 'src/main/kotlin/kotlinxmlsigner/laboratory/ecdsainterop') -File | Select-Object -ExpandProperty Name)
        Require-InteropEnveloping ($actualSources.Count -eq 17 -and @($actualSources | Where-Object { $_ -cnotin $sourceNames }).Count -eq 0) 'EE_ORACLE_SOURCE_MEMBERSHIP_CHANGED'
        $resourceSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($resource in $typed.resources) {
            Require-InteropEnveloping ($resource.relativePath -cin $resources -and $resourceSet.Add($resource.relativePath)) 'EE_ORACLE_RESOURCE_MEMBERSHIP_CHANGED'
            $records.Add((Assert-InteropEnvelopingRecord $resource (Join-Path $typed.classesDirectory $resource.relativePath)))
        }
        $actualResources = @(Get-ChildItem -LiteralPath $typed.classesDirectory -Recurse -File | ForEach-Object { [IO.Path]::GetRelativePath($typed.classesDirectory, $_.FullName).Replace('\', '/') })
        Require-InteropEnveloping ($resourceSet.SetEquals([string[]]$resources) -and $actualResources.Count -eq 57 -and $resourceSet.SetEquals([string[]]$actualResources)) 'EE_ORACLE_RESOURCE_MEMBERSHIP_CHANGED'
        $coordinates = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($dependency in $typed.dependencies) {
            $actual = Assert-InteropEnvelopingRecord $dependency
            $declared = @($pins.runtime | Where-Object coordinate -CEQ $dependency.coordinate)
            Require-InteropEnveloping ($coordinates.Add($dependency.coordinate) -and $declared.Count -eq 1 -and $actual.sha256 -ceq $declared[0].sha256) 'EE_ORACLE_DEPENDENCY_MEMBERSHIP_CHANGED'
            $records.Add($actual)
        }
        $quality = $null
        Require-InteropEnveloping ([string]::IsNullOrWhiteSpace($RuntimeManifest) -eq [string]::IsNullOrWhiteSpace($RuntimeHash)) 'EE_ORACLE_EXPLICIT_RUNTIME_PIN_REQUIRED'
        if (![string]::IsNullOrWhiteSpace($RuntimeManifest)) {
            $runtimeRecord = Get-InteropEnvelopingRecord $RuntimeManifest
            Require-InteropEnveloping ($RuntimeHash -cmatch '^[a-f0-9]{64}$' -and $runtimeRecord.sha256 -ceq $RuntimeHash) 'EE_ORACLE_RUNTIME_PIN_CHANGED'
            $runtime = Assert-Runtime $runtimeRecord.path
            Require-InteropEnveloping ((Same-InteropEnvelopingPath $runtime.classesDirectory $typed.classesDirectory)) 'EE_ORACLE_QUALITY_CLOSURE_CHANGED'
            foreach ($pair in @(@($typed.sources, $runtime.value.sources), @($typed.resources, $runtime.value.resources))) {
                foreach ($file in $pair[0]) {
                    $matches = @($pair[1] | Where-Object path -CEQ $file.relativePath)
                    Require-InteropEnveloping ($matches.Count -eq 1 -and $matches[0].sha256 -ceq $file.sha256 -and $matches[0].bytes -eq $file.bytes) 'EE_ORACLE_QUALITY_CLOSURE_CHANGED'
                }
            }
            foreach ($name in @('compile', 'primary', 'format')) {
                $gateRecord = Assert-InteropEnvelopingRecord $runtime.value.quality[$name]
                $gate = Get-Content -LiteralPath $gateRecord.path -Raw | ConvertFrom-Json -DateKind String
                Require-InteropEnveloping ($gate.passed -is [bool] -and $gate.passed -and $gate.nativeExit -eq 0 -and $gate.findings -eq 0 -and $gate.enabledWarnings.Count -eq 0 -and $gate.compilerInputs.sha256 -ceq $compilerRecord.sha256) 'EE_ORACLE_CURRENT_FORMAL_QUALITY_REQUIRED'
                $records.Add($gateRecord)
                foreach ($evidence in $gate.evidence) { $records.Add((Assert-InteropEnvelopingRecord $evidence '' ($evidence.bytes -eq 0))) }
            }
            $records.Add($runtimeRecord); $records.Add((Get-InteropEnvelopingRecord $runtime.java.path))
            $quality = [pscustomobject]@{ runtime = $runtimeRecord; java = $runtime.java; sourceFingerprint = $runtime.value.sourceFingerprint; classesFingerprint = $runtime.value.classesFingerprint; formalQualityPassed = $true }
        }
        return [pscustomobject]@{ compilerRecord = $compilerRecord; value = $typed; records = $records.ToArray(); quality = $quality; classpath = ((@($typed.classesDirectory) + @($typed.dependencies.path)) -join [IO.Path]::PathSeparator); interopRoot = $interop }
    } $CompilerInputs $ExpectedHash $RuntimeManifest $RuntimeHash
}

function Get-InteropEnvelopingOracleInputs($Context) {
    return @(foreach ($capture in $Context.report.captures) {
        $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null; $settings.MaxCharactersInDocument = 1048576
        $reader = [Xml.XmlReader]::Create($capture.xml.path, $settings)
        try { $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null; $document.Load($reader) } finally { $reader.Dispose() }
        $ns = [Xml.XmlNamespaceManager]::new($document.NameTable); $ns.AddNamespace('ds', 'http://www.w3.org/2000/09/xmldsig#')
        [pscustomobject]@{ id = $capture.id; xml = $capture.xml; publicKey = $capture.publicKey; expectedDigestBase64 = $document.SelectSingleNode('/ds:Signature/ds:SignedInfo/ds:Reference/ds:DigestValue', $ns).InnerText }
    })
}

function Test-InteropEnvelopingLineage($State) {
    & {
        param($State)
        . (Join-Path $State.inputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $State.inputs.repositoryRoot -ReferenceAuditReport $State.inputs.currentR70Report.path -PairedFixtureAssessment $State.inputs.pairedFixture.assessment.path
        . (Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')
        $cases = [Collections.Generic.List[object]]::new()
        foreach ($context in $State.contexts) {
            $null = Assert-InteropEnvelopingEngineValues $context
            $cases.Add([pscustomobject][ordered]@{ id = ('POSITIVE_' + $context.engine); expected = 'ACCEPT'; passed = $true; diagnostic = $null; scope = 'IO_ONLY_NO_NEW_PROCESS' })
        }
        $matrix = @(
            @{ id = 'UNKNOWN_ENGINE'; reason = 'EE_COLLECTION_UNKNOWN_ENGINE' },
            @{ id = 'ENGINE_ROOT'; reason = 'EE_COLLECTION_ENGINE_CAPTURE_ROOT_CHANGED' },
            @{ id = 'CAPTURE_ROOT'; reason = 'EE_COLLECTION_ENGINE_CAPTURE_ROOT_CHANGED' },
            @{ id = 'REPORT_HASH'; reason = 'Enveloping derived wire index differs from the original typed wire.' },
            @{ id = 'FIXTURE'; reason = 'EE_COLLECTION_CURRENT_FIXTURE_BINDING_CHANGED' },
            @{ id = 'NATIVE_PID'; reason = 'COLLECTION_PROCESS_PID_MISMATCH' },
            @{ id = 'NATIVE_BOOLEAN'; reason = 'COLLECTION_PROCESS_EXIT_MISMATCH' },
            @{ id = 'ARGUMENTS'; reason = 'EE_COLLECTION_NATIVE_ARGUMENTS_CHANGED' },
            @{ id = 'PROFILE'; reason = 'EE_COLLECTION_ENVELOPING_PROFILE_REQUIRED' },
            @{ id = 'EXTRA_CAPTURE'; reason = 'Enveloping derived wire index differs from the original typed wire.' },
            @{ id = 'ASSESSMENT_BOOLEAN'; reason = 'EE_COLLECTION_NORMAL_TYPED_SUCCESS_REQUIRED' },
            @{ id = 'ASSESSMENT_INPUT_HASH'; reason = 'EE_COLLECTION_INPUT_BINDING_CHANGED' }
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
                CAPTURE_ROOT { $copy.report.wireDirectory = Join-Path $State.collectionRoot 'processes/JACOCO/enveloping92/observations'; $patch.value = $copy.report.wireDirectory }
                REPORT_HASH { $copy.report.files[0].sha256 = '0' * 64; $patch.value = $copy.report.files[0] }
                FIXTURE { $copy.report.fixtureManifest.sha256 = '0' * 64; $patch.value = $copy.report.fixtureManifest }
                NATIVE_PID { $copy.native.pid++; $patch.value = $copy.native.pid }
                NATIVE_BOOLEAN { $copy.native.exited = 'true'; $patch.value = 'exited string instead of Boolean' }
                ARGUMENTS { $copy.actualArguments = [string[]]$copy.actualArguments.Clone(); $copy.actualArguments[5] = 'unadmitted-classpath'; $patch.value = 'unadmitted-classpath' }
                PROFILE { $copy.spec.callerRuntimeProfile = 'legacy'; $patch.value = 'legacy' }
                EXTRA_CAPTURE { $copy.report.captures += @($copy.report.captures[0]); $patch.value = 'twenty-first duplicate capture' }
                ASSESSMENT_BOOLEAN { $copy.assessment = $State.assessment | ConvertTo-Json -Depth 40 | ConvertFrom-Json -DateKind String; $copy.assessment.completed = 'true'; $patch.value = 'completed string instead of Boolean' }
                ASSESSMENT_INPUT_HASH { $copy.assessment = $State.assessment | ConvertTo-Json -Depth 40 | ConvertFrom-Json -DateKind String; $copy.assessment.inputs.sha256 = '0' * 64; $patch.value = '0' * 64 }
            }
            $reason = $null
            try {
                Assert-InteropEnvelopingCollectionHeader $copy.assessment $State.inputs $State.inputRecord.path $State.inputRecord.sha256 $State.collectionRoot $State.assessmentRecord.path
                $null = Assert-InteropEnvelopingEngineValues $copy
            } catch { $reason = $_.Exception.Message }
            Require-InteropEnveloping ($reason -ceq $test.reason) ('EE_COLLECTION_LINEAGE_CONTROL_FAILED: ' + $test.id + ': ' + $reason)
            $cases.Add([pscustomobject][ordered]@{ id = $test.id; expected = 'REJECT'; passed = $true; diagnostic = $reason; patch = $patch; scope = 'EXPLICIT_MUTATED_COPY_NO_ACTUAL_NATIVE_CLAIM' })
        }
        return [pscustomobject][ordered]@{ schema = 'kxs-independent-enveloping-lineage-controls-v1'; passed = $true; count = 14; positive = 2; negative = 12; cases = $cases.ToArray(); nativeProcessesStarted = 0; actualFilesModified = $false; cryptographicCaseCredit = 0; coverageCredit = 0 }
    } $State
}

function Test-InteropEnvelopingOracleTransport($Context, [string]$ControllerDirectory, [string]$ObservationDirectory, [string]$SocketDirectory) {
    . (Join-Path $PSScriptRoot '../../development/interop-verification/tools/Read-EnvelopingChecks.ps1')
    $native = Get-Content -LiteralPath (Join-Path $ControllerDirectory 'result.json') -Raw | ConvertFrom-Json
    $assessment = Get-Content -LiteralPath (Join-Path $ObservationDirectory 'assessment.json') -Raw | ConvertFrom-Json
    $text = [IO.File]::ReadAllText((Join-Path $ObservationDirectory 'observations.tsv'))
    $inputs = @(Get-InteropEnvelopingOracleInputs $Context)
    $positive = Assert-EnvelopingObservation $native $inputs $assessment $text $SocketDirectory
    $matrix = [ordered]@{
        MISSING_ROW = 'Exactly sixty rows and twenty bound captures are required.'
        DUPLICATE_ROW = 'Missing, duplicate, reordered or unknown oracle row.'
        UNKNOWN_ID = 'Missing, duplicate, reordered or unknown oracle row.'
        CAPTURE_HASH_MISMATCH = 'Oracle algorithm or captured byte identity differs.'
        WRONG_BOOLEAN = 'A native Boolean differs from the declared scenario.'
        EXTRA_WARNING = 'Exactly six digest-mismatch warnings are required.'
        MISSING_WARNING = 'Exactly six digest-mismatch warnings are required.'
        WRONG_EXPECTED_DIGEST = 'The negative URI or expected captured digest differs.'
        UNKNOWN_CONTEXT = 'Diagnostic context identity differs.'
        PROVIDER_MARKER_MISSING = 'The actual native completion/provider marker differs.'
        OBSERVATION_HASH_MISMATCH = 'Oracle observation hash differs.'
        ACTUAL_DIGEST_DISAGREEMENT = 'Actual digest warnings differ or are malformed.'
    }
    $header = ([regex]::Match($native.stderr, '(?m)^.+ org\.apache\.xml\.security\.signature\.Reference verify\r?$')).Value.TrimEnd("`r")
    $zero = [Convert]::ToBase64String([byte[]]::new(32))
    $cases = @(foreach ($id in $matrix.Keys) {
        $n = $native | ConvertTo-Json -Depth 20 | ConvertFrom-Json
        $a = $assessment | ConvertTo-Json -Depth 20 | ConvertFrom-Json
        $mutated = $text
        $lines = @($text -split '\r?\n' | Where-Object { $_ -cne '' })
        switch ($id) {
            MISSING_ROW { $mutated = (@($lines | Select-Object -SkipLast 1) -join "`n") + "`n" }
            DUPLICATE_ROW { $lines[1] = $lines[0]; $mutated = ($lines -join "`n") + "`n" }
            UNKNOWN_ID { $fields = $lines[0].Split("`t"); $fields[0] = 'EE999'; $lines[0] = $fields -join "`t"; $mutated = ($lines -join "`n") + "`n" }
            CAPTURE_HASH_MISMATCH { $fields = $lines[0].Split("`t"); $fields[6] = '0' * 64; $lines[0] = $fields -join "`t"; $mutated = ($lines -join "`n") + "`n" }
            WRONG_BOOLEAN { $fields = $lines[0].Split("`t"); $fields[2] = 'false'; $lines[0] = $fields -join "`t"; $mutated = ($lines -join "`n") + "`n" }
            EXTRA_WARNING { $end = "ORACLE_CASE_END`tEE001`tPAYLOAD_TAMPER"; $n.stderr = $n.stderr.Replace($end, $header + "`nWARNING: synthetic unexpected diagnostic`n" + $end) }
            MISSING_WARNING { $pattern = [regex]::Escape($header) + '\r?\n' + [regex]::Escape('WARNING: Verification failed for URI "#enveloping-object"') + '\r?\n'; $n.stderr = [regex]::new($pattern).Replace($n.stderr, '', 1) }
            WRONG_EXPECTED_DIGEST { $line = 'WARNING: Expected Digest: ' + $inputs[0].expectedDigestBase64; $n.stderr = [regex]::new([regex]::Escape($line)).Replace($n.stderr, ('WARNING: Expected Digest: ' + $zero), 1) }
            UNKNOWN_CONTEXT { $n.stderr = $n.stderr.Replace("ORACLE_CASE_BEGIN`tEE001`tORIGINAL", "ORACLE_CASE_BEGIN`tEE999`tORIGINAL") }
            PROVIDER_MARKER_MISSING { $n.stdout = $n.stdout.Replace('PROVIDERS_UNCHANGED', 'PROVIDERS_CHANGED') }
            OBSERVATION_HASH_MISMATCH { $a.observationsSha256 = '0' * 64 }
            ACTUAL_DIGEST_DISAGREEMENT { $actual = ([regex]::Match($n.stderr, 'WARNING: Actual Digest: [A-Za-z0-9+/]{43}=')).Value; $n.stderr = [regex]::new([regex]::Escape($actual)).Replace($n.stderr, ('WARNING: Actual Digest: ' + $zero), 1) }
        }
        if ($id -cne 'OBSERVATION_HASH_MISMATCH') { $a.observationsSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($mutated))).ToLowerInvariant() }
        $reason = $null
        try { $null = Assert-EnvelopingObservation $n $inputs $a $mutated $SocketDirectory } catch { $reason = $_.Exception.Message }
        Require-InteropEnveloping ($reason -ceq $matrix[$id]) ('EE_ORACLE_TRANSPORT_CONTROL_FAILED: ' + $id + ': ' + $reason)
        [pscustomobject][ordered]@{ id = $id; passed = $true; expected = 'REJECT'; diagnostic = $reason; scope = 'SYNTHETIC_IN_MEMORY_COPY_NO_ACTUAL_NATIVE_CLAIM' }
    })
    return [pscustomobject][ordered]@{ schema = 'kxs-independent-enveloping-current-transport-controls-v1'; passed = $true; engine = $Context.engine; positiveActualNative0GenericFalse = $positive.originalGenericPassed -eq $false; negativeControls = 12; cases = $cases; nativeProcessesStarted = 0; originalGenericOutcomeRewritten = $false; cryptographicCaseCredit = 0; coverageCredit = 0 }
}
