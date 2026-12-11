param(
    [Parameter(Mandatory)][string]$Inputs,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedInputSha256,
    [Parameter(Mandatory)][string]$OutputRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$runnerInputPath = [IO.Path]::GetFullPath($Inputs)
$expectedRunnerInputHash = $ExpectedInputSha256
if ((Get-FileHash -LiteralPath $runnerInputPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedRunnerInputHash) { throw 'Expected generated runner manifest differs.' }
$original = [IO.File]::ReadAllText($runnerInputPath)
$runnerInputs = $original | ConvertFrom-Json
. (Join-Path $PSScriptRoot 'Bootstrap.ps1')
Assert-BootstrapFiles
. (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $runnerInputs.repositoryRoot -ReferenceAuditReport $runnerInputs.currentR70Report.path -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
. (Join-Path $PSScriptRoot 'Checks.ps1')
Initialize-RunnerCoverageRegistry $runnerInputs $verificationRegistry
$coverageScope = Get-RunnerCoverageScope $runnerInputs
. (Join-Path $PSScriptRoot 'Primary.ps1')
Require (!(Test-Path -LiteralPath $OutputRoot)) 'Preserve existing runner input controls.'
[void][IO.Directory]::CreateDirectory($OutputRoot)
$cases = [Collections.Generic.List[object]]::new()
function Expect-Rejection([string]$Id, [string]$Prefix, [scriptblock]$Action) {
    $reason = $null
    try { & $Action } catch { $reason = $_.Exception.Message }
    Require ($null -ne $reason -and $reason.StartsWith($Prefix, [StringComparison]::Ordinal)) ('Unexpected input-control rejection: ' + $Id + ' ' + $reason)
    $cases.Add(@{ id = $Id; passed = $true; actualRejection = $reason })
}
function Write-ControlJson([string]$Name, $Value) {
    $path = Join-Path $OutputRoot $Name
    [IO.File]::WriteAllText($path, ($Value | ConvertTo-Json -Depth 50) + "`n", [Text.UTF8Encoding]::new($false))
    return [pscustomobject]@{ path = $path; bytes = (Get-Item -LiteralPath $path).Length; sha256 = Hash $path }
}
Assert-RunnerInputs
$cases.Add(@{ id = 'PC001'; passed = $true; observation = 'Actual generated inputs accepted without a child process.' })
$runnerInputs = $original | ConvertFrom-Json
$runnerInputs.callerPools[0].resources = @($runnerInputs.callerPools[0].resources | Select-Object -SkipLast 1)
Expect-Rejection 'PC002' 'Caller resources were added or removed.' { Assert-RunnerInputs }
$runnerInputs = $original | ConvertFrom-Json
$runnerInputs.callerPools[0].resources += @($runnerInputs.callerPools[0].resources[0])
Expect-Rejection 'PC003' 'Caller resources were added or removed.' { Assert-RunnerInputs }
$runnerInputs = $original | ConvertFrom-Json
$runnerInputs.callerPools[0].resources[0].sha256 = '0' * 64
Expect-Rejection 'PC004' 'Caller resource changed.' { Assert-RunnerInputs }
$runnerInputs = $original | ConvertFrom-Json
$curation = Json $runnerInputs.testInputs.path
@($curation.files | Where-Object { $_.path.StartsWith('verification/src/main/kotlin/', [StringComparison]::Ordinal) })[0].sha256 = '0' * 64
$runnerInputs.testInputs = Write-ControlJson 'changed-source-manifest.json' $curation
Expect-Rejection 'PC005' 'Curated test source/input changed.' { Assert-RunnerInputs }
$runnerInputs = $original | ConvertFrom-Json
$curation = Json $runnerInputs.testInputs.path
$missingSourcePrefix = if ($coverageScope.opc) { 'verification/src/opc/kotlin/' } else { 'verification/src/main/kotlin/' }
$firstSource = @($curation.files | Where-Object { $_.path.StartsWith($missingSourcePrefix, [StringComparison]::Ordinal) })[0].path
$curation.files = @($curation.files | Where-Object path -CNE $firstSource)
$runnerInputs.testInputs = Write-ControlJson 'missing-source-manifest.json' $curation
Expect-Rejection 'PC006' 'Curated source/case membership differs.' { Assert-RunnerInputs }
$runnerInputs = $original | ConvertFrom-Json
$runnerInputs.measuredClasses = @($runnerInputs.measuredClasses | Select-Object -SkipLast 1)
Expect-Rejection 'PC007' 'Product/caller/dependency measurement scope differs.' { Assert-RunnerInputs }
$runnerInputs = $original | ConvertFrom-Json
$rows = [IO.File]::ReadAllLines($runnerInputs.resourceManifest.path)
$lf = Join-Path $OutputRoot 'positive-lf.tsv'
[IO.File]::WriteAllText($lf, ($rows -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
CheckResources $lf
$cases.Add(@{ id = 'PC008'; passed = $true; observation = 'Exact ordered resource/hash/URI tuples accepted with LF transport.' })
$missing = Join-Path $OutputRoot 'missing.tsv'
[IO.File]::WriteAllLines($missing, $rows[0..285], [Text.UTF8Encoding]::new($false))
Expect-Rejection 'PC009' 'Actual runtime resource count differs.' { CheckResources $missing }
$changed = [string[]]$rows.Clone()
$changed[0], $changed[1] = $changed[1], $changed[0]
$swapped = Join-Path $OutputRoot 'swapped.tsv'
[IO.File]::WriteAllLines($swapped, $changed, [Text.UTF8Encoding]::new($false))
Expect-Rejection 'PC010' 'Actual ordered resource/hash/origin differs.' { CheckResources $swapped }
$changed = [string[]]$rows.Clone()
$fields = $changed[0].Split([char]9)
$fields[1] = '0' * 64
$changed[0] = $fields -join "`t"
$wrongHash = Join-Path $OutputRoot 'wrong-hash.tsv'
[IO.File]::WriteAllLines($wrongHash, $changed, [Text.UTF8Encoding]::new($false))
Expect-Rejection 'PC011' 'Actual ordered resource/hash/origin differs.' { CheckResources $wrongHash }
$changed = [string[]]$rows.Clone()
$changed[1] = $changed[0]
$duplicate = Join-Path $OutputRoot 'duplicate.tsv'
[IO.File]::WriteAllLines($duplicate, $changed, [Text.UTF8Encoding]::new($false))
Expect-Rejection 'PC012' 'Runtime resource tuple is malformed or duplicated.' { CheckResources $duplicate }
$referenceSpec = @($verificationRegistry.groups | Where-Object group -CEQ 'legacy-runXmlReferenceContracts')[0]
$changedAudit = Json $runnerInputs.currentR70Report.path
$changedAudit.closedResolverSourceSha256 = '0' * 64
Expect-Rejection 'PC013' 'R70 current fingerprint mismatch.' { ValidateReport $referenceSpec $changedAudit 0 '' }
$securitySpec = @($verificationRegistry.groups | Where-Object group -CEQ 'security92')[0]
$securityRows = @(for ($index = 0; $index -lt 92; $index++) { [pscustomobject]@{ id = $securitySpec.populations[0].ids[$index]; status = 'PASS'; subject = if ($index -lt 88) { 'INTERNAL_CONTRACT' } else { 'PUBLIC_FACADE' }; observation = [pscustomobject]@{ code = 'MATCH' } } })
$securityValue = [pscustomobject]@{ completed = $true; allPassed = $true; matrix = $securitySpec.matrix; matrixSha256 = $securitySpec.matrixSha256; executionComplete = $true; count = 92; cases = $securityRows }
ValidateReport $securitySpec $securityValue 0 ''
$securityValue.cases[0].subject = 'PUBLIC_FACADE'
Expect-Rejection 'PC014' 'Supplement subject or typed observation differs.' { ValidateReport $securitySpec $securityValue 0 '' }
Require ($cases.Count -eq 14) 'Preparation control count changed.'
$primaryMutations = @(
    @{ mutation = 'DUPLICATE_POOL'; prefix = 'Primary pool membership differs.' },
    @{ mutation = 'SOURCE_PATH'; prefix = 'Primary source inputs differ from compiler.' },
    @{ mutation = 'SOURCE_SHA'; prefix = 'Primary source inputs differ from compiler.' },
    @{ mutation = 'SOURCE_BYTES'; prefix = 'Primary source inputs differ from compiler.' },
    @{ mutation = 'PRODUCT'; prefix = 'Primary product input differs.' },
    @{ mutation = 'FRIEND'; prefix = 'Primary friend access differs.' },
    @{ mutation = 'CONFIG_SOURCE'; prefix = 'Primary configuration binding differs.' },
    @{ mutation = 'CONFIG_DERIVED'; prefix = 'Primary configuration binding differs.' },
    @{ mutation = 'CONFIG_MANIFEST'; prefix = 'Primary configuration binding differs.' },
    @{ mutation = 'CONFIG_POLICY'; prefix = 'Primary configuration binding differs.' },
    @{ mutation = 'NATIVE_FALSE'; prefix = 'Primary native analysis did not pass.' },
    @{ mutation = 'NATIVE_EXIT'; prefix = 'Primary native analysis did not pass.' },
    @{ mutation = 'NATIVE_WARNING_FLAG'; prefix = 'Primary native analysis did not pass.' },
    @{ mutation = 'NATIVE_RESOLUTION'; prefix = 'Primary native diagnostics remain blocking.' },
    @{ mutation = 'NATIVE_WARNING_TEXT'; prefix = 'Primary native diagnostics remain blocking.' },
    @{ mutation = 'NATIVE_HASH'; prefix = 'Generated file bytes changed.' },
    @{ mutation = 'INSTALLATION'; prefix = 'Primary analyzer installation differs.' },
    @{ mutation = 'REPORT_FINDING'; prefix = 'Primary analysis report contains findings.' },
    @{ mutation = 'REPORT_PREFIXED_FINDING'; prefix = 'Primary analysis report contains findings.' },
    @{ mutation = 'REPORT_DTD'; prefix = 'Primary analysis report is unsafe or malformed.' },
    @{ mutation = 'REPORT_ROOT'; prefix = 'Primary analysis report root differs.' },
    @{ mutation = 'REPORT_SWAP'; prefix = 'Primary invocation report differs.' },
    @{ mutation = 'REPORT_HASH'; prefix = 'Generated file bytes changed.' },
    @{ mutation = 'ARGUMENT_CONFIG'; prefix = 'Primary argument transport content differs.' }
)
$runnerInputs = $original | ConvertFrom-Json
Assert-PrimaryReceiptSet
for ($primaryIndex = 0; $primaryIndex -lt $primaryMutations.Count; $primaryIndex++) {
    $mutation = $primaryMutations[$primaryIndex]
    $id = 'PC{0:D3}' -f (15 + $primaryIndex)
    $runnerInputs = $original | ConvertFrom-Json
    $receipt = Json $runnerInputs.primaryReceipts[0].path
    switch ($mutation.mutation) {
        DUPLICATE_POOL { $receipt.pool = (Json $runnerInputs.primaryReceipts[1].path).pool }
        SOURCE_PATH { $receipt.sourceInputs[0].path = $receipt.configuration.source.path }
        SOURCE_SHA { $receipt.sourceInputs[0].sha256 = '0' * 64 }
        SOURCE_BYTES { $receipt.sourceInputs[0].bytes++ }
        PRODUCT { $receipt.productJar = $runnerInputs.registry }
        FRIEND { $receipt.friend = !$receipt.friend }
        CONFIG_SOURCE { $receipt.configuration.source = $runnerInputs.registry }
        CONFIG_DERIVED { $receipt.configuration.derived = $runnerInputs.registry }
        CONFIG_MANIFEST { $receipt.configuration.manifest = $runnerInputs.registry }
        CONFIG_POLICY { $receipt.configuration.policy = $runnerInputs.registry }
        NATIVE_HASH { $receipt.nativeProcess.sha256 = '0' * 64 }
        INSTALLATION { $receipt.analyzerInstallation = $runnerInputs.registry }
        REPORT_HASH { $receipt.report.sha256 = '0' * 64 }
        ARGUMENT_CONFIG { $receipt.argumentTransport.logicalArguments[8] = $receipt.configuration.source.path }
    }
    if ($mutation.mutation -cin @('NATIVE_FALSE', 'NATIVE_EXIT', 'NATIVE_WARNING_FLAG', 'NATIVE_RESOLUTION', 'NATIVE_WARNING_TEXT')) {
        $native = Json $receipt.nativeProcess.path
        switch ($mutation.mutation) {
            NATIVE_FALSE { $native.passed = $false }
            NATIVE_EXIT { $native.nativeExit = 1 }
            NATIVE_WARNING_FLAG { $native.warnings = @('Synthetic rejected warning flag.') }
            NATIVE_RESOLUTION { $native.stdout += "`ncompiler errors found during analysis" }
            NATIVE_WARNING_TEXT { $native.stderr += "`nWARNING: synthetic rejected runtime diagnostic" }
        }
        $receipt.nativeProcess = Write-ControlJson ($id + '-native.json') $native
    }
    if ($mutation.mutation -cin @('REPORT_FINDING', 'REPORT_PREFIXED_FINDING', 'REPORT_DTD', 'REPORT_ROOT', 'REPORT_SWAP')) {
        $xml = switch ($mutation.mutation) {
            REPORT_FINDING { '<checkstyle><file name="synthetic"><error severity="error"/></file></checkstyle>' }
            REPORT_PREFIXED_FINDING { '<c:checkstyle xmlns:c="urn:synthetic"><c:file name="synthetic"><c:error severity="error"/></c:file></c:checkstyle>' }
            REPORT_DTD { '<!DOCTYPE checkstyle [<!ENTITY fixture "synthetic">]><checkstyle/>' }
            REPORT_ROOT { '<synthetic/>' }
            REPORT_SWAP { '<checkstyle/>' }
        }
        $path = Join-Path $OutputRoot ($id + '-report.xml')
        [IO.File]::WriteAllText($path, $xml, [Text.UTF8Encoding]::new($false))
        $receipt.report = [pscustomobject]@{ path = $path; bytes = (Get-Item -LiteralPath $path).Length; sha256 = Hash $path }
    }
    $runnerInputs.primaryReceipts[0] = Write-ControlJson ($id + '-primary.json') $receipt
    Expect-Rejection $id $mutation.prefix { Assert-PrimaryReceiptSet }
}
$runnerInputs = $original | ConvertFrom-Json
Require ($primaryMutations.Count -eq 24 -and $cases.Count -eq 38) 'Primary/input control count changed.'
$owned = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
foreach ($class in $runnerInputs.measuredClasses) { $owned.Add($class.relativePath, $class.sha256) }
Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned
$sharedClass = 'kotlinxmlsigner/privatefixtures/ecengine/PairedFixtureKeys.class'
$pairedClass = @(@(Get-CallerRuntimePools 'legacy' | Where-Object name -CEQ 'ecdsa-engine-paired')[0].resources | Where-Object resource -CEQ $sharedClass)
$envelopingClass = @(@(Get-CallerRuntimePools 'enveloping')[0].resources | Where-Object resource -CEQ $sharedClass)
Require ($pairedClass.Count -eq 1 -and $envelopingClass.Count -eq 1) 'Shared key loader is not isolated between runtime profiles.'
Assert-CallerSourceMembership (Json $coverageScope.sourceManifestPath) $coverageScope
$cases.Add(@{ id = 'PC039'; passed = $true; observation = 'Shared key-loader source and class name accepted only across separate closed runtime profiles; class bytes remain independently bound to their compilation.' })
Expect-Rejection 'PC040' 'Unknown caller runtime profile.' { $null = @(Get-CallerRuntimePools 'unknown') }
$runnerInputs.callerRuntimeProfiles.legacy += @('enveloping')
Expect-Rejection 'PC041' 'Missing, extra or duplicate IDs.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
$runnerInputs.callerRuntimeProfiles.PSObject.Properties.Remove('enveloping')
Expect-Rejection 'PC042' 'Missing, extra or duplicate IDs.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
$runnerInputs.callerPools[1].resources += @($runnerInputs.callerPools[0].resources | Where-Object resource -CLike '*.class' | Select-Object -First 1)
Expect-Rejection 'PC043' 'Caller shadows product or another caller container within its runtime profile.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
@($runnerInputs.callerPools | Where-Object name -CEQ 'enveloping')[0].resources += @([pscustomobject]@{ resource = $runnerInputs.measuredClasses[0].relativePath; sha256 = $runnerInputs.measuredClasses[0].sha256; bytes = 1 })
Expect-Rejection 'PC044' 'Caller shadows product or another caller container within its runtime profile.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
$changedGroups = $verificationRegistry.groups | ConvertTo-Json -Depth 40 | ConvertFrom-Json
@($changedGroups | Where-Object group -CEQ 'enveloping92')[0].callerRuntimeProfile = 'legacy'
Expect-Rejection 'PC045' 'Collector runtime profile differs from its closed group.' { Assert-CallerRuntimeProfiles $changedGroups $owned }
$runnerInputs.callerPools += @($runnerInputs.callerPools[0])
Expect-Rejection 'PC046' 'Missing, extra or duplicate IDs.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
$sourceManifest = Json $coverageScope.sourceManifestPath
@($sourceManifest.sources | Where-Object { $_.pool -ceq 'enveloping' -and $_.path.EndsWith('/PairedFixtureKeys.kt', [StringComparison]::Ordinal) })[0].sha256 = '0' * 64
Expect-Rejection 'PC047' 'Shared key-loader source bytes differ.' { Assert-CallerSourceMembership $sourceManifest $coverageScope }
$sourceManifest = Json $coverageScope.sourceManifestPath
$sharedMembership = @($sourceManifest.sources | Where-Object { $_.pool -ceq 'enveloping' -and $_.path.EndsWith('/PairedFixtureKeys.kt', [StringComparison]::Ordinal) })[0]
$otherMembership = @($sourceManifest.sources | Where-Object { $_.pool -ceq 'internal' })[0]
$sharedMembership.path = $otherMembership.path
Expect-Rejection 'PC048' 'Unexpected source shared between caller pools.' { Assert-CallerSourceMembership $sourceManifest $coverageScope }
$runnerInputs = $original | ConvertFrom-Json
Require ($cases.Count -eq 48) 'Existing primary/input/runtime-profile controls changed.'
$detachedClass = @(@(Get-CallerRuntimePools 'detached')[0].resources | Where-Object resource -CEQ $sharedClass)
Require ($detachedClass.Count -eq 1) 'Shared key loader is not isolated in the detached runtime profile.'
Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned
$cases.Add(@{ id = 'PC049'; passed = $true; observation = 'The third shared key-loader class is accepted only in the separate closed detached runtime profile.' })
$runnerInputs.callerRuntimeProfiles.legacy += @('detached')
Expect-Rejection 'PC050' 'Missing, extra or duplicate IDs.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
$runnerInputs.callerRuntimeProfiles.PSObject.Properties.Remove('detached')
Expect-Rejection 'PC051' 'Missing, extra or duplicate IDs.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
@($runnerInputs.callerPools | Where-Object name -CEQ 'detached')[0].resources += @([pscustomobject]@{ resource = $runnerInputs.measuredClasses[0].relativePath; sha256 = $runnerInputs.measuredClasses[0].sha256; bytes = 1 })
Expect-Rejection 'PC052' 'Caller shadows product or another caller container within its runtime profile.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
$changedGroups = $verificationRegistry.groups | ConvertTo-Json -Depth 40 | ConvertFrom-Json
@($changedGroups | Where-Object group -CEQ 'detached192')[0].callerRuntimeProfile = 'legacy'
Expect-Rejection 'PC053' 'Collector runtime profile differs from its closed group.' { Assert-CallerRuntimeProfiles $changedGroups $owned }
$sourceManifest = Json $coverageScope.sourceManifestPath
@($sourceManifest.sources | Where-Object { $_.pool -ceq 'detached' -and $_.path.EndsWith('/PairedFixtureKeys.kt', [StringComparison]::Ordinal) })[0].sha256 = '0' * 64
Expect-Rejection 'PC054' 'Shared key-loader source bytes differ.' { Assert-CallerSourceMembership $sourceManifest $coverageScope }
@($runnerInputs.callerPools | Where-Object name -CEQ 'detached')[0].resources += @($detachedClass[0])
Expect-Rejection 'PC055' 'Caller shadows product or another caller container within its runtime profile.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
$runnerInputs.callerRuntimeProfiles.detached += @('enveloping')
Expect-Rejection 'PC056' 'Missing, extra or duplicate IDs.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
Require ($cases.Count -eq 56) 'Primary/input/runtime-profile control count changed.'
$multireferenceClass = @(@(Get-CallerRuntimePools 'multireference')[0].resources | Where-Object resource -CEQ $sharedClass)
Require ($multireferenceClass.Count -eq 1) 'Fourth shared key loader is not isolated.'
Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned
$cases.Add(@{ id = 'PC057'; passed = $true; observation = 'Fourth shared loader admitted only in isolated multi-reference profile.' })
$runnerInputs.callerRuntimeProfiles.legacy += @('multireference')
Expect-Rejection 'PC058' 'Missing, extra or duplicate IDs.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
$runnerInputs.callerRuntimeProfiles.PSObject.Properties.Remove('multireference')
Expect-Rejection 'PC059' 'Missing, extra or duplicate IDs.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
$runnerInputs.callerRuntimeProfiles.multireference += @('detached')
Expect-Rejection 'PC060' 'Missing, extra or duplicate IDs.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
$changedGroups = $verificationRegistry.groups | ConvertTo-Json -Depth 40 | ConvertFrom-Json
@($changedGroups | Where-Object group -CEQ 'multireference88')[0].callerRuntimeProfile = 'legacy'
Expect-Rejection 'PC061' 'Collector runtime profile differs from its closed group.' { Assert-CallerRuntimeProfiles $changedGroups $owned }
@($runnerInputs.callerPools | Where-Object name -CEQ 'multireference')[0].resources += @([pscustomobject]@{ resource = $runnerInputs.measuredClasses[0].relativePath; sha256 = $runnerInputs.measuredClasses[0].sha256; bytes = 1 })
Expect-Rejection 'PC062' 'Caller shadows product or another caller container within its runtime profile.' { Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned }
$runnerInputs = $original | ConvertFrom-Json
$sourceManifest = Json $coverageScope.sourceManifestPath
@($sourceManifest.sources | Where-Object { $_.pool -ceq 'multireference' -and $_.path.EndsWith('/PairedFixtureKeys.kt', [StringComparison]::Ordinal) })[0].sha256 = '0' * 64
Expect-Rejection 'PC063' 'Shared key-loader source bytes differ.' { Assert-CallerSourceMembership $sourceManifest $coverageScope }
$sourceReceipt = @($runnerInputs.compileReceipts | Where-Object { (Json $_.path).pool -ceq 'multireference' })
Require ($sourceReceipt.Count -eq 1) 'One multi-reference compiler receipt required.'
$receipt = Json $sourceReceipt[0].path
$receipt.friend = $true
$mutantReceipt = Write-ControlJson 'multireference-forbidden-friend.json' $receipt
for ($index = 0; $index -lt $runnerInputs.compileReceipts.Count; $index++) { if ($runnerInputs.compileReceipts[$index].path -ceq $sourceReceipt[0].path) { $runnerInputs.compileReceipts[$index] = $mutantReceipt } }
Expect-Rejection 'PC064' 'Caller pool/friend access differs.' { Assert-RunnerInputs }
$runnerInputs = $original | ConvertFrom-Json
Require ($cases.Count -eq 64) 'Full36 primary/input/runtime-profile control count changed.'
$result = @{ schema = 'portable-verification-input-controls-v1'; completed = $true; passed = $true; count = 64; inputs = @{ path = $runnerInputPath; bytes = (Get-Item -LiteralPath $runnerInputPath).Length; sha256 = $expectedRunnerInputHash }; implementation = @{ path = $PSCommandPath; bytes = (Get-Item -LiteralPath $PSCommandPath).Length; sha256 = Hash $PSCommandPath }; originalControls = 14; primaryBindingControls = 24; runtimeProfileControls = 26; cases = $cases.ToArray(); childrenStarted = 0; sourceOfReportMutations = 'CURRENT_LOCAL_R70_PRIMARY_RECEIPTS_AND_SYNTHETIC_PROTOCOL_ONLY'; productCaseCredit = 0; coverageCredit = 0 }
$null = Write-ControlJson 'result.json' $result
Write-Output 'VERIFICATION_INPUT14_PRIMARY24_PROFILE26_CONTROLS_IO_PASS_NO_JVM_OR_COVERAGE'
