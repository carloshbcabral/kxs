param(
    [Parameter(Mandatory)][string]$ArtifactManifest,
    [Parameter(Mandatory)][string]$CallerManifest,
    [Parameter(Mandatory)][ValidateCount(8, 10)][string[]]$CompileReceipts,
    [Parameter(Mandatory)][ValidateCount(8, 10)][string[]]$PrimaryReceipts,
    [Parameter(Mandatory)][string]$OriginInputs,
    [Parameter(Mandatory)][string]$R70Report,
    [Parameter(Mandatory)][ValidateCount(2, 2)][string[]]$CreationProbeDirectories,
    [Parameter(Mandatory)][string]$PairedFixtureDirectory,
    [Parameter(Mandatory)][string]$PairedFixtureAssessment,
    [Parameter(Mandatory)][string]$OutputRoot,
    [Parameter(Mandatory)][string]$JdkHome,
    [Parameter(Mandatory)][string]$SocketDirectory,
    [Parameter(Mandatory)][string]$IdentityDirectory,
    [Parameter(Mandatory)][string]$OutputPath,
    [ValidateRange(10, 600)][int]$DeadlineSeconds = 120,
    [string]$CoverageScope,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCoverageScopeSha256,
    [string]$SoapArtMatrixManifest,
    [string]$ProfilePilotManifest,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedProfilePilotManifestSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$encoding = [Text.UTF8Encoding]::new($false)
. (Join-Path $PSScriptRoot 'ArgumentFile.ps1')
. (Join-Path $PSScriptRoot 'Checks.ps1')
function Require-Export([bool]$Condition, [string]$Message) { if (!$Condition) { throw $Message } }
function Record([string]$Path) {
    $file = Get-Item -LiteralPath $Path
    Require-Export (!$file.PSIsContainer -and $file.Length -gt 0) 'A nonempty existing generated file is required.'
    return [ordered]@{ path = $file.FullName; bytes = $file.Length; sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
}
function BoundRecord($Value) {
    $actual = Record $Value.path
    Require-Export ($Value.sha256 -cmatch '^[0-9a-f]{64}$' -and $actual.sha256 -ceq $Value.sha256 -and $actual.bytes -eq $Value.bytes) 'A producer-bound file changed.'
    return $actual
}
function Read-Manifest([string]$Path, [string]$Schema) {
    $null = Record $Path
    $value = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    Require-Export ($value.schema -ceq $Schema) 'Unexpected generated input schema.'
    return $value
}
Require-Export (!(Test-Path -LiteralPath $OutputPath)) 'Preserve the existing exported runner manifest.'
$soapMatrixRecord = $null
$as4Odf = $false
$as4Ordinary = $false
$as4Pools = $false
$odfRead = $false
$fiscalStandalone = $false
$fiscalProfile076 = $false
$profilePilotRecord = $null
if ($ProfilePilotManifest -or $ExpectedProfilePilotManifestSha256) {
    Require-Export ($ProfilePilotManifest -and $ExpectedProfilePilotManifestSha256 -and $CoverageScope -and $ExpectedCoverageScopeSha256) 'Private profile input requires the explicit manifest and hash with a numbered coverage scope.'
}
if ($PSBoundParameters.ContainsKey('SoapArtMatrixManifest')) {
    Require-Export ($CoverageScope -and $ExpectedCoverageScopeSha256) 'Private SOAP matrix input requires an explicit numbered coverage scope.'
}
if ($CoverageScope -and $ExpectedCoverageScopeSha256) {
    $scopeIdentity = Record $CoverageScope
    Require-Export ($scopeIdentity.sha256 -ceq $ExpectedCoverageScopeSha256) 'Explicit OPC scope pin differs.'
    $declaredScope = Read-Manifest $scopeIdentity.path 'opc-core-coverage-scope-v1'
    $selected = Get-OpcCoverageWorkload $declaredScope
    $as4Odf = $selected.as4Odf
    $as4Ordinary = $selected.as4Ordinary
    $as4Pools = $selected.as4Pools
    $odfRead = $selected.odfRead
    $fiscalStandalone = $selected.fiscalStandalone
    $fiscalProfile076 = $selected.fiscalProfile076
    $soapSelected = $selected['publicSoapArtMatrix'] -eq $true
    Require-Export ($soapSelected -eq $PSBoundParameters.ContainsKey('SoapArtMatrixManifest')) 'Private SOAP matrix input must match the selected coverage workload.'
    if ($soapSelected) {
        . (Join-Path $PSScriptRoot 'SoapArtMatrixContract.ps1')
        $soapMatrixRecord = (Read-SoapArtOriginalMatrix $SoapArtMatrixManifest).record
    }
    $profilesSelected = $selected['publicProfilePilots'] -eq $true
    Require-Export ($profilesSelected -eq [bool]$ProfilePilotManifest) 'Private profile input must match the selected coverage workload.'
    if ($profilesSelected) {
        . (Join-Path $PSScriptRoot 'ProfilePilotInputs.ps1')
        $profilePilotRecord = (Read-ProfilePilotInputs $ProfilePilotManifest $ExpectedProfilePilotManifestSha256 $repositoryRoot).record
    }
}
$artifacts = Read-Manifest $ArtifactManifest 'kxs-android-consumer-artifacts-v1'
$callers = Read-Manifest $CallerManifest 'kxs-packaged-caller-inputs-v1'
$origin = Read-Manifest $OriginInputs 'local-runtime-origin-construction-v1'
Require-Export ($origin.passed -eq $true -and $origin.measuredClasses.Count -gt 8 -and $origin.nativeResourceRows -eq $origin.measuredClasses.Count -and $origin.positiveAndWrongHashNativeControlsPassed -eq $true) 'Fresh origin construction and native controls have not passed.'
$originInputRecord = BoundRecord $origin.inputs
$originPreparation = Read-Manifest $originInputRecord.path 'local-runtime-origin-inputs-v1'
$originProducer = BoundRecord $originPreparation.producer
Require-Export ($originProducer.sha256 -ceq (Record $ArtifactManifest).sha256) 'Origin proof was prepared against another artifact producer.'
foreach ($stage in @('compile', 'jar', 'manifest', 'controls')) { $null = BoundRecord $origin.processes.$stage }
$product = BoundRecord $artifacts.artifacts.classesJar
$productArchive = [IO.Compression.ZipFile]::OpenRead($product.path)
try {
    $productCount = @($productArchive.Entries | Where-Object FullName -CLike '*.class').Count
} finally {
    $productArchive.Dispose()
}
Require-Export ($productCount -gt 0 -and $origin.nativeResourceRows -eq ($productCount + 8)) 'Origin scope differs from the packaged product plus the maintained parser.'
$callerProduct = BoundRecord $callers.productJar
Require-Export ($product.sha256 -ceq $callerProduct.sha256) 'Artifact and caller product identities differ.'
$runtime = @($artifacts.runtimeLibraries | ForEach-Object { $null = BoundRecord $_.original; BoundRecord $_.implementation })
Require-Export ($runtime.Count -eq 7) 'Exactly seven real runtime implementation JARs are required.'
$pools = @()
foreach ($pool in $callers.pools) {
    Require-Export ($pool.kind -cin @('DIRECTORY', 'JAR') -and $pool.resources.Count -gt 0 -and $pool.sourceInputs.Count -gt 0) 'A compiled caller pool is incomplete.'
    $actual = Get-Item -LiteralPath $pool.path
    Require-Export (($pool.kind -ceq 'DIRECTORY') -eq $actual.PSIsContainer) 'Caller container kind differs.'
    $record = [ordered]@{ name = $pool.name; kind = $pool.kind; path = $actual.FullName; resources = $pool.resources; sourceInputs = @($pool.sourceInputs | ForEach-Object { BoundRecord $_ }); friend = $pool.friend; taskPath = $pool.taskPath }
    if ($pool.kind -ceq 'JAR') { $file = Record $actual.FullName; $record.bytes = $file.bytes; $record.sha256 = $file.sha256 }
    $pools += $record
}
$expectedPools = @(Get-ClosedCallerPoolNames $as4Pools)
$callerAs4 = Get-CallerAs4Selection $callers
Require-Export ($callerAs4.legacy -eq $as4Odf) 'Caller and scope AS4/ODF selections differ.'
Require-Export ($callerAs4.ordinary -eq $as4Ordinary) 'Caller and scope AS4-only selections differ.'
$odfReadField = $callers.PSObject.Properties['odfReadCollector']
Require-Export (($null -ne $odfReadField -and $odfReadField.Value -eq $true) -eq $odfRead) 'Caller and scope ODF reader selections differ.'
Require-Export ((Get-CallerFiscalStandaloneSelection $callers) -eq $fiscalStandalone) 'Caller and scope fiscal standalone selections differ.'
Require-Export ((Get-CallerFiscalProfile076Selection $callers) -eq $fiscalProfile076) 'Caller and scope fiscal 076 selections differ.'
Require-Export (($pools.name -join '|') -ceq ($expectedPools -join '|') -and
    $CompileReceipts.Count -eq $expectedPools.Count -and $PrimaryReceipts.Count -eq $expectedPools.Count) 'Caller pool or receipt closure differs.'
Assert-ClosedCallerProfiles $callers.runtimeProfiles $as4Pools
$compilation = @($CompileReceipts | ForEach-Object { Record $_ })
$primary = @($PrimaryReceipts | ForEach-Object { Record $_ })
foreach ($row in $compilation) {
    $value = Get-Content -LiteralPath $row.path -Raw | ConvertFrom-Json
    Require-Export ($value.scope -ceq 'GRADLE_KGP_POOL' -and $value.passed -eq $true -and $value.nativeExit -eq 0 -and $value.exited -eq $true -and $value.timedOut -eq $false -and $value.warnings.Count -eq 0) 'A current strict Gradle pool compilation receipt is missing.'
}
foreach ($row in $primary) {
    $value = Get-Content -LiteralPath $row.path -Raw | ConvertFrom-Json
    Require-Export ($value.passed -eq $true -and $value.nativeExit -eq 0 -and $value.ownFindings -eq 0 -and !$value.resolutionDiagnostics -and $value.warnings.Count -eq 0) 'Current maintained primary analysis is incomplete.'
}
$probeRecords = @()
$probeClasspath = @(foreach ($name in $callers.runtimeProfiles.legacy) { $matches = @($pools | Where-Object name -CEQ $name); Require-Export ($matches.Count -eq 1) 'Legacy probe runtime member differs.'; $matches[0].path }) + @($product.path) + @($runtime.path)
[void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($OutputPath)))
$canonicalDirectory = [IO.Path]::GetFullPath($OutputPath)+'.probe-transport'
Require-Export (!(Test-Path -LiteralPath $canonicalDirectory)) 'Preserve the previous canonical probe transport attempt.'
[void][IO.Directory]::CreateDirectory($canonicalDirectory)
foreach ($directory in $CreationProbeDirectories) {
    $launch = Record (Join-Path $directory 'java/launch.json')
    $launchValue = Get-Content -LiteralPath $launch.path -Raw | ConvertFrom-Json
    Require-Export ($launchValue.arguments.Count -eq 1 -and $launchValue.arguments[0].StartsWith('@',[StringComparison]::Ordinal)) 'Creation probe actual argument-file launch is required.'
    $rawArgumentPath = $launchValue.arguments[0].Substring(1)
    Require-Export ($rawArgumentPath.EndsWith('/java.args',[StringComparison]::Ordinal)) 'Creation probe generator argument-file profile differs.'
    $logicalDataDirectory = $rawArgumentPath.Substring(0,$rawArgumentPath.Length-'java.args'.Length)+'data'
    $arguments = @('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',($probeClasspath -join [IO.Path]::PathSeparator),'kotlinxmlsigner.privatefixtures.creationfixture.DeterministicRsaFixtureProbe',$logicalDataDirectory)
    $canonicalPath = Join-Path $canonicalDirectory ('creation-probe-'+($probeRecords.Count+1)+'.args')
    $canonical = Write-JdkArgumentFile $arguments $canonicalPath
    $probeRecords += [ordered]@{
        directory = [IO.Path]::GetFullPath($directory)
        dataDirectory = [IO.Path]::GetFullPath((Join-Path $directory 'data'))
        processReceipt = Record (Join-Path $directory 'java/result.json')
        launch = $launch
        argumentFile = Record (Join-Path $directory 'java.args')
        canonicalArgumentFile = Record $canonicalPath
        canonicalTransport = $canonical
        arguments = $arguments
        stdout = Record (Join-Path $directory 'java/stdout.log')
        stderr = Record (Join-Path $directory 'java/stderr.log')
        data = Record (Join-Path $directory 'data/common-data.tsv')
        context = Record (Join-Path $directory 'data/process.properties')
    }
}
Require-Export ($probeRecords[0].data.sha256 -ceq $probeRecords[1].data.sha256 -and $probeRecords[0].data.bytes -eq $probeRecords[1].data.bytes) 'The two real creation probes did not produce identical common data.'
$shared = [ordered]@{ path = $probeRecords[0].data.path; bytes = $probeRecords[0].data.bytes; sha256 = $probeRecords[0].data.sha256; probes = $probeRecords }
$javaExecutable = if ($IsWindows) { 'java.exe' } else { 'java' }
Assert-CreationProbeInvocations $shared $probeClasspath (Record (Join-Path $JdkHome "bin/$javaExecutable")) ([IO.Path]::GetFullPath($SocketDirectory))
$javaName = if ($IsWindows) { 'java.exe' } else { 'java' }
$fixtureRoot = [IO.Path]::GetFullPath($PairedFixtureDirectory)
Require-Export (Test-Path -LiteralPath $fixtureRoot -PathType Container) 'The generated seven-key fixture directory is missing.'
$fixtureAssessmentRecord = Record $PairedFixtureAssessment
$fixture = Get-Content -LiteralPath $fixtureAssessmentRecord.path -Raw | ConvertFrom-Json
Require-Export ($fixture.passed -eq $true -and $fixture.nativeExit -eq 0 -and $fixture.keyPairs -eq 7 -and $fixture.keyFiles -eq 14 -and $fixture.syntheticPrivateMaterialOnly -eq $true -and $fixture.keyMaterialOnStdout -eq $false -and $fixture.noGlobalProviderOrRngChange -eq $true -and $fixture.productMethodsExecuted -eq $false) 'Actual generated synthetic keys have not been admitted.'
$fixtureManifest = BoundRecord $fixture.manifest
Require-Export ([IO.Path]::GetFullPath($fixtureManifest.path) -ceq [IO.Path]::GetFullPath((Join-Path $fixtureRoot 'SYNTHETIC-KEYS.tsv'))) 'The generated fixture root does not own the admitted key manifest.'
foreach ($key in $fixture.keys) { $null = BoundRecord $key.publicKey; $null = BoundRecord $key.syntheticPrivateKey }
$publicFixturePolicy=Record (Join-Path $repositoryRoot 'development/interop-verification/tools/Detached-PublicFixture.ps1')
. $publicFixturePolicy.path
$publicDeclarationRecord = BoundRecord $fixture.publicFixtureDeclaration
$publicDeclaration = Read-DetachedPublicFixtureDeclaration $publicDeclarationRecord.path $publicDeclarationRecord.sha256
Require-Export ($publicDeclaration.sourceSyntheticManifestSha256 -ceq $fixtureManifest.sha256 -and [IO.Path]::GetFullPath($publicDeclarationRecord.path) -ceq [IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $fixtureRoot) 'public-fixture-declaration.tsv'))) 'Predeclared public fixture source/root differs.'
foreach ($key in $fixture.keys) { Require-Export ($publicDeclaration.publicKeyHashes[$key.id] -ceq $key.publicKey.sha256) 'Predeclared public fixture key differs.' }
$registry = Record (Join-Path $repositoryRoot 'verification/test-inputs/registry.json')
$testInputs = Record (Join-Path $repositoryRoot 'verification/test-inputs/curation-manifest.json')
$scopeRecord = $null
if ($CoverageScope -or $ExpectedCoverageScopeSha256) {
    Require-Export ($CoverageScope -and $ExpectedCoverageScopeSha256) 'Both OPC scope inputs are required.'
    $scopeRecord = Record $CoverageScope
    Require-Export ($scopeRecord.sha256 -ceq $ExpectedCoverageScopeSha256) 'Explicit OPC scope pin differs.'
    $scope = Read-Manifest $scopeRecord.path 'opc-core-coverage-scope-v1'
    $workload = Get-OpcCoverageWorkload $scope
    $productShape = $workload.productShape
    $originScope = $originPreparation.PSObject.Properties['productScope']
    Require-Export ($scope.scope -ceq 'OpcCore' -and $scope.attempt -cmatch '^attempt-[0-9]{3}$' -and
        $scope.qualified -eq $false -and
        $null -ne $originScope -and $originScope.Value -ceq $productShape.name -and
        $artifacts.sourceIdentity.Count -eq $productShape.productSources -and
        $productCount -eq $productShape.productClasses -and
        $origin.nativeResourceRows -eq $productShape.resources) 'Unexpected OPC product scope.'
    $publicSourceCount = $workload.publicSources
    $attemptPrefix = "core-verification/$($scope.attempt)"
    $expectedArtifact = [IO.Path]::GetFullPath((Join-Path $repositoryRoot "build/$attemptPrefix/reports/verification/android-consumer-artifacts.json"))
    $expectedCallers = [IO.Path]::GetFullPath((Join-Path $repositoryRoot "verification/build/$attemptPrefix/reports/caller-inputs.json"))
    $expectedPublic = [IO.Path]::GetFullPath((Join-Path $repositoryRoot "verification/build/$attemptPrefix/classes/kotlin/publicConsumer"))
    $public = @($pools | Where-Object name -CEQ 'public')
    Require-Export ($scopeRecord.path -ieq [IO.Path]::GetFullPath((Join-Path $repositoryRoot "build/$attemptPrefix/scope/scope.json")) -and
        (Record $ArtifactManifest).path -ieq $expectedArtifact -and (Record $CallerManifest).path -ieq $expectedCallers -and
        $public.Count -eq 1 -and $public[0].path -ieq $expectedPublic -and $public[0].friend -eq $false -and
        $public[0].sourceInputs.Count -eq $publicSourceCount) 'OPC scope does not match the numbered producer and public caller.'
    $registry = BoundRecord $scope.registry
    $testInputs = BoundRecord $scope.curation
    $null = BoundRecord $scope.sourceManifest
    if ($workload.publicTransforms) {
        & {
            . (Join-Path $repositoryRoot 'verification/test-inputs/validators/Report-Functions.ps1')
            $manifest = [pscustomobject]@{
                repositoryRoot = $repositoryRoot
                coverageScope = $scopeRecord
                registry = $registry
                testInputs = $testInputs
                runnerRecipe = Record (Join-Path $PSScriptRoot 'recipe-manifest.json')
                productJar = $product
                producerManifests = @{ artifacts = Record $ArtifactManifest }
            }
            if ($null -ne $soapMatrixRecord) { Add-Member -InputObject $manifest -NotePropertyName 'soapArtMatrixManifest' -NotePropertyValue $soapMatrixRecord }
            if ($null -ne $profilePilotRecord) { Add-Member -InputObject $manifest -NotePropertyName 'profilePilotManifest' -NotePropertyValue $profilePilotRecord }
            Initialize-RunnerCoverageRegistry $manifest (Json (Join-Path $repositoryRoot 'verification/test-inputs/registry.json'))
        }
    }
}
$result = [ordered]@{
    schema = 'verification-runner-inputs-v1'
    status = 'INPUT_BINDING_ONLY_NOT_EXECUTION_APPROVAL'
    repositoryRoot = $repositoryRoot
    outputRoot = [IO.Path]::GetFullPath($OutputRoot)
    java = Record (Join-Path (Join-Path $JdkHome 'bin') $javaName)
    socketDirectory = [IO.Path]::GetFullPath($SocketDirectory)
    deadlineSeconds = $DeadlineSeconds
    registry = $registry
    testInputs = $testInputs
    runnerRecipe = Record (Join-Path $PSScriptRoot 'recipe-manifest.json')
    processIdentityHelper = Record (Join-Path $repositoryRoot 'tooling/verification-build/Read-CollectionIdentity.ps1')
    warningsPolicy = Record (Join-Path $repositoryRoot 'tooling/detekt-source/warnings-regex.txt')
    productJar = $product
    runtimeJars = $runtime
    callerPools = $pools
    callerRuntimeProfiles = $callers.runtimeProfiles
    compileReceipts = $compilation
    primaryReceipts = $primary
    measuredClasses = $origin.measuredClasses
    resourceManifest = BoundRecord $origin.resourceManifest
    originAgent = BoundRecord $origin.originAgent
    agents = [ordered]@{ INTELLIJ = BoundRecord $callers.agents.INTELLIJ; JACOCO = BoundRecord $callers.agents.JACOCO }
    identities = [ordered]@{ core = Record (Join-Path $IdentityDirectory 'core.identity'); vendor = Record (Join-Path $IdentityDirectory 'vendor.identity') }
    currentR70Report = Record $R70Report
    creationSharedData = $shared
    pairedFixture = [ordered]@{ root = $fixtureRoot; assessment = $fixtureAssessmentRecord; publicFixtureDeclaration = $publicDeclarationRecord; publicFixturePolicy = $publicFixturePolicy }
    producerManifests = [ordered]@{ artifacts = Record $ArtifactManifest; callers = Record $CallerManifest; origin = Record $OriginInputs }
    exporterExecutedProcesses = $false
}
if ($null -ne $scopeRecord) { $result.coverageScope = $scopeRecord }
if ($null -ne $soapMatrixRecord) { $result.soapArtMatrixManifest = $soapMatrixRecord }
if ($null -ne $profilePilotRecord) { $result.profilePilotManifest = $profilePilotRecord }
Require-Export (Test-Path -LiteralPath $result.socketDirectory -PathType Container) 'The explicit JDK socket directory does not exist.'
[void][IO.Directory]::CreateDirectory((Split-Path -Parent ([IO.Path]::GetFullPath($OutputPath))))
[IO.File]::WriteAllText([IO.Path]::GetFullPath($OutputPath), ($result | ConvertTo-Json -Depth 50 -WarningAction Stop) + "`n", $encoding)
$export = Record $OutputPath
Write-Output ('VERIFICATION_INPUTS_EXPORTED_IO_ONLY ' + $export.sha256)
