param(
    [Parameter(Mandatory)][string]$CallerManifest,
    [Parameter(Mandatory)][string]$ArtifactManifest,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$ExistingPairedFixtureAssessment,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedExistingPairedFixtureSha256
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/../verification-runner/ArgumentFile.ps1"
. "$PSScriptRoot/../verification-runner/Checks.ps1"
$callers = Get-Content -Raw -LiteralPath $CallerManifest | ConvertFrom-Json -AsHashtable
$artifacts = Get-Content -Raw -LiteralPath $ArtifactManifest | ConvertFrom-Json -AsHashtable
$registry = Get-Content -Raw -LiteralPath "$script:VerificationProject/verification/test-inputs/registry.json" | ConvertFrom-Json -AsHashtable
if ($callers.schema -cne 'kxs-packaged-caller-inputs-v1' -or $artifacts.schema -cne 'kxs-android-consumer-artifacts-v1' -or $callers.productJar.sha256 -cne $artifacts.artifacts.classesJar.sha256) { throw 'Current actual Android artifact and caller inputs required.' }
. (Join-Path $PSScriptRoot 'Read-AppendFixture.ps1')
if([string]::IsNullOrWhiteSpace($ExistingPairedFixtureAssessment) -or [string]::IsNullOrWhiteSpace($ExpectedExistingPairedFixtureSha256)){throw 'APPEND_FIXED_SIGNED_ASSETS_REQUIRE_EXPLICIT_MATCHING_EXTERNAL_SYNTHETIC_FIXTURE'}
$existingPairedData=Read-AppendFixtureData $ExistingPairedFixtureAssessment $ExpectedExistingPairedFixtureSha256 $script:VerificationProject
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Preserve the previously generated synthetic fixtures.' }
[void][IO.Directory]::CreateDirectory($output)
$expectedLegacy = @('internal', 'public', 'ecdsa-codec', 'ecdsa-engine-paired')
$as4Pools = (Get-CallerAs4Selection $callers).pools
Assert-ClosedCallerProfiles $callers.runtimeProfiles $as4Pools
if (($callers.pools.name -join '|') -cne ((Get-ClosedCallerPoolNames $as4Pools) -join '|')) { throw 'Fixture caller pool membership differs.' }
$legacyPools = @(foreach ($name in $expectedLegacy) {
    $selected = @($callers.pools | Where-Object name -CEQ $name)
    if ($selected.Count -ne 1) { throw 'Fixture legacy profile member is absent or ambiguous.' }
    $selected[0]
})
$classpath = @($legacyPools.path) + @($callers.productJar.path) + @($artifacts.runtimeLibraries.implementation.path)
$baseArguments = @('-Xmx256m', '-XX:ActiveProcessorCount=1', '-cp', ($classpath -join [IO.Path]::PathSeparator))
$probes = @(foreach ($index in 1..2) {
    $directory = "$output/creation-probe-$index"
    [void][IO.Directory]::CreateDirectory($directory)
    $arguments = $baseArguments + @('kotlinxmlsigner.privatefixtures.creationfixture.DeterministicRsaFixtureProbe', "$directory/data")
    $transport = Write-JdkArgumentFile $arguments "$directory/java.args"
    $native = Invoke-VerificationChild "$env:JAVA_HOME/bin/java.exe" @('@' + "$directory/java.args") "$directory/java" 120
    if (!$native.passed) { throw 'Actual independent creation fixture generation failed.' }
    $value = $native.stdout | ConvertFrom-Json -AsHashtable
    $data = Get-BuildRecord "$directory/data/common-data.tsv"
    if (!$value.completed -or !$value.allPassed -or $value.roleCount -ne 2 -or $value.privateMaterialExported -or $value.providerRegistered -or $value.commonDataSha256 -cne $data.sha256) { throw 'Creation fixture generator facts differ.' }
    @{ directory = [IO.Path]::GetFullPath($directory); dataDirectory = [IO.Path]::GetFullPath("$directory/data"); processReceipt = Get-BuildRecord "$directory/java/result.json"; launch = Get-BuildRecord "$directory/java/launch.json"; argumentFile = Get-BuildRecord "$directory/java.args"; canonicalArgumentFile = Get-BuildRecord "$directory/java.args"; canonicalTransport = $transport; arguments = $arguments; stdout = Get-BuildRecord "$directory/java/stdout.log"; stderr = Get-BuildRecord "$directory/java/stderr.log"; pid = $native.pid; data = $data; context = Get-BuildRecord "$directory/data/process.properties" }
})
$shared = @{ path = $probes[0].data.path; bytes = $probes[0].data.bytes; sha256 = $probes[0].data.sha256; probes = $probes }
$socket = $env:JAVA_TOOL_OPTIONS.Substring('-Djdk.net.unixdomain.tmpdir='.Length)
Assert-CreationProbeInvocations $shared $classpath (Get-BuildRecord "$env:JAVA_HOME/bin/java.exe") $socket
# Reuse data in place. The original generated assessment and native process stay untouched;
# this outer result records fresh deterministic probes, not a new seven-key generator approval.
Write-BuildJson "$output/paired-data-reuse.json" $existingPairedData
Write-BuildJson "$output/result.json" @{schema='current-shared-fixture-generation-v1';passed=$true;probes=$probes;pairedFixtureRoot=$existingPairedData.keyRoot;pairedAssessment=$existingPairedData.assessment;publicFixtureDeclaration=$existingPairedData.publicDeclaration;pairedDataReuse=(Get-BuildRecord "$output/paired-data-reuse.json");syntheticPairsGeneratedNow=0;originalAssessmentRewritten=$false;currentProductApprovalTransferred=$false;productBehaviorCredit=$false;coverageCredit=$false}
@{passed=$true;creationProbes=2;syntheticPairsGeneratedNow=0;existingSyntheticPairs=7;result="$output/result.json"}|ConvertTo-Json