param(
    [Parameter(Mandatory)][string]$Inputs,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedInputSha256,
    [Parameter(Mandatory)][string]$SourceArchive,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedSourceArchiveSha256,
    [Parameter(Mandatory)][string]$ExistingIdentityAssessment,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Collection-SourceArchive.ps1')
. (Join-Path $PSScriptRoot 'Collection-Parent.ps1')
$runnerInputPath = [IO.Path]::GetFullPath($Inputs)
$expectedRunnerInputHash = $ExpectedInputSha256
if ((Get-BuildRecord $runnerInputPath).sha256 -cne $expectedRunnerInputHash) { throw 'Control input binding differs.' }
$runnerInputs = Get-Content -LiteralPath $runnerInputPath -Raw | ConvertFrom-Json
$controlOutput = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $controlOutput) { throw 'Preserve the previous admission controls.' }
[void][IO.Directory]::CreateDirectory($controlOutput)
$results = [Collections.Generic.List[object]]::new()
function Test-AdmissionCase([string]$Id, [scriptblock]$Action, [string]$ExpectedDiagnostic) {
    $diagnostic = $null
    try { & $Action } catch { $diagnostic = $_.Exception.Message }
    if ([string]$diagnostic -cne $ExpectedDiagnostic) { throw "Admission control $Id differs: $diagnostic" }
    $results.Add(@{ id = $Id; passed = $true; diagnostic = $diagnostic; scope = 'SYNTHETIC_IO_ONLY_NO_NATIVE_OR_COVERAGE_CREDIT' })
}
$syntheticArguments = @('-NoLogo', '-NoProfile', '-File', 'synthetic-Run.ps1', '-Inputs', 'synthetic-inputs.json', '-ExpectedInputSha256', $expectedRunnerInputHash, '-Phase', 'Full', '-Attempt', 'attempt-002', '-InputControls', 'synthetic-controls.json', '-ExpectedInputControlsSha256', ('b'*64))
$syntheticCollection = Join-Path $controlOutput 'synthetic-never-executed-full'
$invocationFixture = [pscustomobject]@{ schema = 'owned-full-collection-invocation-v1'; phase = 'Full'; mode = 'Normal'; inputs = @{ sha256 = $expectedRunnerInputHash }; collectionDirectory = $syntheticCollection }
$launchFixture = [pscustomobject]@{ pid = 12345; arguments = $syntheticArguments }
$nativeFixture = [pscustomobject]@{ passed = $true; nativeExit = 0; exited = $true; timedOut = $false; warnings = @(); pid = 12345; stdout = 'VERIFICATION_FULL_COLLECTION_PASS_NATIVE_REPORTERS_AND_THRESHOLDS_SEPARATE' }
Test-AdmissionCase 'PARENT01_ACCEPT_EXACT_EXIT0_SCHEMA' { Assert-CollectionParentValues $invocationFixture $launchFixture $nativeFixture $syntheticArguments $expectedRunnerInputHash $syntheticCollection } $null
Test-AdmissionCase 'PARENT02_REJECT_EXIT1_DESPITE_MARKER' {
    $failedFixture = $nativeFixture | ConvertTo-Json | ConvertFrom-Json
    $failedFixture.nativeExit = 1
    $failedFixture.passed = $false
    Assert-CollectionParentValues $invocationFixture $launchFixture $failedFixture $syntheticArguments $expectedRunnerInputHash $syntheticCollection
} 'COLLECTION_PARENT_NOT_SUCCESSFUL'
Test-AdmissionCase 'PARENT03_REJECT_WRONG_INVOCATION_EXIT0' {
    $wrongLaunch = $launchFixture | ConvertTo-Json | ConvertFrom-Json
    $wrongLaunch.arguments[9] = 'Pilot'
    Assert-CollectionParentValues $invocationFixture $wrongLaunch $nativeFixture $syntheticArguments $expectedRunnerInputHash $syntheticCollection
} 'COLLECTION_PARENT_ARGUMENT_MISMATCH'
Test-AdmissionCase 'ARCHIVE01_ACCEPT_PINNED_SEVENTEEN' { Initialize-CollectionSourceArchive $SourceArchive $ExpectedSourceArchiveSha256 } $null
$archiveDocument = Get-Content -LiteralPath $SourceArchive -Raw | ConvertFrom-Json
$mappedTool = $archiveDocument.files | Where-Object relativePath -CEQ 'tooling/verification-runner/Run.ps1'
if ((Resolve-CollectionBoundRecord $mappedTool.original) -cne $mappedTool.archived.path) { throw 'Exact original tool record did not resolve.' }
$unmappedEvidence = $archiveDocument.collectionAssessment
if ((Resolve-CollectionBoundRecord $unmappedEvidence) -cne [IO.Path]::GetFullPath($unmappedEvidence.path)) { throw 'Execution evidence entered source fallback.' }
$results.Add(@{ id = 'ARCHIVE02_TOOL_ONLY_EXACT_PATH_HASH_BYTES'; passed = $true; dataFallback = $false })
$wrongRecord = $mappedTool.original | ConvertTo-Json | ConvertFrom-Json
$wrongRecord.sha256 = '0' * 64
if ((Resolve-CollectionBoundRecord $wrongRecord) -cne [IO.Path]::GetFullPath($wrongRecord.path)) { throw 'Wrong expected source identity entered archive fallback.' }
$results.Add(@{ id = 'ARCHIVE03_WRONG_HASH_NO_FALLBACK'; passed = $true })
Test-AdmissionCase 'ARCHIVE04_REJECT_WRONG_PIN' { Initialize-CollectionSourceArchive $SourceArchive ('0' * 64) } 'SOURCE_ARCHIVE_PIN_MISMATCH'
Test-AdmissionCase 'ARCHIVE05_REJECT_UNPAIRED_PIN' { Initialize-CollectionSourceArchive '' $ExpectedSourceArchiveSha256 } 'SOURCE_ARCHIVE_PAIR_REQUIRED'
foreach ($mutation in @('DATA_SCOPE', 'DUPLICATE', 'ESCAPE', 'HASH_MISMATCH')) {
    $invalidEntry = $archiveDocument.files[0] | ConvertTo-Json -Depth 15 | ConvertFrom-Json
    $entryNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    switch ($mutation) {
        DATA_SCOPE { $invalidEntry.relativePath = 'verification/build/controller/result.json' }
        DUPLICATE { [void]$entryNames.Add($invalidEntry.relativePath) }
        ESCAPE { $invalidEntry.archived.path = Join-Path $controlOutput 'outside-archive.ps1' }
        HASH_MISMATCH { $invalidEntry.archived.sha256 = '0' * 64 }
    }
    Test-AdmissionCase ('ARCHIVE06_REJECT_' + $mutation) { Assert-CollectionArchiveEntry $invalidEntry @($archiveDocument.files.relativePath) $entryNames (Split-Path -Parent $SourceArchive) $runnerInputs.repositoryRoot } 'SOURCE_ARCHIVE_ENTRY_INVALID'
}
Initialize-CollectionSourceArchive $SourceArchive $ExpectedSourceArchiveSha256
$identityAssessment = Get-Content -LiteralPath $ExistingIdentityAssessment -Raw | ConvertFrom-Json
$identityRows = @($identityAssessment.files | Where-Object { [IO.Path]::GetFullPath($_.path) -ieq [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')) })
$currentIdentity = Get-BuildRecord (Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')
$expectedIds = @('ID01_DUPLICATE_IDENTITY', 'ID02_PID_MISMATCH', 'ID03_START_MISSING', 'ID04_LEGITIMATE_PID_REUSE', 'ID05_EXIT_REQUIRED')
if ($identityRows.Count -ne 1 -or $identityRows[0].sha256 -cne $currentIdentity.sha256 -or $identityRows[0].bytes -ne $currentIdentity.bytes -or $identityAssessment.identityControls.count -ne 5 -or $identityAssessment.identityControls.passed -ne $true -or $identityAssessment.identityControls.nativeExecuted -ne $false -or ($identityAssessment.identityControls.cases.id -join ',') -cne ($expectedIds -join ',') -or @($identityAssessment.identityControls.cases | Where-Object passed -NE $true).Count -ne 0) { throw 'Unchanged five identity controls cannot be reused.' }
Write-BuildJson (Join-Path $controlOutput 'result.json') @{ schema = 'collection-admission-io-controls-v1'; passed = $true; cases = $results.ToArray(); parentCases = 3; archiveCases = 9; reusedIdentityCases = 5; identityHelper = $currentIdentity; identityAssessment = Get-BuildRecord $ExistingIdentityAssessment; sourceArchive = Get-BuildRecord $SourceArchive; nativeProcessesStarted = 0; nativeFull = 'NEX'; coverageCredit = 0 }
Write-Output 'COLLECTION_ADMISSION_PARENT3_ARCHIVE9_IDENTITY5_REUSED_PASS_IO_ONLY_NORMAL_FULL_NEX'
