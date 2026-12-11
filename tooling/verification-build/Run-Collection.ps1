param(
    [Parameter(Mandatory)][string]$Inputs,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedInputSha256,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$InputControls,
    [Parameter(Mandatory)][string]$AppendInputControls,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedAppendInputControlsSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedInputControlsSha256,
    [ValidatePattern('^attempt-[0-9]{3}$')][string]$Attempt = 'attempt-001',
    [ValidateSet('IO', 'Normal')][string]$Mode = 'IO'
)
. (Join-Path $PSScriptRoot 'Common.ps1')
$runnerInputPath = [IO.Path]::GetFullPath($Inputs)
if ((Get-BuildRecord $runnerInputPath).sha256 -cne $ExpectedInputSha256) { throw 'Expected generated runner manifest differs.' }
$runnerInputs = Get-Content -LiteralPath $runnerInputPath -Raw | ConvertFrom-Json
$runnerRoot = Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner'
. (Join-Path $runnerRoot 'Bootstrap.ps1')
Assert-BootstrapFiles
. (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $runnerInputs.repositoryRoot -ReferenceAuditReport $runnerInputs.currentR70Report.path -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
. (Join-Path $runnerRoot 'Checks.ps1')
Initialize-RunnerCoverageRegistry $runnerInputs $verificationRegistry
$coverageScope = Get-RunnerCoverageScope $runnerInputs
. (Join-Path $runnerRoot 'Primary.ps1')
$expectedRunnerInputHash = $ExpectedInputSha256
Assert-RunnerInputs
. (Join-Path $PSScriptRoot 'Read-InputControls.ps1')
$inputControlProof = Read-VerificationInputControls $InputControls $ExpectedInputControlsSha256 $runnerInputPath $ExpectedInputSha256
. (Join-Path $runnerRoot 'Append-Inputs.ps1')
$appendInputControlProof = Read-AppendInputControls $AppendInputControls $ExpectedAppendInputControlsSha256 $runnerInputPath $ExpectedInputSha256
$parentOutput = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $parentOutput) { throw 'Preserve the previous owned collection attempt.' }
$runPath = Join-Path $runnerRoot 'Run.ps1'
$collectionOutput = Join-Path $runnerInputs.outputRoot ('full/' + $Attempt)
if (Test-Path -LiteralPath $collectionOutput) { throw 'Fresh collection output is required.' }
[void][IO.Directory]::CreateDirectory($parentOutput)
Write-BuildJson (Join-Path $parentOutput 'invocation.json') @{ schema = 'owned-full-collection-invocation-v1'; phase = 'Full'; attempt = $Attempt; inputs = Get-BuildRecord $runnerInputPath; runScript = Get-BuildRecord $runPath; identityHelper = Get-BuildRecord $runnerInputs.processIdentityHelper.path; collectionDirectory = $collectionOutput; mode = $Mode; inputControls = $inputControlProof.record; inputControlPolicy = $inputControlProof.policy; appendInputControls = $appendInputControlProof.record }
if ($Mode -ceq 'IO') {
    Write-BuildJson (Join-Path $parentOutput 'result.json') @{ schema = 'owned-full-collection-preflight-v1'; passed = $true; nativeProcessesStarted = 0; collectionExecuted = $false; nativeFull = 'NEX' }
    Write-Output 'OWNED_FULL_COLLECTION_PREFLIGHT_IO_PASS_NATIVE_FULL_NEX'
    return
}
$env:JAVA_TOOL_OPTIONS = '-Djdk.net.unixdomain.tmpdir=' + $runnerInputs.socketDirectory
$pwshName = if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' }
$arguments = @('-NoLogo', '-NoProfile', '-File', $runPath, '-Inputs', $runnerInputPath, '-ExpectedInputSha256', $ExpectedInputSha256, '-Phase', 'Full', '-Attempt', $Attempt, '-InputControls', $inputControlProof.record.path, '-ExpectedInputControlsSha256', $inputControlProof.record.sha256, '-AppendInputControls', $appendInputControlProof.record.path, '-ExpectedAppendInputControlsSha256', $appendInputControlProof.record.sha256)
$parentResult = Invoke-VerificationChild (Join-Path $PSHOME $pwshName) $arguments (Join-Path $parentOutput 'controller') 43200
if (!$parentResult.passed) { throw 'Owned Full collection controller failed; preserve its actual result and diagnostics.' }
& (Join-Path $PSScriptRoot 'Read-Collection.ps1') -Inputs $runnerInputPath -ExpectedInputSha256 $ExpectedInputSha256 -CollectionDirectory $collectionOutput -Mode Normal -ParentDirectory $parentOutput
Write-BuildJson (Join-Path $parentOutput 'result.json') @{ schema = 'owned-full-collection-result-v1'; passed = $true; controller = Get-BuildRecord (Join-Path $parentOutput 'controller/result.json'); assessment = Get-BuildRecord (Join-Path $collectionOutput 'assessment-owned.json'); nativeProcessesStartedByWrapper = 1; collectionProcesses = 2 * $coverageScope.groups }
