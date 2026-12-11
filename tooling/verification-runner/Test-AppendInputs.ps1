param([Parameter(Mandatory)][string]$Inputs,[Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedInputSha256,[Parameter(Mandatory)][string]$OutputRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$runnerInputPath=[IO.Path]::GetFullPath($Inputs);$expectedRunnerInputHash=$ExpectedInputSha256
if((Get-FileHash -LiteralPath $runnerInputPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedInputSha256){throw 'APPEND_INPUT_MANIFEST_PIN'}
$runnerInputs=Get-Content -LiteralPath $runnerInputPath -Raw|ConvertFrom-Json
. (Join-Path $PSScriptRoot 'Bootstrap.ps1');Assert-BootstrapFiles
. (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $runnerInputs.repositoryRoot -ReferenceAuditReport $runnerInputs.currentR70Report.path -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
. (Join-Path $PSScriptRoot 'Checks.ps1')
Initialize-RunnerCoverageRegistry $runnerInputs $verificationRegistry
. (Join-Path $PSScriptRoot 'Primary.ps1');Assert-RunnerInputs
. (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-build/Read-InputControls.ps1')
. (Join-Path $PSScriptRoot 'Append-Inputs.ps1')
Require (!(Test-Path -LiteralPath $OutputRoot)) 'Preserve append input controls.'
$manifest=Json (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/multisignature/source-manifest.json')
$cases=@(Get-AppendInputControlCases $runnerInputs $manifest)
[void][IO.Directory]::CreateDirectory($OutputRoot)
$record=@{schema='append-supplemental-input-controls-v1';passed=$true;count=8;cases=$cases;inputs=(Get-InputControlRecord $runnerInputPath);implementation=(Get-InputControlRecord (Join-Path $PSScriptRoot 'Append-Inputs.ps1'));nativeProcessesStarted=0;productCaseCredit=0;coverageCredit=0}
$path=Join-Path $OutputRoot 'result.json'
[IO.File]::WriteAllText($path,($record|ConvertTo-Json -Depth 20)+"`n",[Text.UTF8Encoding]::new($false))
$null=Read-AppendInputControls $path (Hash $path) $runnerInputPath $ExpectedInputSha256
Write-Output 'APPEND_INPUT8_IO_PASS_NO_NATIVE_OR_COVERAGE'
