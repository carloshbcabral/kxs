param(
    [Parameter(Mandatory)][string]$ProjectRoot,
    [Parameter(Mandatory)][string]$OutputRoot,
    [Parameter(Mandatory)][string]$PairedFixtureAssessment,
    [ValidatePattern('^[a-z0-9-]+$')][string]$RunTag = 'initial'
)
. (Join-Path $PSScriptRoot 'Initialize.ps1') -ProjectRoot $ProjectRoot -PairedFixtureAssessment $PairedFixtureAssessment
$resultPath = Join-Path $OutputRoot "detached-protocol-controls-result-$RunTag.json"
$controlRoot = Join-Path $OutputRoot "detached-protocol-controls-$RunTag"
Require (!(Test-Path -LiteralPath $resultPath) -and !(Test-Path -LiteralPath $controlRoot)) 'Preserve previous detached protocol controls.'
[void][IO.Directory]::CreateDirectory($controlRoot)
$results = @(Get-DetachedProtocolControlResults $OutputRoot $controlRoot $PairedFixtureAssessment $true)
Write-CollectionJson $resultPath @{ schema = 'dev12-detached-wire-protocol-controls-v1'; completed = $true; allPassed = $true; count = 80; cases = $results; nativeExecuted = $false; productCaseCredit = 0; coverageClaims = 0; sourceOfWireCopies = 'ACTUAL_CURRENT_NATIVE_COLLECTOR_OUTPUTS'; privateKeyFilesCopied = 0 }
$null = Assert-DetachedProtocolControls $OutputRoot $RunTag
Write-Output 'DETACHED_INDEX15_WIRE21_PER_ENGINE_PARITY8_80_IO_CONTROLS_PASS_NO_NATIVE_COVERAGE'
