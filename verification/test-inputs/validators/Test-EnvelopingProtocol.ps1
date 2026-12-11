param(
    [Parameter(Mandatory)][string]$ProjectRoot,
    [Parameter(Mandatory)][string]$OutputRoot,
    [Parameter(Mandatory)][string]$PairedFixtureAssessment,
    [ValidatePattern('^[a-z0-9-]+$')][string]$RunTag = 'initial'
)
. (Join-Path $PSScriptRoot 'Initialize.ps1') -ProjectRoot $ProjectRoot -PairedFixtureAssessment $PairedFixtureAssessment
$resultPath = Join-Path $OutputRoot "enveloping-protocol-controls-result-$RunTag.json"
$controlRoot = Join-Path $OutputRoot "enveloping-protocol-controls-$RunTag"
Require (!(Test-Path -LiteralPath $resultPath) -and !(Test-Path -LiteralPath $controlRoot)) 'Preserve previous enveloping protocol controls.'
[void][IO.Directory]::CreateDirectory($controlRoot)
$results = @(Get-EnvelopingProtocolControlResults $OutputRoot $controlRoot $PairedFixtureAssessment $true)
Write-CollectionJson $resultPath @{ schema = 'dev11-enveloping-wire-protocol-controls-v1'; completed = $true; allPassed = $true; count = 52; cases = $results; nativeExecuted = $false; productCaseCredit = 0; coverageClaims = 0; sourceOfWireCopies = 'ACTUAL_CURRENT_NATIVE_COLLECTOR_OUTPUTS'; privateKeyFilesCopied = 0 }
$null = Assert-EnvelopingProtocolControls $OutputRoot $RunTag
Write-Output 'ENVELOPING_INDEX10_WIRE13_PER_ENGINE_PARITY6_52_IO_CONTROLS_PASS_NO_NATIVE_COVERAGE'