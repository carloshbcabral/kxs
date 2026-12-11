param(
    [Parameter(Mandatory)][string]$ProjectRoot,
    [Parameter(Mandatory)][string]$OutputRoot,
    [Parameter(Mandatory)][string]$PairedFixtureAssessment,
    [ValidatePattern('^[a-z0-9-]+$')][string]$RunTag='initial'
)
. (Join-Path $PSScriptRoot 'Initialize.ps1') -ProjectRoot $ProjectRoot -PairedFixtureAssessment $PairedFixtureAssessment
$resultPath=Join-Path $OutputRoot "multireference-protocol-controls-result-$RunTag.json"
$controlRoot=Join-Path $OutputRoot "multireference-protocol-controls-$RunTag"
Require (!(Test-Path -LiteralPath $resultPath) -and !(Test-Path -LiteralPath $controlRoot)) 'Preserve multi-reference protocol controls.'
[void][IO.Directory]::CreateDirectory($controlRoot)
$rows=@(Get-MultiReferenceProtocolControlResults $OutputRoot $controlRoot $PairedFixtureAssessment $true)
Write-CollectionJson $resultPath @{schema='dev13-multireference-protocol-controls-v1';completed=$true;allPassed=$true;count=50;cases=$rows;nativeExecuted=$false;productCaseCredit=0;coverageClaims=0;sourceOfWireCopies='ACTUAL_CURRENT_NATIVE_COLLECTOR_OUTPUTS';privateKeyFilesCopied=0}
$null=Assert-MultiReferenceProtocolControls $OutputRoot $RunTag
Write-Output 'MULTIREFERENCE_PROTOCOL24_PER_ENGINE_PARITY2_50_IO_CONTROLS_PASS_NO_NATIVE_COVERAGE'
