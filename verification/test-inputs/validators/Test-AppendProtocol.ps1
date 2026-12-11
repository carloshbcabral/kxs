param([Parameter(Mandatory)][string]$ProjectRoot,[Parameter(Mandatory)][string]$OutputRoot,[Parameter(Mandatory)][string]$PairedFixtureAssessment,[ValidatePattern('^[a-z0-9-]+$')][string]$RunTag='initial')
. (Join-Path $PSScriptRoot 'Initialize.ps1') -ProjectRoot $ProjectRoot -PairedFixtureAssessment $PairedFixtureAssessment
$resultPath=Join-Path $OutputRoot "append-protocol-controls-result-$RunTag.json"
$controlRoot=Join-Path $OutputRoot "append-protocol-controls-$RunTag"
Require (!(Test-Path -LiteralPath $resultPath) -and !(Test-Path -LiteralPath $controlRoot)) 'Preserve append protocol controls.'
[void][IO.Directory]::CreateDirectory($controlRoot)
$rows=@(Get-AppendProtocolControlResults $OutputRoot $controlRoot $PairedFixtureAssessment $true)
Write-CollectionJson $resultPath @{schema='append-protocol-controls-v1';completed=$true;allPassed=$true;count=54;cases=$rows;nativeExecuted=$false;productCaseCredit=0;coverageClaims=0;sourceOfWireCopies='ACTUAL_CURRENT_NATIVE_COLLECTOR_OUTPUTS';privateKeyFilesCopied=0}
$null=Assert-AppendProtocolControls $OutputRoot $RunTag
Write-Output 'APPEND_PROTOCOL54_IO_PASS_NO_NATIVE_OR_COVERAGE'
