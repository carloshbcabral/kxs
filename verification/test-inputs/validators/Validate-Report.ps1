param(
    [Parameter(Mandatory)][string]$ProjectRoot,
    [Parameter(Mandatory)][string]$Group,
    [Parameter(Mandatory)][ValidateSet('INTELLIJ', 'JACOCO')][string]$Engine,
    [Parameter(Mandatory)][string]$Report,
    [Parameter(Mandatory)][string]$Stderr,
    [Parameter(Mandatory)][int]$NativeExit,
    [string]$ReferenceAuditReport,
    [string]$PairedFixtureAssessment,
    [string]$CaptureIndexDirectory
)
. (Join-Path $PSScriptRoot 'Initialize.ps1') -ProjectRoot $ProjectRoot -ReferenceAuditReport $ReferenceAuditReport -PairedFixtureAssessment $PairedFixtureAssessment
$specifications = @($verificationRegistry.groups | Where-Object group -CEQ $Group)
Require ($specifications.Count -eq 1) 'Missing or duplicate registry group.'
Require (Test-Path -LiteralPath $Report -PathType Leaf) 'Native report is missing.'
Require (Test-Path -LiteralPath $Stderr -PathType Leaf) 'Native stderr is missing.'
Require ((Get-Item -LiteralPath $Report).Length -gt 0) 'Native report is empty.'
$value = Json $Report
$diagnostics = [IO.File]::ReadAllText($Stderr)
ValidateReport $specifications[0] $value $NativeExit $diagnostics
if ($CaptureIndexDirectory) {
    Require ($Group -ceq 'ecdsa-engine167') 'Capture indexing requires the engine group.'
    Require ($PairedFixtureAssessment -ne '') 'The current generated fixture assessment is missing.'
    [void][IO.Directory]::CreateDirectory($CaptureIndexDirectory)
    $captureIndex = Join-Path $CaptureIndexDirectory 'paired-engine-captures.json'
    Require (!(Test-Path -LiteralPath $captureIndex)) 'Preserve the existing capture index.'
    Write-EngineCaptureIndex $Engine $Report $CaptureIndexDirectory
}
Write-Output ('VERIFICATION_REPORT_VALIDATED ' + $Engine + ' ' + $Group + ' INPUTS_ONLY_NO_NATIVE_EXECUTION')
