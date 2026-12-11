#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Registry,
    [Parameter(Mandatory)][string]$Bindings,
    [Parameter(Mandatory)][string]$Group,
    [Parameter(Mandatory)][string]$Report,
    [Parameter(Mandatory)][string]$Stderr,
    [Parameter(Mandatory)][int]$NativeExit,
    [string]$Receipt
)
. (Join-Path $PSScriptRoot 'Common.ps1')
$package=Assert-AuditPackage
$taskRoot=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Bindings))
. (Join-Path $PSScriptRoot 'report/Report-Functions.ps1')
. (Join-Path $PSScriptRoot 'report/Ecdsa-ReportFunctions.ps1')
. (Join-Path $PSScriptRoot 'report/Raw-Observation.ps1')
$registryValue=Json $Registry;$collectionInputs=Json $Bindings
$spec=@($registryValue.groups|Where-Object group -CEQ $Group)
Require ($spec.Count -eq 1) 'Missing or duplicate declared group.'
if($Group.StartsWith('creation-',[StringComparison]::Ordinal)){$spec[0]|Add-Member -NotePropertyName wireValidator -NotePropertyValue (Join-Path $PSScriptRoot 'report/Wire-Checks.ps1') -Force}
$result=Json $Report
ValidateReport $spec[0] $result $NativeExit ([IO.File]::ReadAllText($Stderr))
$receiptValue=@{schema='local-verification-report-admission-v1';reportAccepted=$true;group=$Group;registry=(Get-AuditRecord $Registry);bindings=(Get-AuditRecord $Bindings);report=(Get-AuditRecord $Report);stderr=(Get-AuditRecord $Stderr);nativeExit=$NativeExit;reportedAllPassed=(Field $result 'allPassed');rawConformance=if($Group -ceq 'raw150'){'FAIL_RETAINED_14'}else{'NOT_A_RAW_CONFORMANCE_CLAIM'};packageSha256=$package;JVMExecuted=$false;releaseQualified=$false}
if(![string]::IsNullOrWhiteSpace($Receipt)){Save-AuditJson $Receipt $receiptValue}
$receiptValue|ConvertTo-Json -Depth 8
