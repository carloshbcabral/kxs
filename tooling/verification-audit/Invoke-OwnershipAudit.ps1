#requires -Version 7.6
param([Parameter(Mandatory)][string]$Bindings,[Parameter(Mandatory)][string]$Identity,[string]$Receipt)
. (Join-Path $PSScriptRoot 'Common.ps1')
$package=Assert-AuditPackage
. (Join-Path $PSScriptRoot 'report/Report-Functions.ps1')
. (Join-Path $PSScriptRoot 'report/Patch-Ownership.ps1')
$collectionInputs=Json $Bindings
Assert-CurrentPatchOwnership (Properties $Identity)
$value=@{schema='local-patch-ownership-admission-v1';passed=$true;bindings=(Get-AuditRecord $Bindings);identity=(Get-AuditRecord $Identity);ownershipMap=$collectionInputs.patchOwnership.map;source=$collectionInputs.patchOwnership.source;packageSha256=$package;nativeCountersModified=$false;JVMExecuted=$false;coveragePassed='NOT_ASSESSED'}
if(![string]::IsNullOrWhiteSpace($Receipt)){Save-AuditJson $Receipt $value}
$value|ConvertTo-Json -Depth 8
