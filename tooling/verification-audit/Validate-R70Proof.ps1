#requires -Version 7.6
param([string]$Proof,[string]$ExpectedProofSha256,[string]$DeclarationReceipt,[string]$ArtifactManifest)
. (Join-Path $PSScriptRoot 'Common.ps1')
if(![string]::IsNullOrWhiteSpace($DeclarationReceipt)){
    $receipt=Read-AuditJson $DeclarationReceipt
    Require-Audit ($receipt.schema -ceq 'local-generated-r70-declaration-v1' -and $receipt.templateMustBeExcluded -and $receipt.packageSha256 -ceq (Assert-AuditPackage)) 'Current generated declaration receipt required.'
    if(![string]::IsNullOrWhiteSpace($Proof)){Require-Audit ([IO.Path]::GetFullPath($Proof) -ceq [IO.Path]::GetFullPath($receipt.proof.path)) 'Declaration/proof paths differ.'}
    if(![string]::IsNullOrWhiteSpace($ExpectedProofSha256)){Require-Audit ($ExpectedProofSha256 -ceq $receipt.proof.sha256) 'Declaration/proof hashes differ.'}
    $Proof=$receipt.proof.path;$ExpectedProofSha256=$receipt.proof.sha256
}
Require-Audit (![string]::IsNullOrWhiteSpace($Proof)) 'Proof or declaration receipt required.'
$value=Assert-LiveR70Proof $Proof $ExpectedProofSha256 $ArtifactManifest
if(![string]::IsNullOrWhiteSpace($DeclarationReceipt)){
    Assert-AuditRecord $receipt.source
    Require-Audit ([IO.File]::ReadAllText($receipt.source.path) -ceq (Get-R70DeclarationText $value (Get-ToolHash $Proof))) 'Generated declaration differs from the exact local proof/template.'
    foreach($part in @('Source','AndroidClasses','HostClasses','Dependencies')){Require-Audit ($receipt.fingerprints[$part] -ceq $value.fingerprints[$part]) 'Declaration receipt fingerprint differs.'}
}
@{schema='local-r70-live-proof-admission-v1';passed=$true;proof=(Get-AuditRecord $Proof);declarationReceipt=if(![string]::IsNullOrWhiteSpace($DeclarationReceipt)){Get-AuditRecord $DeclarationReceipt}else{$null};packageSha256=(Assert-AuditPackage);liveInputsVerified=$true;JVMExecuted=$false;native70='SEPARATE_GATE';releaseQualified=$false}|ConvertTo-Json -Depth 8
