#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Proof,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedProofSha256,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$ArtifactManifest
)
. (Join-Path $PSScriptRoot 'Common.ps1')
$package=Assert-AuditPackage
$value=Assert-LiveR70Proof $Proof $ExpectedProofSha256 $ArtifactManifest
foreach($name in @('Source','AndroidClasses','HostClasses','Dependencies')){Require-Audit ($value.fingerprints[$name] -cmatch '^[a-f0-9]{64}$') 'Missing exact local fingerprint.'}
$output=[IO.Path]::GetFullPath($OutputDirectory)
Require-Audit ($output.StartsWith([IO.Path]::GetFullPath((Join-Path $script:AuditProject 'build/')),[StringComparison]::OrdinalIgnoreCase)) 'Generate declarations only under local build/.'
$path=Join-Path $output 'kotlinxmlsigner/verification/XmlReferenceProbeAudit.kt'
Require-Audit (!(Test-Path -LiteralPath $path)) 'Preserve the prior generated declaration.'
$source=Get-R70DeclarationText $value $ExpectedProofSha256
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))|Out-Null
[IO.File]::WriteAllText($path,$source,[Text.UTF8Encoding]::new($false))
Save-AuditJson (Join-Path $output 'declaration-receipt.json') @{schema='local-generated-r70-declaration-v1';source=(Get-AuditRecord $path);proof=(Get-AuditRecord $Proof);packageSha256=$package;fingerprints=$value.fingerprints;templateMustBeExcluded=$true;compiled='PENDING';native70='PENDING';releaseQualified=$false}
@{source=$path;sha256=(Get-ToolHash $path);compileOnlyReplacementClasses=3;nativeR70='PENDING'}|ConvertTo-Json
