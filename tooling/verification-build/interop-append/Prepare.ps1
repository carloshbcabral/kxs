#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$ProjectRoot,
    [Parameter(Mandatory)][string]$RuntimeManifest,[Parameter(Mandatory)][string]$ExpectedRuntimeManifestSha256,
    [Parameter(Mandatory)][string]$HostAssessment,[Parameter(Mandatory)][string]$ExpectedHostAssessmentSha256,
    [Parameter(Mandatory)][string]$CaptureRoot,
    [Parameter(Mandatory)][string]$PublicFixtureDeclaration,[Parameter(Mandatory)][string]$ExpectedPublicFixtureDeclarationSha256,
    [Parameter(Mandatory)][string]$GoldenRoot,[Parameter(Mandatory)][string]$GoldenManifest,[Parameter(Mandatory)][string]$ExpectedGoldenManifestSha256,
    [Parameter(Mandatory)][string]$SharedMatrix,[Parameter(Mandatory)][string]$ExpectedSharedMatrixSha256,
    [Parameter(Mandatory)][string]$OutputBase,[Parameter(Mandatory)][string]$OutputDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$WarningPreference='Stop'
$script:AppendOutputBase=[IO.Path]::GetFullPath($OutputBase)
$script:ArBindings=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($name in @('Core.ps1','Runtime.ps1','Captures.ps1','Host.ps1')){. (Join-Path $PSScriptRoot $name)}
$package=Ar-PublicPackage
$runtime=Ar-PublicRuntime $ProjectRoot $RuntimeManifest $ExpectedRuntimeManifestSha256
$public=Ar-PublicDeclaration $PublicFixtureDeclaration $ExpectedPublicFixtureDeclarationSha256
$goldens=Ar-Goldens $GoldenRoot $GoldenManifest $ExpectedGoldenManifestSha256
$matrixRecord=Ar-Record (Join-Path $PSScriptRoot 'matrix.json');$matrix=Ar-Json $matrixRecord.path
Ar-Assert ($matrix.schema -ceq 'kxs-independent-append-oracle-matrix-v1') 'APPEND_PREPARE_MATRIX'
$root=[IO.Path]::GetFullPath($CaptureRoot)
$inputs=@(Ar-CaptureInputs $root @($matrix.captures|Where-Object mode -CEQ 'PORTABLE17') $goldens $public)
$source=Ar-ActualHostSource $HostAssessment $ExpectedHostAssessmentSha256 $root $inputs $SharedMatrix $ExpectedSharedMatrixSha256
$outputProtection=Ar-ProtectedOutput $OutputDirectory $ProjectRoot $runtime $root $GoldenRoot
$output=Ar-NewDirectory $OutputDirectory
$dataset=@{schema='kxs-independent-append-dataset-v1';status='PREPARED_NOT_EXECUTED';projectRoot=[IO.Path]::GetFullPath($ProjectRoot);mode='PORTABLE17';runtime=$runtime.record;readerPackage=$package;hostAssessment=$source.assessment;captureRoot=$root;publicDeclaration=$public.record;goldenRoot=[IO.Path]::GetFullPath($GoldenRoot);goldenManifest=$goldens.record;sharedMatrix=$source.publicMatrix;matrix=$matrixRecord;preparationBindings=@($script:ArBindings.Values|Sort-Object path)}
Ar-Save (Join-Path $output 'dataset.json') $dataset
Ar-Save (Join-Path $output 'result.json') @{schema='kxs-independent-append-preparation-v1';passed=$true;dataset=(Ar-Record (Join-Path $output 'dataset.json'));actualProducer=$source.assessment;matrixProjection=$source.projection;currentOracleRuntime=$runtime.record;sourceFiles=17;classResources=57;dependencies=2;captures=17;nativeProcessesStarted=0;oracleBehaviorAssessed=$false;productReleaseQualified=$false}
Ar-Record (Join-Path $output 'result.json')|ConvertTo-Json -Compress
