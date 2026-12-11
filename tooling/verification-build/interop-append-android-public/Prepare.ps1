#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$CoreToolsRoot,[Parameter(Mandatory)][string]$ProjectRoot,
    [Parameter(Mandatory)][string]$RuntimeManifest,[Parameter(Mandatory)][string]$ExpectedRuntimeManifestSha256,
    [Parameter(Mandatory)][string]$CellAssessment,[Parameter(Mandatory)][string]$ExpectedCellAssessmentSha256,
    [Parameter(Mandatory)][string]$CellReader,[Parameter(Mandatory)][string]$ExpectedCellReaderSha256,
    [Parameter(Mandatory)][string]$PreparedInputs,[Parameter(Mandatory)][string]$ExpectedPreparedInputsSha256,
    [Parameter(Mandatory)][string]$CommonFiveControls,[Parameter(Mandatory)][string]$ExpectedCommonFiveSha256,
    [Parameter(Mandatory)][string]$PublicFixtureDeclaration,[Parameter(Mandatory)][string]$ExpectedPublicFixtureDeclarationSha256,
    [Parameter(Mandatory)][string]$GoldenRoot,[Parameter(Mandatory)][string]$GoldenManifest,[Parameter(Mandatory)][string]$ExpectedGoldenManifestSha256,
    [Parameter(Mandatory)][string]$OutputBase,[Parameter(Mandatory)][string]$OutputDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$WarningPreference='Stop'
$script:AppendOutputBase=[IO.Path]::GetFullPath($OutputBase)
$script:ArBindings=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($name in @('Core.ps1','Runtime.ps1','Captures.ps1','Host.ps1','Wire.ps1','Diagnostics.ps1')){. (Join-Path $CoreToolsRoot $name)}
. (Join-Path $PSScriptRoot 'Functions.ps1')
$packages=Aa-Initialize $CoreToolsRoot $OutputBase
$runtime=Ar-PublicRuntime $ProjectRoot $RuntimeManifest $ExpectedRuntimeManifestSha256
$source=Aa-BindCell $CellAssessment $ExpectedCellAssessmentSha256 $CellReader $ExpectedCellReaderSha256 $PreparedInputs $ExpectedPreparedInputsSha256 $CommonFiveControls $ExpectedCommonFiveSha256 $ProjectRoot
$public=Ar-PublicDeclaration $PublicFixtureDeclaration $ExpectedPublicFixtureDeclarationSha256
$goldens=Ar-Goldens $GoldenRoot $GoldenManifest $ExpectedGoldenManifestSha256
$producerInputs=Ar-Json $source.preparedInputs.path;$declared=@($producerInputs.assets|Where-Object asset -CEQ 'public-fixture-declaration.tsv')
Ar-Assert ($declared.Count -eq 1 -and $declared[0].sha256 -ceq $public.record.sha256 -and $declared[0].bytes -eq $public.record.bytes) 'AA_ACTUAL_DECLARATION_ASSET'
$matrixRecord=Ar-Record (Join-Path $CoreToolsRoot 'matrix.json');$matrix=Ar-Json $matrixRecord.path
$datasets=@()
foreach($mode in @('PORTABLE17','ANDROID_KEYSTORE1')){
    $kind=if($mode -ceq 'PORTABLE17'){'portable'}else{'opaque'};$root=Join-Path $source.value.captureRoot $kind
    $inputs=@(Ar-CaptureInputs $root @($matrix.captures|Where-Object mode -CEQ $mode) $goldens $public)
    $selection=Aa-CaptureSource $source $mode $inputs
    $value=@{schema='kxs-independent-public-append-android-dataset-v1';status='PREPARED_NOT_EXECUTED';projectRoot=[IO.Path]::GetFullPath($ProjectRoot);mode=$mode;runtime=$runtime.record;coreReaderPackage=$packages.core;adapterPackage=$packages.adapter;cellAssessment=$source.record;cellReader=$source.reader;preparedInputs=$source.preparedInputs;commonFiveControls=$source.commonFiveControls;captureRoot=$selection.captureRoot;publicDeclaration=$public.record;goldenRoot=[IO.Path]::GetFullPath($GoldenRoot);goldenManifest=$goldens.record;matrix=$matrixRecord;preparationBindings=@($script:ArBindings.Values|Sort-Object path)}
    $datasets+=@{kind=$kind;value=$value}
}
foreach($item in $datasets){$null=Ar-ProtectedOutput $OutputDirectory $ProjectRoot $runtime $item.value.captureRoot $GoldenRoot}
$own=[IO.Path]::GetFullPath($PSScriptRoot).TrimEnd([IO.Path]::DirectorySeparatorChar)
Ar-Assert (!(Ar-SamePath $OutputDirectory $own) -and ![IO.Path]::GetFullPath($OutputDirectory).StartsWith($own+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'AA_PROTECTED_ADAPTER_SOURCE'
$output=Ar-NewDirectory $OutputDirectory
foreach($item in $datasets){Ar-Save (Join-Path $output ($item.kind+'-dataset.json')) $item.value}
Ar-Save (Join-Path $output 'result.json') @{schema='kxs-independent-public-append-android-preparation-v1';passed=$true;cell=$source.value.cell;actualAndroidCell=$source.record;actualCellReader=$source.reader;actualCommonParent=$source.commonParent;actualTransportControls=$source.transport;actualCommonFive=$source.commonFiveControls;currentOracleRuntime=$runtime.record;coreReaderPackage=$packages.core;adapterPackage=$packages.adapter;portableDataset=(Ar-Record (Join-Path $output 'portable-dataset.json'));opaqueDataset=(Ar-Record (Join-Path $output 'opaque-dataset.json'));portableCaptures=17;opaqueCaptures=1;publicFiles=72;newNativeProcesses=0;oracleBehaviorAssessed=$false;releaseQualified=$false}
Ar-Record (Join-Path $output 'result.json')|ConvertTo-Json -Compress
