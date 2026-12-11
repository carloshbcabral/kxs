#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$CoreToolsRoot,[Parameter(Mandatory)][string]$ProjectRoot,
    [Parameter(Mandatory)][string]$RuntimeManifest,[Parameter(Mandatory)][string]$ExpectedRuntimeManifestSha256,
    [Parameter(Mandatory)][string]$RunnerInputs,[Parameter(Mandatory)][string]$ExpectedRunnerInputsSha256,
    [Parameter(Mandatory)][string]$CollectionRoot,[Parameter(Mandatory)][string]$CollectionAssessment,[Parameter(Mandatory)][string]$ExpectedCollectionAssessmentSha256,
    [Parameter(Mandatory)][string]$GoldenRoot,[Parameter(Mandatory)][string]$GoldenManifest,[Parameter(Mandatory)][string]$ExpectedGoldenManifestSha256,
    [Parameter(Mandatory)][string]$OutputBase,[Parameter(Mandatory)][string]$OutputDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$WarningPreference='Stop'
$script:AppendOutputBase=[IO.Path]::GetFullPath($OutputBase)
$script:ArBindings=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($name in @('Core.ps1','Runtime.ps1','Captures.ps1','Host.ps1','Wire.ps1','Diagnostics.ps1')){. (Join-Path $CoreToolsRoot $name)}
. (Join-Path $PSScriptRoot 'Functions.ps1')
$packages=Apf-Initialize $CoreToolsRoot
$runtime=Ar-PublicRuntime $ProjectRoot $RuntimeManifest $ExpectedRuntimeManifestSha256
Ar-Assert (Test-Path -LiteralPath $CollectionAssessment -PathType Leaf) 'AF_ACTUAL_PARENT_FILE_REQUIRED'
$inputRecord=Ar-Record $RunnerInputs;Ar-Assert ($inputRecord.sha256 -ceq $ExpectedRunnerInputsSha256) 'AF_INPUT_PIN';$inputs=Ar-Json $RunnerInputs
$assessmentRecord=Ar-Record $CollectionAssessment;Ar-Assert ($assessmentRecord.sha256 -ceq $ExpectedCollectionAssessmentSha256) 'AF_ASSESSMENT_PIN';$assessment=Ar-Json $CollectionAssessment
Ar-Assert (Ar-SamePath $inputs.repositoryRoot $ProjectRoot) 'AF_ACTUAL_REPOSITORY_ROOT'
Apf-Header $assessment $inputs $inputRecord.path $inputRecord.sha256 $CollectionRoot $assessmentRecord.path
$collectionReader=Ar-Record (Join-Path $ProjectRoot 'tooling/verification-build/Interop-CollectionAdmission.ps1')
$null=Ar-ProtectedOutput $OutputDirectory $ProjectRoot $runtime $CollectionRoot $GoldenRoot
$own=[IO.Path]::GetFullPath($PSScriptRoot).TrimEnd([IO.Path]::DirectorySeparatorChar)
Ar-Assert (!(Ar-SamePath $OutputDirectory $own) -and ![IO.Path]::GetFullPath($OutputDirectory).StartsWith($own+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'AF_PRESERVE_ADAPTER_SOURCE'
$output=Ar-NewDirectory $OutputDirectory
$normal=& {param($BridgePath,$AssessmentPath,$InputPath);. $BridgePath;Get-InteropOwnedCollectionRecords $AssessmentPath $InputPath} $collectionReader.path $assessmentRecord.path $inputRecord.path
Ar-Assert ($normal.fullCollectionRevalidated -is [bool] -and $normal.fullCollectionRevalidated -and $normal.archivedSourcesUsed -is [bool] -and !$normal.archivedSourcesUsed -and $normal.parentNativeExit -eq 0 -and $normal.nativeProcessesStarted -eq 0) 'AF_ACTUAL_OWNED_PARENT_READBACK'
foreach($record in $normal.records){$null=Ar-Bound @{path=$record.path;bytes=$record.bytes;sha256=$record.sha256} 268435456 $true}
$contexts=Apf-AppendContexts $ProjectRoot $inputRecord.path $assessmentRecord.path $CollectionRoot
$goldens=Ar-Goldens $GoldenRoot $GoldenManifest $ExpectedGoldenManifestSha256
$matrixRecord=Ar-Record (Join-Path $CoreToolsRoot 'matrix.json');$matrix=Ar-Json $matrixRecord.path
$items=@(foreach($context in $contexts.contexts){
    $public=Ar-PublicDeclaration $context.publicDeclaration.path $context.publicDeclaration.sha256
    $captureInputs=@(Ar-CaptureInputs $context.captureRoot @($matrix.captures|Where-Object mode -CEQ 'PORTABLE17') $goldens $public)
    foreach($capture in $captureInputs){foreach($file in $capture.files.Values){$matches=@($context.files|Where-Object {Ar-SamePath $_.path $file.path});Ar-Assert ($matches.Count -eq 1 -and $matches[0].sha256 -ceq $file.sha256 -and $matches[0].bytes -eq $file.bytes) 'AF_CAPTURE_NOT_PARENT_ADMITTED'}}
    $null=Ar-ProtectedOutput $OutputDirectory $ProjectRoot $runtime $context.captureRoot $GoldenRoot
    @{context=$context;public=$public;captureInputs=$captureInputs}
})
$collection=[IO.Path]::GetFullPath($CollectionRoot).TrimEnd([IO.Path]::DirectorySeparatorChar)
Ar-Assert (!([IO.Path]::GetFullPath($OutputDirectory).StartsWith($collection+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase))) 'AF_PRESERVE_COLLECTION_TREE'
$own=[IO.Path]::GetFullPath($PSScriptRoot).TrimEnd([IO.Path]::DirectorySeparatorChar)
Ar-Assert (!(Ar-SamePath $OutputDirectory $own) -and ![IO.Path]::GetFullPath($OutputDirectory).StartsWith($own+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'AF_PRESERVE_ADAPTER_SOURCE'
$source=@{schema='kxs-independent-public-append-full-source-v1';passed=$true;status='ACTUAL_NORMAL_PARENT_AND_APPEND_REPORTS_REVALIDATED';collection=$assessmentRecord;collectionRoot=$collection;runnerInputs=$inputRecord;collectionReader=$collectionReader;sourceFunction=(Ar-Record (Join-Path $PSScriptRoot 'Functions.ps1'));registry=$contexts.registry;parentPid=$normal.parentPid;fullParentValidations=1;contexts=$contexts.contexts;parity=$contexts.parity;bindings=@($script:ArBindings.Values|Sort-Object path);newNativeProcesses=0;collectorReplayed=$false;signaturesRecreated=$false;releaseQualified=$false}
$sourcePath=Join-Path $output 'source.json';Ar-Save $sourcePath $source;$sourceRecord=Ar-Record $sourcePath
$datasets=@(foreach($item in $items){
    $value=@{schema='kxs-independent-public-append-full-dataset-v1';status='PREPARED_NOT_EXECUTED';projectRoot=[IO.Path]::GetFullPath($ProjectRoot);engine=$item.context.engine;mode='PORTABLE17';runtime=$runtime.record;coreReaderPackage=$packages.core;adapterPackage=$packages.adapter;sourceProof=$sourceRecord;captureRoot=$item.context.captureRoot;publicDeclaration=$item.public.record;goldenRoot=[IO.Path]::GetFullPath($GoldenRoot);goldenManifest=$goldens.record;matrix=$matrixRecord;preparationBindings=@($script:ArBindings.Values|Sort-Object path)}
    $path=Join-Path $output ($item.context.engine.ToLowerInvariant()+'-dataset.json');Ar-Save $path $value;Ar-Record $path
})
Ar-Save (Join-Path $output 'result.json') @{schema='kxs-independent-public-append-full-preparation-v1';passed=$true;actualCollection=$assessmentRecord;actualParentPid=$normal.parentPid;source=$sourceRecord;currentRuntime=$runtime.record;coreReaderPackage=$packages.core;adapterPackage=$packages.adapter;datasets=$datasets;datasetCount=2;documents=34;signatures=68;references=132;requiredOracleRows=408;requiredCryptographicBooleans=1608;requiredPreservationFacts=408;requiredExpectedNegativeWarnings=894;fullParentValidations=1;newNativeProcesses=0;oracleBehaviorAssessed=$false;releaseQualified=$false}
Ar-Record (Join-Path $output 'result.json')|ConvertTo-Json -Compress
