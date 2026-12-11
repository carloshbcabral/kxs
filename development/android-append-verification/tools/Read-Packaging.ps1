param(
    [Parameter(Mandatory)][string]$Preparation,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPreparationSha256,
    [Parameter(Mandatory)][string]$BuildReceipt,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedBuildSha256,
    [Parameter(Mandatory)][string]$LintReceipt,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedLintSha256,
    [Parameter(Mandatory)][string]$PrimaryReceipt,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPrimarySha256,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. "$PSScriptRoot/Common.ps1"
$preparationRecord=Get-AppendRecord $Preparation;$preparationData=Read-AppendJson $Preparation
$buildRecord=Get-AppendRecord $BuildReceipt;$build=Read-AppendJson $BuildReceipt
if($preparationRecord.sha256 -cne $ExpectedPreparationSha256 -or $preparationData.schema -cne 'append-android-consumer-preparation-v1' -or $buildRecord.sha256 -cne $ExpectedBuildSha256 -or $build.schema -cne 'append-android-build-result-v1' -or $build.passed -isnot [bool] -or !$build.passed -or $build.preparation.sha256 -cne $preparationRecord.sha256){throw 'APPEND_PACKAGING_CURRENT_BUILD'}
$inputsRecord=Assert-AppendRecord $preparationData.inputs;$inputs=Read-AppendJson $inputsRecord.path
if($inputs.schema -cne 'append-android-consumer-inputs-v1' -or $inputs.profile -cne 'Append' -or $inputs.friendCoreAllowed -isnot [bool] -or $inputs.friendCoreAllowed -or $inputs.productionSourcesCompiledInConsumer -ne 0){throw 'APPEND_PACKAGING_PUBLIC_CONSUMER'}
foreach($row in @($preparationData.staticFiles)+@($inputs.producerSources)){$null=Assert-AppendRecord $row}
foreach($row in $inputs.assets){$null=Assert-AppendRecord $row}
foreach($mapping in $inputs.sourceOriginMap){$null=Assert-AppendRecord $mapping.origin;$null=Assert-AppendRecord $mapping.staged}
$nativeRecord=Assert-AppendRecord $build.native;$native=Read-AppendJson $nativeRecord.path
if($native.passed -isnot [bool] -or !$native.passed -or $native.exited -isnot [bool] -or !$native.exited -or $native.timedOut -isnot [bool] -or $native.timedOut -or $native.nativeExit -ne 0 -or @($native.warnings).Count -ne 0 -or $native.pid -le 0){throw 'APPEND_PACKAGING_NATIVE_PARENT'}
$parent=Split-Path -Parent $nativeRecord.path;$launchRecord=Get-AppendRecord "$parent/launch.json";$launch=Read-AppendJson $launchRecord.path
$expected=@('-NoLogo','-NoProfile','-File',"$PSScriptRoot/Build-Child.ps1",'-Project',$inputs.projectRoot,'-Stage','Build')
if($launch.pid -ne $native.pid -or @($launch.arguments).Count -ne $expected.Count){throw 'APPEND_PACKAGING_EXACT_BUILD_PARENT'}
for($index=0;$index -lt $expected.Count;$index++){if($index -cin @(3,5)){if(!(Test-AppendSamePath $launch.arguments[$index] $expected[$index])){throw 'APPEND_PACKAGING_BUILD_PATH'}}elseif($launch.arguments[$index] -cne $expected[$index]){throw 'APPEND_PACKAGING_BUILD_ARGUMENT'}}
$null=Assert-AppendRecord $launch.executable
foreach($stream in @('stdout','stderr')){if([IO.File]::ReadAllText("$parent/$stream.log") -cne $native[$stream]){throw 'APPEND_PACKAGING_PARENT_STREAM_BYTES'}}
$typedRecord=Assert-AppendRecord $build.typedInputs;$typed=Read-AppendJson $typedRecord.path
$runtimeRecord=Assert-AppendRecord $build.runtimeInputs;$runtime=Read-AppendJson $runtimeRecord.path
if($typed.schema -cne 'append-actual-aar-agp-compiler-inputs-v1' -or $typed.compileNoFriend -isnot [bool] -or !$typed.compileNoFriend -or $typed.incrementalCompilation -isnot [bool] -or $typed.incrementalCompilation -or @($typed.sources).Count -ne 25 -or (($typed.sources|Sort-Object)-join '|') -cne (($inputs.sources.path|Sort-Object)-join '|') -or $runtime.schema -cne 'append-actual-aar-android-runtime-inputs-v1'){throw 'APPEND_PACKAGING_ACTUAL_EXPORTS'}
$lintRecord=Get-AppendRecord $LintReceipt;$lint=Read-AppendJson $LintReceipt
$primaryRecord=Get-AppendRecord $PrimaryReceipt;$primary=Read-AppendJson $PrimaryReceipt
if($lintRecord.sha256 -cne $ExpectedLintSha256 -or $lint.schema -cne 'append-android-lint-result-v1' -or $lint.passed -isnot [bool] -or !$lint.passed -or $lint.preparation.sha256 -cne $preparationRecord.sha256 -or $lint.compile.sha256 -cne $buildRecord.sha256 -or $lint.tasks -ne 4 -or @($lint.reports).Count -ne 4){throw 'APPEND_PACKAGING_CURRENT_FOUR_LINT_GATES'}
foreach($report in $lint.reports){$null=Assert-AppendRecord $report}
$null=Assert-AppendRecord $lint.native
if($primaryRecord.sha256 -cne $ExpectedPrimarySha256 -or $primary.schema -cne 'append-android-primary-result-v1' -or $primary.passed -isnot [bool] -or !$primary.passed -or $primary.preparation.sha256 -cne $preparationRecord.sha256 -or $primary.compile.sha256 -cne $buildRecord.sha256 -or $primary.variants -ne 2){throw 'APPEND_PACKAGING_CURRENT_TWO_PRIMARY_GATES'}
$null=Assert-AppendRecord $primary.summary;$primarySummary=Read-AppendJson $primary.summary.path
if($primarySummary.schema -cne 'maintained-append-android-analysis-summary-v1' -or $primarySummary.passed -isnot [bool] -or !$primarySummary.passed -or $primarySummary.variants -ne 2 -or $primarySummary.sources -ne 25 -or @($primarySummary.receipts).Count -ne 2 -or $primarySummary.localAnalyzerExceptionStillRequired -isnot [bool] -or $primarySummary.localAnalyzerExceptionStillRequired){throw 'APPEND_PACKAGING_PRIMARY_SOURCE_PROFILE'}
foreach($record in $primarySummary.receipts){$null=Assert-AppendRecord $record;$analysis=Read-AppendJson $record.path;if($analysis.passed -isnot [bool] -or !$analysis.passed -or $analysis.ownFindings -ne 0 -or $analysis.resolutionDiagnostics -ne 0 -or @($analysis.warnings).Count -ne 0 -or $analysis.nativeExit -ne 0 -or $analysis.typedInputs.sha256 -cne $typedRecord.sha256){throw 'APPEND_PACKAGING_PRIMARY_FINDINGS'};$null=Assert-AppendRecord $analysis.nativeProcess}
$out=Assert-AppendFreshRoot $OutputDirectory
$variants=@(foreach($variant in @('debug','release')){
 $rows=@($runtime.variants[$variant]);$core=@($rows|Where-Object coordinate -CEQ $inputs.coordinate);$bridge=@($rows|Where-Object coordinate -CEQ 'project :bridge')
 if($core.Count -ne 1 -or $core[0].sha256 -cne $inputs.aarSha256 -or $bridge.Count -ne 1 -or @($rows.coordinate|Select-Object -Unique).Count -ne $rows.Count -or @($rows|Where-Object {$_.coordinate -cmatch '^(org[.]bouncycastle|com[.]madgag[.]spongycastle):'}).Count){throw 'APPEND_PACKAGING_ACTUAL_AAR_RUNTIME'}
 foreach($row in $rows){if((Get-AppendRecord $row.path).sha256 -cne $row.sha256){throw 'APPEND_PACKAGING_RUNTIME_BYTES'}}
 $metadataRecord=Get-AppendRecord "$($inputs.buildRoot)/app/outputs/apk/$variant/output-metadata.json";$metadata=Read-AppendJson $metadataRecord.path
 if($metadata.version -ne 3 -or $metadata.artifactType.type -cne 'APK' -or $metadata.applicationId -cne 'kotlinxmlsigner.ecengineconsumer' -or $metadata.variantName -cne $variant -or $metadata.minSdkVersionForDexing -ne 30 -or @($metadata.elements).Count -ne 1 -or $metadata.elements[0].type -cne 'SINGLE' -or @($metadata.elements[0].filters).Count -ne 0 -or $metadata.elements[0].versionName -cne $inputs.coordinate -or $metadata.elements[0].outputFile -cnotmatch '^[A-Za-z0-9_.-]+[.]apk$'){throw 'APPEND_PACKAGING_SINGLE_APK_OUTPUT'}
 $apk=Get-AppendRecord (Join-Path (Split-Path -Parent $metadataRecord.path) $metadata.elements[0].outputFile)
 $archive=[IO.Compression.ZipFile]::OpenRead($apk.path)
 try{
  $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach($entry in $archive.Entries){if(!$seen.Add($entry.FullName) -or $entry.FullName.Contains('\',[StringComparison]::Ordinal) -or $entry.FullName.Split('/') -ccontains '..'){throw 'APPEND_PACKAGING_DUPLICATE_OR_TRAVERSING_APK_ENTRY'}}
  $assetEntries=@($archive.Entries|Where-Object {$_.FullName.StartsWith('assets/',[StringComparison]::Ordinal) -and ![string]::IsNullOrEmpty($_.Name)})
  $expectedAssets=@($inputs.assets.asset)+@('runtime-binding.json')
  if($assetEntries.Count -ne $expectedAssets.Count -or (($assetEntries.FullName|Sort-Object)-join '|') -cne ((@($expectedAssets|ForEach-Object {'assets/'+$_})|Sort-Object)-join '|')){throw 'APPEND_PACKAGING_EXACT_BOUND_ASSETS'}
  foreach($entry in $assetEntries){$name=$entry.FullName.Substring(7);$bound=if($name -ceq 'runtime-binding.json'){$inputs.runtimeBinding}else{@($inputs.assets|Where-Object asset -CEQ $name)[0]};$stream=$entry.Open();try{$hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()}finally{$stream.Dispose()};if($hash -cne $bound.sha256 -or $entry.Length -ne $bound.bytes){throw 'APPEND_PACKAGING_BOUND_ASSET_BYTES'}}
  $dexEntries=@($archive.Entries|Where-Object {$_.FullName -cmatch '^classes(?:[2-9]|[1-9][0-9]+)?[.]dex$'}|Sort-Object FullName)
  if(!$dexEntries.Count -or @($dexEntries|Where-Object FullName -CEQ 'classes.dex').Count -ne 1){throw 'APPEND_PACKAGING_NONEMPTY_DEX'}
  $dex=@(foreach($entry in $dexEntries){$path=Join-Path "$out/$variant/dex" $entry.FullName;[void][IO.Directory]::CreateDirectory((Split-Path -Parent $path));$source=$entry.Open();$destination=[IO.File]::Open($path,[IO.FileMode]::CreateNew);try{$source.CopyTo($destination)}finally{$destination.Dispose();$source.Dispose()};$r=Get-AppendRecord $path;$r.name=$entry.FullName;$r})
 }finally{$archive.Dispose()}
 $compiler=$typed.variants[$variant]
 if($compiler.warningsAsErrors -isnot [bool] -or !$compiler.warningsAsErrors -or $compiler.jvmTarget -cne '17' -or (($compiler.freeCompilerArgs|Sort-Object)-join '|') -cne '-Xexplicit-api=strict|-Xjsr305=strict'){throw 'APPEND_PACKAGING_COMPILER_CONTRACT'}
 $resources=@(Get-ChildItem -LiteralPath $compiler.destination -Recurse -File|ForEach-Object {Get-AppendRecord $_.FullName})
 if(!@($resources|Where-Object {$_.path.EndsWith('.class',[StringComparison]::Ordinal)}).Count){throw 'APPEND_PACKAGING_NONEMPTY_CALLER_CLASSES'}
 $r8Files=@()
 if($variant -ceq 'release'){$r8Files=@(Get-ChildItem -LiteralPath "$($inputs.buildRoot)/app/outputs/mapping/release" -File|Sort-Object Name|ForEach-Object {Get-AppendRecord $_.FullName});foreach($required in @('mapping.txt','configuration.txt','seeds.txt','usage.txt')){if(@($r8Files|Where-Object {[IO.Path]::GetFileName($_.path) -ceq $required}).Count -ne 1){throw 'APPEND_PACKAGING_REAL_R8_OUTPUTS'}}}
 @{variant=$variant;r8Files=$r8Files;apk=$apk;metadata=$metadataRecord;dex=$dex;dexCount=$dex.Count;runtimeArtifacts=$rows;compiledCallerResources=$resources;classCount=@($resources|Where-Object {$_.path.EndsWith('.class',[StringComparison]::Ordinal)}).Count;assets=$expectedAssets;r8=($variant -ceq 'release')}
})
Write-AppendJson "$out/result.json" @{schema='append-android-packaging-v1';passed=$true;profile='Append';preparedReceipt=$preparationRecord;preparedInputs=$inputsRecord;buildReceipt=$buildRecord;lintReceipt=$lintRecord;primaryReceipt=$primaryRecord;producerSources=$inputs.producerSources;typedInputs=$typedRecord;runtimeInputs=$runtimeRecord;buildNative=$nativeRecord;buildLaunch=$launchRecord;variants=$variants;sourceCount=$inputs.sourceCount;productClassCount=$inputs.productClassCount;assetCount=@($inputs.assets).Count+1;actualAarConsumed=$true;noFriend=$true;androidExecuted=$false;releaseQualified=$false;nativeSdkInspection='NOT_EXECUTED';signingAndDexClassInspection='REQUIRES_SDK_INSPECTION'}
Get-AppendRecord "$out/result.json"|ConvertTo-Json -Compress