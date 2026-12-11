param(
    [Parameter(Mandatory)][string]$ArtifactManifest,
    [Parameter(Mandatory)][string]$JdkHome,
    [Parameter(Mandatory)][string]$AndroidSdkHome,
    [Parameter(Mandatory)][string]$ExternalFixtureDirectory,
    [Parameter(Mandatory)][string]$HostInputsManifest,
    [Parameter(Mandatory)][string]$HostControllerReceipt,
    [Parameter(Mandatory)][string]$ExpectedObservations,
    [Parameter(Mandatory)][string]$HostJavaToolOptions,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. "$PSScriptRoot/tools/Common.ps1"
. "$PSScriptRoot/tools/Host-Inputs.ps1"
$repo=[IO.Path]::GetFullPath('../..',$PSScriptRoot)
$out=Assert-AppendFreshRoot $OutputDirectory
if($out.StartsWith($repo.TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){throw 'APPEND_OUTPUT_OUTSIDE_SOURCE_CHECKOUT'}
$jdk=[IO.Path]::GetFullPath($JdkHome);$sdk=[IO.Path]::GetFullPath($AndroidSdkHome)
$java=Get-AppendRecord "$jdk/bin/java.exe";$release=Get-AppendRecord "$jdk/release"
if([IO.File]::ReadAllText($release.path) -cnotmatch '(?m)^JAVA_VERSION="27(?:[.+\-"])'){throw 'APPEND_JDK_27_BUILD_TOOL_REQUIRED'}
$androidJar=Get-AppendRecord "$sdk/platforms/android-37.0/android.jar"
$platformProperties=Get-AppendRecord "$sdk/platforms/android-37.0/source.properties"
$platformPackage=Get-AppendRecord "$sdk/platforms/android-37.0/package.xml"
$platformValues=@{}
foreach($propertyLine in [IO.File]::ReadAllLines($platformProperties.path)){
    if([string]::IsNullOrWhiteSpace($propertyLine) -or $propertyLine.StartsWith('#',[StringComparison]::Ordinal)){continue}
    $propertyParts=$propertyLine.Split('=',2)
    if($propertyParts.Count -ne 2 -or $platformValues.ContainsKey($propertyParts[0])){throw 'APPEND_COMPILE_PLATFORM_PROPERTY_PROFILE'}
    $platformValues[$propertyParts[0]]=$propertyParts[1]
}
foreach($expectedProperty in @(@{key='AndroidVersion.ApiLevel';value='37.0'},@{key='Pkg.Revision';value='2'},@{key='AndroidVersion.ExtensionLevel';value='22'},@{key='AndroidVersion.IsBaseSdk';value='true'},@{key='AndroidVersion.PreviewSdkInt';value='0'},@{key='AndroidVersion.CodeName';value=''},@{key='Platform.CodeName';value=''})){
    if(!$platformValues.ContainsKey($expectedProperty.key) -or $platformValues[$expectedProperty.key] -cne $expectedProperty.value){throw 'APPEND_SELECTED_COMPILE_PLATFORM_REVISION'}
}
$platformSettings=[Xml.XmlReaderSettings]::new();$platformSettings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$platformSettings.XmlResolver=$null;$platformSettings.MaxCharactersInDocument=1048576
$platformReader=[Xml.XmlReader]::Create($platformPackage.path,$platformSettings)
try{$platformDocument=[Xml.XmlDocument]::new();$platformDocument.XmlResolver=$null;$platformDocument.Load($platformReader)}finally{$platformReader.Dispose()}
$localPackages=@($platformDocument.SelectNodes('/*/*[local-name()="localPackage"]'))
if($localPackages.Count -ne 1 -or $localPackages[0].GetAttribute('path') -cne 'platforms;android-37.0'){throw 'APPEND_COMPILE_PLATFORM_PACKAGE_IDENTITY'}
$platformRevision=$localPackages[0].SelectSingleNode('./*[local-name()="revision"]')
$platformType=$localPackages[0].SelectSingleNode('./*[local-name()="type-details"]')
if($null -eq $platformRevision -or $platformRevision.ChildNodes.Count -ne 1 -or $platformRevision.SelectSingleNode('./*[local-name()="major"]').InnerText -cne '2' -or $null -eq $platformType -or $platformType.SelectSingleNode('./*[local-name()="api-level"]').InnerText -cne '37.0' -or $platformType.SelectSingleNode('./*[local-name()="codename"]').InnerText -cne '' -or $platformType.SelectSingleNode('./*[local-name()="extension-level"]').InnerText -cne '22' -or $platformType.SelectSingleNode('./*[local-name()="base-extension"]').InnerText -cne 'true'){throw 'APPEND_SELECTED_COMPILE_PLATFORM_PACKAGE_REVISION'}
$producerRecord=Get-AppendRecord $ArtifactManifest;$producer=Read-AppendJson $producerRecord.path;$base=Split-Path -Parent $producerRecord.path
if($producer.schema -cne 'kxs-android-consumer-artifacts-v1' -or $producer.coordinate -cnotmatch '^io[.]github[.]carloshbcabral[.]kotlinxmlsigner:kotlinxmlsigner-core:[A-Za-z0-9_.-]+$'){throw 'APPEND_ACTUAL_ARTIFACT_EXPORT'}
$artifacts=@{};foreach($name in @('aar','module','pom','classesJar')){$artifacts[$name]=Assert-AppendRecord $producer.artifacts[$name] $base}
$archive=[IO.Compression.ZipFile]::OpenRead($artifacts.aar.path)
try{$entries=@($archive.Entries|Where-Object FullName -CEQ 'classes.jar');if($entries.Count -ne 1){throw 'APPEND_AAR_SINGLE_CLASSES_JAR'};$stream=$entries[0].Open();try{$embedded=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()}finally{$stream.Dispose()};if($embedded -cne $artifacts.classesJar.sha256){throw 'APPEND_ACTUAL_AAR_COMPILER_BYTES'}}finally{$archive.Dispose()}
$productArchive=[IO.Compression.ZipFile]::OpenRead($artifacts.classesJar.path)
try{$productClasses=@($productArchive.Entries|Where-Object {$_.FullName.EndsWith('.class',[StringComparison]::Ordinal)}|ForEach-Object FullName);if(!$productClasses.Count -or @($productClasses|Select-Object -Unique).Count -ne $productClasses.Count){throw 'APPEND_PRODUCT_CLASS_INVENTORY'}}finally{$productArchive.Dispose()}
$selectionRecord=Get-AppendRecord "$PSScriptRoot/source-selection.json";$selection=Read-AppendJson $selectionRecord.path
$sourceManifestRecord=Get-AppendRecord (Join-Path $repo $selection.sharedSourceManifest);$sourceManifest=Read-AppendJson $sourceManifestRecord.path
if($selection.schema -cne 'append-public-android-source-selection-v1' -or $selection.friendCoreAllowed -isnot [bool] -or $selection.friendCoreAllowed -or $sourceManifest.schema -cne 'multisignature-public-source-inputs-v1' -or @($selection.sharedSources).Count -ne 20 -or @($selection.consumerSources).Count -ne 5){throw 'APPEND_EXACT_PUBLIC_SOURCE_SELECTION'}
$project=Join-Path $out 'project';$build=Join-Path $out 'build';$stage=Join-Path $out 'staged-source'
$mapping=@(foreach($row in @($selection.sharedSources)+@($selection.consumerSources)){
    if($row.path -cnotmatch '^(verification/src/multisignature/kotlin|development/android-append-verification/src/main/kotlin)/(.+[.]kt)$'){throw 'APPEND_SOURCE_RELATIVE_ALLOWLIST'}
    $relative=$Matches[2];$origin=Assert-AppendRecord $row $repo
    if($row.scope -ceq 'SHARED_HOST_ANDROID'){$declared=@($sourceManifest.sources|Where-Object path -CEQ $row.path);if($declared.Count -ne 1 -or $declared[0].sha256 -cne $origin.sha256){throw 'APPEND_SHARED_DECLARATION_BYTES'}}
    @{scope=$row.scope;origin=$origin;staged=Copy-AppendFile $origin.path (Join-Path $stage $relative)}
})
if($mapping.Count -ne 25 -or @($mapping.staged.path|Select-Object -Unique).Count -ne 25){throw 'APPEND_EXACT_TWENTY_FIVE'}
$appendHostBinding=Get-AppendHostBinding $repo $HostInputsManifest $HostControllerReceipt $ExpectedObservations $ExternalFixtureDirectory $jdk $HostJavaToolOptions $artifacts.classesJar @($mapping|Where-Object scope -CEQ 'SHARED_HOST_ANDROID')
$dataRoot=Join-Path $repo 'verification/test-inputs/multisignature'
$assetNames=@('public-fixture-declaration.tsv','old/A01.xml','old/A01.public.x509','old/A01.targets.tsv','old/A03.xml','old/A03.public.x509','old/A03.targets.tsv','old/A11.xml','old/A11.public.x509','old/A11.targets.tsv','old/A19.xml','old/A19.public.x509','old/A19.targets.tsv','old/A22.xml','old/A22.public.x509','old/A22.targets.tsv','goldens/new-signature-placeholder.xml','goldens/new-signed-info.xml','goldens/output-placeholder.xml','goldens/reference-a.xml','goldens/reference-b.xml','old/N05.xml','old/N05.public.x509','matrix.json')
$assets=@(foreach($name in $assetNames){$r=Get-AppendRecord (Join-Path $dataRoot $name);$declared=@($sourceManifest.inputFiles|Where-Object {$_.path -ceq ('verification/test-inputs/multisignature/'+$name)});if($declared.Count -ne 1 -or $declared[0].sha256 -cne $r.sha256){throw 'APPEND_PUBLIC_ASSET_PROVENANCE'};@{asset=$name;origin=$r;path=$r.path;bytes=$r.bytes;sha256=$r.sha256}})
$assets+=@{asset='host-observations.tsv';origin=$appendHostBinding.observations;path=$appendHostBinding.observations.path;bytes=$appendHostBinding.observations.bytes;sha256=$appendHostBinding.observations.sha256}
$roles=@('EC_256_01','EC_384_01','EC_521_01','RSA_2048_01','EC_256_02','RSA_2048_02','EC_256_03')
$keyRoot=[IO.Path]::GetFullPath($ExternalFixtureDirectory);$synthetic=Get-AppendRecord "$keyRoot/SYNTHETIC-KEYS.tsv"
$declaration=[IO.File]::ReadAllLines("$dataRoot/public-fixture-declaration.tsv")
$keyLines=[IO.File]::ReadAllLines($synthetic.path)
if($keyLines.Count -ne 7 -or $declaration.Count -ne 9 -or $declaration[0] -cne 'kxs-detached-public-fixture-v2' -or $declaration[1] -cne ('sourceSyntheticManifestSha256'+[char]9+$synthetic.sha256)){throw 'APPEND_EXISTING_PUBLIC_SYNTHETIC_KEY_DECLARATION'}
for($index=0;$index -lt 7;$index++){
 $fields=$keyLines[$index].Split([char]9);$public=$declaration[$index+2].Split([char]9);$role=$roles[$index]
 if($fields.Count -ne 5 -or $fields[0] -cne $role -or $public.Count -ne 7 -or $public[0] -cne $role){throw 'APPEND_SYNTHETIC_ROLE_ORDER'}
 foreach($item in @(@{name="$role.public.x509";hash=$fields[3]},@{name="$role.SYNTHETIC.private.pk8";hash=$fields[4]})){$r=Get-AppendRecord (Join-Path $keyRoot $item.name);if($r.sha256 -cne $item.hash){throw 'APPEND_SYNTHETIC_KEY_HASH'};if($item.name.EndsWith('.public.x509',[StringComparison]::Ordinal) -and ($public[5] -cne $r.sha256 -or $public[6] -cne [Convert]::ToBase64String([IO.File]::ReadAllBytes($r.path)))){throw 'APPEND_PUBLISHED_SYNTHETIC_SPKI'};$assets+=@{asset=('paired/'+$item.name);origin=$r;path=$r.path;bytes=$r.bytes;sha256=$r.sha256}}
}
$assets+=@{asset='paired/SYNTHETIC-KEYS.tsv';origin=$synthetic;path=$synthetic.path;bytes=$synthetic.bytes;sha256=$synthetic.sha256}
if($assets.Count -ne 40 -or @($assets.asset|Select-Object -Unique).Count -ne 40){throw 'APPEND_BOUND_ASSET_INVENTORY'}
$usage=@('manifestSha256'+[char]9+$synthetic.sha256)+@($roles|ForEach-Object {'key'+[char]9+$_})
if([IO.File]::ReadAllText((Join-Path (Split-Path -Parent $appendHostBinding.observations.path) 'paired-key-usage.tsv')).Replace("`r`n","`n") -cne (($usage -join "`n")+"`n")){throw 'APPEND_HOST_EXACT_SYNTHETIC_KEY_USAGE'}
Write-AppendJson "$build/source-selection.json" @{schema='append-android-source-selection-v1';sources=$mapping;shared=20;adapters=5;sourceCount=25;noFriend=$true;publicSelection=$selectionRecord;publicSharedManifest=$sourceManifestRecord;hostInputs=$appendHostBinding.inputs}
$sharedSelection=Get-AppendRecord "$build/source-selection.json"
$binding=@{schema='append-android-runtime-v1';profile='Append';coordinate=$producer.coordinate;aarSha256=$artifacts.aar.sha256;classesJarSha256=$artifacts.classesJar.sha256;hostObservationsSha256=$appendHostBinding.observations.sha256;sharedSourceManifestSha256=$sharedSelection.sha256;matrixSha256=(Get-AppendRecord "$dataRoot/matrix.json").sha256;pairedKeyManifestSha256=$synthetic.sha256;publicDeclarationSha256=(Get-AppendRecord "$dataRoot/public-fixture-declaration.tsv").sha256;assetSha256=[ordered]@{}}
foreach($asset in $assets){$binding.assetSha256[$asset.asset]=$asset.sha256}
Write-AppendJson "$build/runtime-binding.json" $binding
$publications=@(foreach($row in $producer.repositoryArtifacts){$r=Assert-AppendRecord $row $base;$parts=$row.coordinate.Split(':');if($parts.Count -ne 3 -or $parts[0] -cne 'io.github.carloshbcabral.kotlinxmlsigner'){throw 'APPEND_LOCAL_PUBLICATION_IDENTITY'};$relative=$parts[0].Replace('.','/')+'/'+$parts[1]+'/'+$parts[2]+'/'+[IO.Path]::GetFileName($r.path);@{coordinate=$row.coordinate;origin=$r;staged=Copy-AppendFile $r.path (Join-Path "$out/repository" $relative)}})
foreach($name in @('aar','module','pom')){if(@($publications|Where-Object {$_.coordinate -ceq $producer.coordinate -and $_.origin.sha256 -ceq $artifacts[$name].sha256}).Count -ne 1){throw 'APPEND_CORE_PUBLICATION_CLOSURE'}}
foreach($file in Get-ChildItem -LiteralPath "$PSScriptRoot/templates" -Recurse -File){$null=Copy-AppendFile $file.FullName (Join-Path $project ([IO.Path]::GetRelativePath("$PSScriptRoot/templates",$file.FullName)))}
foreach($file in Get-ChildItem -LiteralPath "$repo/development/android-verification/app/src/main/res" -Recurse -File){$null=Copy-AppendFile $file.FullName (Join-Path "$project/app/src/main/res" ([IO.Path]::GetRelativePath("$repo/development/android-verification/app/src/main/res",$file.FullName)))}
foreach($relative in @('gradlew','gradlew.bat','gradle/wrapper/gradle-wrapper.jar','gradle/wrapper/gradle-wrapper.properties','gradle/libs.versions.toml')){$null=Copy-AppendFile "$repo/$relative" "$project/$relative"}
$locks=@{}
foreach($module in @('bridge','app')){
 $original=Get-AppendRecord "$repo/development/android-verification/$module/gradle.lockfile";$text=[IO.File]::ReadAllText($original.path)
 $pattern='(?m)^io[.]github[.]carloshbcabral[.]kotlinxmlsigner:kotlinxmlsigner-core:[^=\r\n]+(?==)';$lockMatches=[regex]::Matches($text,$pattern)
 if(($module -ceq 'app' -and $lockMatches.Count -ne 1) -or ($module -ceq 'bridge' -and $lockMatches.Count -ne 0)){throw 'APPEND_LOCK_EXACT_CORE_REPLACEMENT'}
 [IO.File]::WriteAllText("$project/$module/gradle.lockfile",[regex]::Replace($text,$pattern,$producer.coordinate),[Text.UTF8Encoding]::new($false))
 $locks[$module]=@{original=$original;derived=Get-AppendRecord "$project/$module/gradle.lockfile";coreCoordinateChanges=$lockMatches.Count;allOtherLinesUnchanged=$true;writeLocksUsed=$false}
}
. "$PSScriptRoot/tools/Prepare-DependencyPins.ps1"
$dependency=Write-AppendDependencyPins "$repo/development/android-verification/gradle/verification-metadata.xml" "$project/gradle/verification-metadata.xml" $publications
$producerSources=@(Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File|Sort-Object FullName|ForEach-Object {Get-AppendRecord $_.FullName})
$prepared=@{producerSources=$producerSources;schema='append-android-consumer-inputs-v1';profile='Append';coordinate=$producer.coordinate;repository="$out/repository";producerManifest=$producerRecord;publications=$publications;aarPath=$artifacts.aar.path;aarSha256=$artifacts.aar.sha256;friendClassesJar=$artifacts.classesJar.path;friendClassesJarSha256=$artifacts.classesJar.sha256;friendCoreAllowed=$false;friendFlags=@();sourceCount=25;sources=@($mapping.staged);sourceOriginMap=$mapping;sourceStageRoot=$stage;sourceRoots=@($stage);sharedSourceManifest=$sharedSelection;productClassFiles=$productClasses;productClassCount=$productClasses.Count;assets=$assets;runtimeBinding=Get-AppendRecord "$build/runtime-binding.json";hostBinding=$appendHostBinding;hostInputs=$appendHostBinding.inputs;hostObservations=$appendHostBinding.observations;dependencyVerification=$dependency;profileLocks=$locks;jdk=@{java=$java;release=$release;home=$jdk};androidSdk=@{home=$sdk;compilePlatform=$androidJar;platformProperties=$platformProperties;platformPackage=$platformPackage;platformApi='37.0';platformRevision=2;platformExtension=22};actualAarConsumed=$true;testsUseActualAarOnly=$true;productionSourcesCompiledInConsumer=0;buildRoot=$build;projectRoot=$project;qualificationRoot=$out;androidExecution='NOT_EXECUTED';releaseQualified=$false}
Write-AppendJson "$project/consumer-inputs.json" $prepared
$statics=@(Get-ChildItem -LiteralPath $project -Recurse -File|ForEach-Object {Get-AppendRecord $_.FullName})+@($platformProperties,$platformPackage)
Write-AppendJson "$out/prepared.json" @{schema='append-android-consumer-preparation-v1';project=$project;build=$build;inputs=Get-AppendRecord "$project/consumer-inputs.json";staticFiles=$statics;sourceCount=25;sharedSources=20;androidAdapters=5;boundAssetCount=$assets.Count;apkAssetCount=$assets.Count+1;actualProductClassCount=$productClasses.Count;sourceSelection=$selectionRecord;runtimeBinding=$prepared.runtimeBinding;hostBinding=$appendHostBinding;nativeExecuted=$false;androidExecuted=$false;releaseQualified=$false}
Get-AppendRecord "$out/prepared.json"|ConvertTo-Json -Compress