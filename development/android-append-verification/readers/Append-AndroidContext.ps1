Set-StrictMode -Version Latest
. "$PSScriptRoot/Append-AndroidReport.ps1"
function Ac-Record([string]$Path){$f=Get-Item -LiteralPath $Path;Ar-Require (!$f.PSIsContainer -and !($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'APPEND_CONTEXT_REGULAR_FILE';@{path=$f.FullName;bytes=$f.Length;sha256=(Get-FileHash -LiteralPath $Path).Hash.ToLowerInvariant()}}
function Ac-Check($Bound){$a=Ac-Record $Bound.path;Ar-Require ($a.bytes -eq $Bound.bytes -and $a.sha256 -ceq $Bound.sha256) 'APPEND_CONTEXT_BOUND_BYTES'}
function Ac-ReadPinned([string]$Path,[string]$Sha){$r=Ac-Record $Path;Ar-Require ($Sha -cmatch '^[a-f0-9]{64}$' -and $r.sha256 -ceq $Sha) 'APPEND_CONTEXT_INPUT_PIN';@{record=$r;value=(Get-Content -Raw $Path|ConvertFrom-Json -AsHashtable -DateKind String)}}
function Get-AppendAndroidContext([string]$PreparedReceipt,[string]$ExpectedPreparedSha256,[string]$PackagingReceipt,[string]$ExpectedPackagingSha256,[string]$SdkReceipt,[string]$ExpectedSdkSha256){
    $preparation=Ac-ReadPinned $PreparedReceipt $ExpectedPreparedSha256
    $packaging=Ac-ReadPinned $PackagingReceipt $ExpectedPackagingSha256
    $sdk=Ac-ReadPinned $SdkReceipt $ExpectedSdkSha256
    $prepared=$preparation.value;$packed=$packaging.value;$inspection=$sdk.value
    Ar-Require ($prepared.schema -ceq 'append-android-consumer-preparation-v1' -and $prepared.actualProductClassCount -gt 0 -and $prepared.sourceCount -eq 25 -and $prepared.boundAssetCount -eq 40 -and $prepared.apkAssetCount -eq 41) 'APPEND_CONTEXT_PREPARATION'
    Ar-Require ($packed.schema -ceq 'append-android-packaging-v1' -and (Ar-True $packed.passed) -and $packed.profile -ceq 'Append' -and $packed.preparedReceipt.sha256 -ceq $ExpectedPreparedSha256 -and $packed.variants.Count -eq 2) 'APPEND_CONTEXT_PACKAGING'
    Ar-Require ($inspection.schema -ceq 'append-android-sdk-inspection-v1' -and (Ar-True $inspection.passed) -and $inspection.profile -ceq 'Append' -and $inspection.variants.Count -eq 2 -and $inspection.internalProductClassRenames -gt 0 -and $inspection.localAnalyzerExceptionStillRequired -is [bool] -and !$inspection.localAnalyzerExceptionStillRequired) 'APPEND_CONTEXT_SDK'
    foreach($record in @($inspection.plan,$inspection.nativeResults,$inspection.terminal,$prepared.inputs,$prepared.runtimeBinding)){Ac-Check $record}
    $plan=Get-Content -Raw $inspection.plan.path|ConvertFrom-Json -AsHashtable -DateKind String
    Ar-Require ($plan.profile -ceq 'Append' -and $plan.packagingReadback.sha256 -ceq $ExpectedPackagingSha256 -and $inspection.nativeOperations -eq $plan.nativeProcessesExpected) 'APPEND_CONTEXT_SDK_CURRENT_NATIVE'
    foreach($file in $prepared.staticFiles){Ac-Check $file}
    $inputs=Get-Content -Raw $prepared.inputs.path|ConvertFrom-Json -AsHashtable -DateKind String
    Ar-Require ($inputs.schema -ceq 'append-android-consumer-inputs-v1' -and $inputs.profile -ceq 'Append' -and $inputs.friendCoreAllowed -is [bool] -and !$inputs.friendCoreAllowed -and $inputs.sourceCount -eq 25 -and $inputs.sourceOriginMap.Count -eq 25 -and $inputs.assets.Count -eq 40 -and $inputs.productClassCount -eq $prepared.actualProductClassCount -and $inputs.productClassFiles.Count -eq $inputs.productClassCount) 'APPEND_CONTEXT_CONSUMER'
    foreach($source in $inputs.sourceOriginMap){Ac-Check $source.origin;Ac-Check $source.staged;Ar-Require ($source.origin.sha256 -ceq $source.staged.sha256) 'APPEND_CONTEXT_SOURCE_BYTES'}
    foreach($asset in $inputs.assets){Ac-Check $asset}
    foreach($source in $inputs.producerSources){Ac-Check $source}
    foreach($record in @($packed.primaryReceipt,$packed.lintReceipt,$packed.buildReceipt,$packed.typedInputs,$packed.runtimeInputs)){Ac-Check $record}
    Ac-Check $inputs.producerManifest
    foreach($publication in $inputs.publications){Ac-Check $publication.origin;Ac-Check $publication.staged}
    $binding=Get-Content -Raw $prepared.runtimeBinding.path|ConvertFrom-Json -AsHashtable -DateKind String
    Ar-Require ($binding.schema -ceq 'append-android-runtime-v1' -and $binding.profile -ceq 'Append' -and $binding.classesJarSha256 -ceq $inputs.friendClassesJarSha256 -and $binding.aarSha256 -ceq $inputs.aarSha256 -and $binding.assetSha256.get_Count() -eq 40) 'APPEND_CONTEXT_BINDING'
    Ar-Require ((Ac-Record $inputs.friendClassesJar).sha256 -ceq $inputs.friendClassesJarSha256 -and (Ac-Record $inputs.aarPath).sha256 -ceq $inputs.aarSha256) 'APPEND_CONTEXT_PRODUCT_BYTES'
    $matrixAsset=@($inputs.assets|Where-Object asset -CEQ 'matrix.json');$hostAsset=@($inputs.assets|Where-Object asset -CEQ 'host-observations.tsv');Ar-Require ($matrixAsset.Count -eq 1 -and $hostAsset.Count -eq 1 -and $matrixAsset[0].sha256 -ceq $binding.matrixSha256 -and $hostAsset[0].sha256 -ceq $binding.hostObservationsSha256) 'APPEND_CONTEXT_MATRIX_HOST'
    $matrix=Get-Content -Raw $matrixAsset[0].path|ConvertFrom-Json -AsHashtable -DateKind String
    Ar-Require ($matrix.schema -ceq 'same-document-second-signature-shared-matrix-v1' -and $matrix.cases.Count -eq 42) 'APPEND_CONTEXT_MATRIX'
    $captureIds=@($matrix.cases|Where-Object capture|ForEach-Object id);Ar-Require ($captureIds.Count -eq 17) 'APPEND_CONTEXT_CAPTURE_POPULATION'
    $apks=@{}
    foreach($variant in @('debug','release')){$packageRows=@($packed.variants|Where-Object variant -CEQ $variant);$sdkRows=@($inspection.variants|Where-Object variant -CEQ $variant);Ar-Require ($packageRows.Count -eq 1 -and $sdkRows.Count -eq 1 -and $packageRows[0].apk.sha256 -ceq $sdkRows[0].apk.sha256 -and (Ar-True $sdkRows[0].signatureVerified) -and (Ar-True $sdkRows[0].tamperedSignedContentRejected) -and $sdkRows[0].minSdk -eq 30 -and $sdkRows[0].targetSdk -eq 37 -and $sdkRows[0].duplicateClasses -eq 0 -and (Ar-True $sdkRows[0].entryPointPresent) -and $sdkRows[0].forbiddenNamedCryptoClasses -eq 0) 'APPEND_CONTEXT_SIGNED_APK';Ac-Check $packageRows[0].apk;Ac-Check $sdkRows[0].inventory;$apks[$variant]=$packageRows[0].apk}
    $manifest=@($inputs.assets|Where-Object asset -CEQ 'paired/SYNTHETIC-KEYS.tsv');Ar-Require ($manifest.Count -eq 1) 'APPEND_CONTEXT_KEY_MANIFEST'
    $roles=@('EC_256_01','EC_384_01','EC_521_01','RSA_2048_01','EC_256_02','RSA_2048_02','EC_256_03')
    $usage=(@(('manifestSha256'+[char]9+$manifest[0].sha256))+@($roles|ForEach-Object {('key'+[char]9+$_)}))-join "`n"
    @{preparation=$preparation.record;packaging=$packaging.record;sdk=$sdk.record;prepared=$inputs;build=$prepared.build;binding=$binding;bindingRecord=$prepared.runtimeBinding;matrix=$matrix;matrixRecord=$matrixAsset[0];hostWire=[IO.File]::ReadAllText($hostAsset[0].path).Replace("`r`n","`n");usage=$usage+"`n";portableIds=$captureIds;apks=$apks;schema='append-android-current-context-v1';nativeArtAssessed=$false;releaseQualified=$false}
}
