# Same fourteen transport mutations in every Detached Android cell. All credit is IO-only.
. "$PSScriptRoot/Detached-SdkFunctions.ps1"
function Get-DdTransportRecipes {
    @(
        @{id='TN01';expected='DD_ROWS_COUNT';mutate={param($v)$v.detachedReport.cases=@($v.detachedReport.cases|Select-Object -Skip 1)}},
        @{id='TN02';expected='DD_ROW_ID';mutate={param($v)$v.detachedReport.cases[1].id=$v.detachedReport.cases[0].id}},
        @{id='TN03';expected='DD_ROW_ID';mutate={param($v)$v.detachedReport.cases[0].id='DD999'}},
        @{id='TN04';expected='DD_BINDING';mutate={param($v)$v.detachedReport.hostObservationsSha256=('0'*64)}},
        @{id='TN05';expected='DD_ROW_STATUS';mutate={param($v)$v.detachedReport.cases[1].status='NOT_EXECUTED'}},
        @{id='TN06';expected='DD_ROW_OBSERVATION';mutate={param($v)$v.detachedReport.cases[191].observation='NEX_ANDROID_KEYSTORE'}},
        @{id='TN07';expected='DD_ROWS_COUNT';mutate={param($v)$v.detachedReport.cases=@($v.detachedReport.cases|Select-Object -SkipLast 1)}},
        @{id='TN08';expected='DD_MAIN';mutate={param($v)$v.mainReport.workerPrivateMetadataReads=0}},
        @{id='TN09';expected='DD_SCOPE';mutate={param($v)$v.detachedReport.trust='VALID'}},
        @{id='TN10';expected='DD_PROVIDER';mutate={param($v)$v.providerReport.identityAndOrderUnchanged=$false}},
        @{id='TN11';expected='DD_DEVICE_APK';mutate={param($v)$v.deviceReport.installedApkSha256=('f'*64)}},
        @{id='TN12';expected='DD_CAPTURE_ENTRY_HASH';mutate={param($v)$v.generatedArtifacts.portable.entries[0].sha256=('0'*64)}},
        @{id='TN13';expected='DD_MAIN_PUBLIC_WORKER';mutate={param($v)$v.mainReport.workerPublicMetadataReads=0}},
        @{id='TN14';expected='DD_PRIVATE_WORKER_WITNESS';mutate={param($v)$v.detachedReport.cases[184].details[1]='PRIVATE_METADATA_WORKER=false'}}
    )
}
function ConvertTo-DdStableValue($Value) {
    if($Value -is [Collections.IDictionary]){$result=[ordered]@{};$keys=[string[]]@($Value.psbase.Keys);[Array]::Sort($keys,[StringComparer]::Ordinal);foreach($key in $keys){$result[$key]=ConvertTo-DdStableValue $Value[$key]};return $result}
    if($Value -is [Array]){$result=[Collections.Generic.List[object]]::new();foreach($item in $Value){$result.Add((ConvertTo-DdStableValue $item))};return ,$result.ToArray()}
    $Value
}
function ConvertTo-DdJsonBytes($Value) { $stable=ConvertTo-DdStableValue $Value; ,[Text.UTF8Encoding]::new($false).GetBytes(($stable|ConvertTo-Json -Depth 90)+"`n") }
function Assert-DdTransportSet([string]$PreparedInputs,[string]$ReportPath,[string]$Cell,[string]$ApkSha256,[string]$Directory,[bool]$ReadOnly) {
    $context=Get-DdContext $PreparedInputs;$source=Read-DdJson $ReportPath;$null=Assert-DdAndroidReport $source $context $Cell $ApkSha256
    if($ReadOnly){$null=Assert-DdContained $Directory $context.build 'DD_TRANSPORT_ROOT'}else{$null=Assert-NewOutput $Directory $context.build;[void][IO.Directory]::CreateDirectory($Directory)}
    $recipes=@(Get-DdTransportRecipes);Assert-Dd ($recipes.Count -eq 14 -and (@($recipes.id)-join ',') -ceq (@(1..14|ForEach-Object {'TN'+$_.ToString('D2')})-join ',')) 'DD_TRANSPORT_MATRIX';$results=@(foreach($recipe in $recipes){
        $copy=ConvertFrom-DdJson ($source|ConvertTo-Json -Depth 90);& $recipe.mutate $copy
        $bytes=ConvertTo-DdJsonBytes $copy;$path=Join-Path $Directory ($recipe.id+'.json')
        if($ReadOnly){Assert-DetachedNoReparse $path;Assert-Dd ([Linq.Enumerable]::SequenceEqual[byte]($bytes,[IO.File]::ReadAllBytes($path))) 'DD_TRANSPORT_MUTANT_BYTES'}else{[IO.File]::WriteAllBytes($path,$bytes)}
        $diagnostic=$null;try{$null=Assert-DdAndroidReport (Read-DdJson $path) $context $Cell $ApkSha256}catch{$diagnostic=$_.Exception.Message}
        Assert-Dd ($diagnostic -ceq $recipe.expected) ('DD_TRANSPORT_DIAGNOSTIC_'+$recipe.id)
        @{id=$recipe.id;rejected=$true;diagnostic=$diagnostic;mutated=(Get-FileRecord $path);syntheticMutation=$true}
    })
    $result=@{schema='detached-android-transport-controls-v1';scope='IO_ONLY_NO_PRODUCT_CRYPTO_COVERAGE_OR_ANDROID_CREDIT';positivePassed=$true;allRejected=$true;negativeCount=14;cell=$Cell;sourceReport=(Get-FileRecord $ReportPath);matrixSha256=$context.binding.matrixSha256;rows=$results;releaseQualified=$false}
    if($ReadOnly){$stored=Read-DdJson (Join-Path $Directory 'result.json');Assert-Dd ([Linq.Enumerable]::SequenceEqual[byte]((ConvertTo-DdJsonBytes $result),(ConvertTo-DdJsonBytes $stored))) 'DD_TRANSPORT_RESULT_CHANGED'}else{Write-NewJson (Join-Path $Directory 'result.json') $result}
    $result
}
