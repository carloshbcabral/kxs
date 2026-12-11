# Preserves exact mutated data bytes; no native log, result, PID or timing record is manufactured.
. "$PSScriptRoot/MultiReference-SdkFunctions.ps1"

function ConvertTo-MrStableValue($Value) {
    if($Value -is [Collections.IDictionary]){
        $result=[ordered]@{};$keys=[string[]]@($Value.psbase.Keys);[Array]::Sort($keys,[StringComparer]::Ordinal)
        foreach($key in $keys){$result[$key]=ConvertTo-MrStableValue $Value[$key]};return $result
    }
    if($Value -is [Array]){
        $result=[Collections.Generic.List[object]]::new()
        foreach($item in $Value){$result.Add((ConvertTo-MrStableValue $item))};return ,$result.ToArray()
    }
    $Value
}
function ConvertTo-MrJsonBytes($Value) {
    $stable=ConvertTo-MrStableValue $Value
    ,[Text.UTF8Encoding]::new($false).GetBytes(($stable|ConvertTo-Json -Depth 90)+"`n")
}
function Set-MrMutantWireDetail($Report,[string]$Id,[int]$Detail,[string]$Value) {
    $text=Read-DdEncoded $Report.multireferenceReport.observations 131072 'MR_MUTATION_INPUT'
    $lines=$text.TrimEnd([char]10).Split([char]10)
    $position=-1
    for($index=0;$index -lt $lines.Count;$index++){if($lines[$index].StartsWith($Id+"`t",[StringComparison]::Ordinal)){$position=$index;break}}
    Assert-Dd ($position -ge 0) 'MR_MUTATION_ID'
    $fields=$lines[$position].Split([char]9);$parts=$fields[6].Split([char]124)
    $parts[$Detail]=$Value;$fields[6]=$parts -join '|';$lines[$position]=$fields -join "`t"
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($lines -join "`n")+"`n")
    $Report.multireferenceReport.observations.bytes=$bytes.Length
    $Report.multireferenceReport.observations.sha256=Get-DdHash $bytes
    $Report.multireferenceReport.observations.base64=[Convert]::ToBase64String($bytes)
    $Report.multireferenceReport.cases[$position].details[$Detail]=$Value
}
function Get-MrTransportRecipes {
    @(
        @{id='TN01';expected='MR_ROW_COUNT';mutate={param($v)$v.multireferenceReport.cases=@($v.multireferenceReport.cases|Select-Object -Skip 1)}},
        @{id='TN02';expected='MR_ROW_ID';mutate={param($v)$v.multireferenceReport.cases[1].id=$v.multireferenceReport.cases[0].id}},
        @{id='TN03';expected='MR_ROW_ID';mutate={param($v)$v.multireferenceReport.cases[0].id='UNKNOWN'}},
        @{id='TN04';expected='MR_BINDING';mutate={param($v)$v.multireferenceReport.hostObservationsSha256=('0'*64)}},
        @{id='TN05';expected='MR_ROW_STATUS';mutate={param($v)$v.multireferenceReport.cases[1].status='NOT_EXECUTED'}},
        @{id='TN06';expected='MR_KEYSTORE_ORIGIN';mutate={param($v)$v.opaqueKeyReport.privateEncodingUnavailable=$false}},
        @{id='TN07';expected='MR_ROW_COUNT';mutate={param($v)$v.multireferenceReport.cases=@($v.multireferenceReport.cases|Select-Object -SkipLast 1)}},
        @{id='TN08';expected='MR_MAIN';mutate={param($v)$v.mainReport.sharedCaseContinuationsOnMain=0}},
        @{id='TN09';expected='MR_SCOPE';mutate={param($v)$v.multireferenceReport.trust='VALID'}},
        @{id='TN10';expected='MR_PROVIDER';mutate={param($v)$v.providerReport.identityAndOrderUnchanged=$false}},
        @{id='TN11';expected='MR_DEVICE_APK';mutate={param($v)$v.deviceReport.installedApkSha256=('f'*64)}},
        @{id='TN12';expected='MR_CAPTURE_ENTRY_HASH';mutate={param($v)$v.generatedArtifacts.portable.entries[0].sha256=('0'*64)}},
        @{id='TN13';expected='MR_MAIN_WORKER';mutate={param($v)Set-MrMutantWireDetail $v 'F11' 3 'PUBLIC_READS=0';$v.mainReport.publicWorkerWitness[3]='PUBLIC_READS=0'}},
        @{id='TN14';expected='MR_PRIVATE_WORKER';mutate={param($v)Set-MrMutantWireDetail $v 'F04' 1 'PRIVATE_METADATA_WORKER=false';$v.mainReport.privateCancellationWitness[1]='PRIVATE_METADATA_WORKER=false'}}
    )
}
function Assert-MrTransportSet([string]$PreparedInputs,[string]$ReportPath,[string]$Cell,[string]$ApkSha256,[string]$Directory,[bool]$ReadOnly) {
    $context=Get-MrContext $PreparedInputs;$source=Read-DdJson $ReportPath
    $null=Assert-MrAndroidReport $source $context $Cell $ApkSha256
    if($ReadOnly){$null=Assert-MrContained $Directory $context.build 'MR_TRANSPORT_ROOT'}else{$null=Assert-NewOutput $Directory $context.build;[void][IO.Directory]::CreateDirectory($Directory)}
    $recipes=@(Get-MrTransportRecipes)
    Assert-Dd ($recipes.Count -eq 14 -and ($recipes.id -join ',') -ceq 'TN01,TN02,TN03,TN04,TN05,TN06,TN07,TN08,TN09,TN10,TN11,TN12,TN13,TN14') 'MR_TRANSPORT_MATRIX'
    $results=@(foreach($recipe in $recipes){
        $copy=ConvertFrom-DdJson ($source|ConvertTo-Json -Depth 90);& $recipe.mutate $copy
        $bytes=ConvertTo-MrJsonBytes $copy;$path=Join-Path $Directory ($recipe.id+'.json')
        if($ReadOnly){Assert-MultiReferenceNoReparse $path;Assert-Dd ([Linq.Enumerable]::SequenceEqual[byte]($bytes,[IO.File]::ReadAllBytes($path))) 'MR_TRANSPORT_MUTANT_BYTES'}else{[IO.File]::WriteAllBytes($path,$bytes)}
        $diagnostic=$null;try{$null=Assert-MrAndroidReport (Read-DdJson $path) $context $Cell $ApkSha256}catch{$diagnostic=$_.Exception.Message}
        Assert-Dd ($diagnostic -ceq $recipe.expected) ('MR_TRANSPORT_DIAGNOSTIC_'+$recipe.id)
        @{id=$recipe.id;rejected=$true;diagnostic=$diagnostic;mutated=(Get-FileRecord $path);syntheticMutation=$true}
    })
    $result=@{schema='multireference-android-transport-controls-v1';scope='IO_ONLY_NO_PRODUCT_CRYPTO_COVERAGE_OR_ANDROID_CREDIT';positivePassed=$true;allRejected=$true;negativeCount=14;cell=$Cell;sourceReport=(Get-FileRecord $ReportPath);matrixSha256=$context.binding.matrixSha256;rows=$results;releaseQualified=$false}
    if($ReadOnly){$stored=Read-DdJson (Join-Path $Directory 'result.json');Assert-Dd ([Linq.Enumerable]::SequenceEqual[byte]((ConvertTo-MrJsonBytes $result),(ConvertTo-MrJsonBytes $stored))) 'MR_TRANSPORT_RESULT_CHANGED'}else{Write-NewJson (Join-Path $Directory 'result.json') $result}
    $result
}
