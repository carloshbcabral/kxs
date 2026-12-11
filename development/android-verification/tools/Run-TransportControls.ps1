param(
    [Parameter(Mandatory)][string]$PreparedInputs,
    [Parameter(Mandatory)][string]$ReportPath,
    [Parameter(Mandatory)][ValidateSet('api30-debug','api30-r8','api37-debug','api37-r8')][string]$Cell,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedApkSha256,
    [Parameter(Mandatory)][string]$DestinationDirectory,
    [switch]$SyntheticIoOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
$destination=[IO.Path]::GetFullPath($DestinationDirectory)
$prepared=Get-Content -LiteralPath $PreparedInputs -Raw|ConvertFrom-Json -AsHashtable
$build=Split-Path -Parent ([IO.Path]::GetFullPath($PreparedInputs))
if(!$destination.StartsWith([IO.Path]::GetFullPath($build+'/'),[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $destination)){throw 'Use a new directory inside this consumer build root.'}
if ($prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Detached') {
    & "$PSScriptRoot/Run-DetachedTransportControls.ps1" @PSBoundParameters
    return
}
$source=Get-Content -LiteralPath $ReportPath -Raw|ConvertFrom-Json -AsHashtable
$positive=(& "$root/Validate-Report.ps1" -PreparedInputs $PreparedInputs -ReportPath $ReportPath -Cell $Cell -ExpectedApkSha256 $ExpectedApkSha256|Out-String)|ConvertFrom-Json -AsHashtable
if(!$positive.passed){throw 'A passing positive transport control is required.'}
[void][IO.Directory]::CreateDirectory($destination)
$recipes=@(
    @{id='TN01';expected='ENGINE_ROWS_COUNT';mutate={param($v) $v.engineReport.cases=@($v.engineReport.cases|Select-Object -Skip 1)}},
    @{id='TN02';expected='ENGINE_ROW_ID';mutate={param($v) $v.engineReport.cases[1].id=$v.engineReport.cases[0].id}},
    @{id='TN03';expected='ENGINE_ROW_ID';mutate={param($v) $v.engineReport.cases[0].id='EI999'}},
    @{id='TN04';expected='ENGINE_MATRIX';mutate={param($v) $v.engineReport.matrixSha256=('0'*64)}},
    @{id='TN05';expected='ENGINE_ROW_STATUS';mutate={param($v) $v.sharedEngineReport.cases[166].status='PASS'}},
    @{id='TN06';expected='ENGINE_ROW_STATUS';mutate={param($v) $v.engineReport.cases[166].status='NEX'}},
    @{id='TN07';expected='KEYSTORE_ROWS_COUNT';mutate={param($v) $v.keystoreReport.cases=@($v.keystoreReport.cases|Select-Object -SkipLast 1)}},
    @{id='TN08';expected='CODEC_ROW_STATUS';mutate={param($v) $v.codecReport.cases[0].status='NEX'}},
    @{id='TN09';expected='ENGINE_SCOPE';mutate={param($v) $v.engineReport.trust='VALID'}},
    @{id='TN10';expected='PROVIDER_CHANGED';mutate={param($v) $v.providerReport.identityAndOrderUnchanged=$false}},
    @{id='TN11';expected='DEVICE_APK';mutate={param($v) $v.deviceReport.installedApkSha256=('f'*64)}},
    @{id='TN12';expected='ARTIFACT_ENTRY_HASH';mutate={param($v) $v.generatedArtifacts.entries[0].sha256=('0'*64)}}
)
if ($prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Enveloping') {
    $recipes=@(
        @{id='TN01';expected='ENVELOPING_ROWS_COUNT';mutate={param($v) $v.envelopingReport.cases=@($v.envelopingReport.cases|Select-Object -Skip 1)}},
        @{id='TN02';expected='ENVELOPING_ROW_ID';mutate={param($v) $v.envelopingReport.cases[1].id=$v.envelopingReport.cases[0].id}},
        @{id='TN03';expected='ENVELOPING_ROW_ID';mutate={param($v) $v.envelopingReport.cases[0].id='EE999'}},
        @{id='TN04';expected='ENVELOPING_BINDING';mutate={param($v) $v.envelopingReport.hostObservationsSha256=('0'*64)}},
        @{id='TN05';expected='ENVELOPING_ROW_STATUS';mutate={param($v) $v.envelopingReport.cases[0].status='NEX'}},
        @{id='TN06';expected='ENVELOPING_ROW_OBSERVATION';mutate={param($v) @($v.envelopingReport.cases|Where-Object id -CEQ 'EE092')[0].observation='NEX_ANDROID_KEYSTORE'}},
        @{id='TN07';expected='ENVELOPING_ROWS_COUNT';mutate={param($v) $v.envelopingReport.cases=@($v.envelopingReport.cases|Select-Object -SkipLast 1)}},
        @{id='TN08';expected='MAIN_PROOF';mutate={param($v) $v.mainReport.observedWorkerCalls=0}},
        @{id='TN09';expected='ENVELOPING_SCOPE';mutate={param($v) $v.envelopingReport.trust='VALID'}},
        @{id='TN10';expected='PROVIDER_CHANGED';mutate={param($v) $v.providerReport.identityAndOrderUnchanged=$false}},
        @{id='TN11';expected='DEVICE_APK';mutate={param($v) $v.deviceReport.installedApkSha256=('f'*64)}},
        @{id='TN12';expected='ARTIFACT_ENTRY_HASH';mutate={param($v) $v.generatedArtifacts.entries[0].sha256=('0'*64)}}
    )
}
$rows=@(foreach($recipe in $recipes){
    $copy=($source|ConvertTo-Json -Depth 80)|ConvertFrom-Json -AsHashtable
    & $recipe.mutate $copy
    $path=Join-Path $destination ($recipe.id+'.json')
    [IO.File]::WriteAllText($path,($copy|ConvertTo-Json -Depth 80)+"`n",[Text.UTF8Encoding]::new($false))
    $diagnostic=$null
    try{$null=& "$root/Validate-Report.ps1" -PreparedInputs $PreparedInputs -ReportPath $path -Cell $Cell -ExpectedApkSha256 $ExpectedApkSha256}catch{$diagnostic=$_.Exception.Message}
    if($diagnostic -cne $recipe.expected){throw ('Wrong control diagnostic for '+$recipe.id+': '+$diagnostic)}
    [ordered]@{id=$recipe.id;rejected=$true;diagnostic=$diagnostic;mutatedReportSha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
})
$result=[ordered]@{
    schema='ecdsa-android-transport-controls-v1'
    scope=if($SyntheticIoOnly){'SYNTHETIC_IO_ONLY_NO_ANDROID_EXECUTION_CREDIT'}else{'IO_MUTATIONS_OF_ACTUAL_DEVICE_REPORT'}
    positiveAccepted=$true
    negativeCount=$rows.Count
    allRejected=$true
    cases=$rows
    sourceReportSha256=(Get-FileHash -LiteralPath $ReportPath -Algorithm SHA256).Hash.ToLowerInvariant()
    validatorSha256=(Get-FileHash -LiteralPath "$root/Validate-Report.ps1" -Algorithm SHA256).Hash.ToLowerInvariant()
    behaviorCasesAdded=0
    androidCredit=$false
    releaseQualified=$false
}
[IO.File]::WriteAllText((Join-Path $destination 'result.json'),($result|ConvertTo-Json -Depth 20)+"`n",[Text.UTF8Encoding]::new($false))
$result|ConvertTo-Json -Depth 20
