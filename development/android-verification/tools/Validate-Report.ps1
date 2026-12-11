param(
    [Parameter(Mandatory)][string]$ReportPath,
    [Parameter(Mandatory)][ValidateSet('api30-debug','api30-r8','api37-debug','api37-r8')][string]$Cell,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedApkSha256,
    [Parameter(Mandatory)][string]$PreparedInputs
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
. "$root/Common.ps1"
$prepared=Get-Content -LiteralPath $PreparedInputs -Raw|ConvertFrom-Json -AsHashtable
if ($prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Detached') {
    & "$root/Validate-DetachedReport.ps1" @PSBoundParameters
    return
}
if ($prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Enveloping') {
    & "$root/Validate-EnvelopingReport.ps1" @PSBoundParameters
    return
}
$null=Assert-Record $prepared.runtimeBinding $root
$null=Assert-Record $prepared.expectedEngineObservations $root
foreach($asset in $prepared.assets){$null=Assert-Record $asset $root}
$binding=Get-Content -LiteralPath $prepared.runtimeBinding.path -Raw|ConvertFrom-Json -AsHashtable
function Require([bool]$Condition,[string]$Code){if(!$Condition){throw $Code}}
function HashBytes([byte[]]$Bytes){[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()}
function IsTrue($Value){$Value -is [bool] -and $Value}
function IsFalse($Value){$Value -is [bool] -and !$Value}
function RequireRows([object[]]$Rows,[object[]]$Expected,[string]$Prefix){
    Require ($Rows.Count -eq $Expected.Count) ($Prefix+'_ROWS_COUNT')
    for($index=0;$index -lt $Expected.Count;$index++){
        Require ($Rows[$index]['id'] -is [string] -and $Rows[$index]['id'] -ceq $Expected[$index]['id']) ($Prefix+'_ROW_ID')
        Require ($Rows[$index]['status'] -is [string] -and $Rows[$index]['status'] -ceq $Expected[$index]['status']) ($Prefix+'_ROW_STATUS')
        Require ($Rows[$index]['observation'] -is [string] -and $Rows[$index]['observation'] -ceq $Expected[$index]['observation']) ($Prefix+'_ROW_OBSERVATION')
    }
}
function RequireEngine($Value,[bool]$IsAndroid){
    Require ($Value['matrixSha256'] -ceq ($binding.engineMatrixSha256)) 'ENGINE_MATRIX'
    Require ($Value['count'] -eq 167) 'ENGINE_COUNT'
    Require ($Value['trust'] -ceq 'NOT_ASSESSED' -and $Value['independentInteropReferences'] -ceq 'NOT_ASSESSED' -and (IsFalse $Value['releaseQualified'])) 'ENGINE_SCOPE'
    Require (IsTrue $Value['providerIdentityAndOrderUnchanged']) 'ENGINE_PROVIDER'
    $expected=Get-Content -LiteralPath $prepared.expectedEngineObservations.path -Raw|ConvertFrom-Json -AsHashtable
    if($IsAndroid){
        Require ($Value['schema'] -ceq 'ecdsa-engine-android-probe-v1') 'ANDROID_ENGINE_SCHEMA'
        Require ($Value['passed'] -eq 167 -and $Value['notExecuted'] -eq 0 -and (IsTrue $Value['completed']) -and (IsTrue $Value['allPassed'])) 'ANDROID_ENGINE_TOTALS'
        Require ($Value['platformCompletionRule'] -ceq 'EI167_REQUIRES_ALL_24_REAL_KEYSTORE_CONTROLS') 'ANDROID_COMPLETION_RULE'
        Require ($Value['android'] -ceq 'ACTUAL_DEVICE_RECEIPT_REQUIRED') 'ANDROID_SCOPE'
        $expected.rows[166]['status']='PASS'
        $expected.rows[166]['observation']='REAL_ANDROID_KEYSTORE_24_CONTROLS_PASSED'
    }else{
        Require ($Value['schema'] -ceq 'ecdsa-engine-probe-v1') 'SHARED_ENGINE_SCHEMA'
        Require ($Value['passed'] -eq 166 -and $Value['notExecuted'] -eq 1 -and (IsFalse $Value['completed']) -and (IsFalse $Value['allPassed'])) 'SHARED_ENGINE_TOTALS'
        Require ($Value['android'] -ceq 'NOT_ASSESSED_BY_HOST') 'SHARED_SCOPE'
    }
    RequireRows @($Value['cases']) @($expected.rows) 'ENGINE'
}
function RequireArtifacts($Value){
    Require ($Value['schema'] -ceq 'ecdsa-android-generated-public-fixtures-v1' -and $Value['count'] -eq 240) 'ARTIFACT_HEADER'
    Require ((IsFalse $Value['privateKeyMaterialIncluded']) -and $Value['independentFullXmlVerification'] -ceq 'PENDING') 'ARTIFACT_SCOPE'
    $bytes=[Convert]::FromBase64String($Value['zipBase64'])
    Require ($bytes.Length -eq $Value['bytes'] -and $bytes.Length -le 262144 -and (HashBytes $bytes) -ceq $Value['sha256']) 'ARTIFACT_ZIP_HASH'
    $expected=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for($index=1;$index -le 120;$index++){
        [void]$expected.Add(('EI'+$index.ToString('D3')+'/document.xml'))
        [void]$expected.Add(('EI'+$index.ToString('D3')+'/public-key.x509'))
    }
    $manifest=@($Value['entries'])
    Require ($manifest.Count -eq 240) 'ARTIFACT_MANIFEST_COUNT'
    $memory=[IO.MemoryStream]::new($bytes,$false)
    $archive=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Read)
    try {
        Require ($archive.Entries.Count -eq 240) 'ARTIFACT_ZIP_COUNT'
        foreach($entry in $archive.Entries){
            Require ($expected.Remove($entry.FullName) -and $entry.Length -le 65536 -and $entry.Length -gt 0) 'ARTIFACT_ZIP_NAME'
            $matches=@($manifest|Where-Object {$_['name'] -ceq $entry.FullName})
            Require ($matches.Count -eq 1) 'ARTIFACT_ENTRY_MEMBERSHIP'
            $stream=$entry.Open()
            $output=[IO.MemoryStream]::new()
            try{$stream.CopyTo($output);$content=$output.ToArray()}finally{$stream.Dispose();$output.Dispose()}
            Require ($content.Length -eq $matches[0]['bytes'] -and (HashBytes $content) -ceq $matches[0]['sha256']) 'ARTIFACT_ENTRY_HASH'
        }
        Require ($expected.Count -eq 0) 'ARTIFACT_MISSING'
    }finally{$archive.Dispose();$memory.Dispose()}
}
$bindingHash=(Get-FileHash -LiteralPath $prepared.runtimeBinding.path -Algorithm SHA256).Hash.ToLowerInvariant()
Require ($bindingHash -ceq $prepared.runtimeBinding.sha256) 'RUNTIME_BINDING'
$report=Get-Content -LiteralPath $ReportPath -Raw|ConvertFrom-Json -AsHashtable
$names=@('sharedEngineReport','engineReport','codecReport','keystoreReport','deviceReport','providerReport','generatedArtifacts')
Require ($report.Count -eq $names.Count -and @($report.Keys|Where-Object {$_ -cnotin $names}).Count -eq 0) 'REPORT_MEMBERSHIP'
RequireEngine $report['sharedEngineReport'] $false
RequireEngine $report['engineReport'] $true
$codec=$report['codecReport']
Require ($codec['matrixSha256'] -ceq ($binding.codecMatrixSha256) -and $codec['matrix'] -ceq 'ecdsa-format-integration-v3') 'CODEC_MATRIX'
Require ($codec['count'] -eq 165 -and $codec['passed'] -eq 165 -and $codec['notExecuted'] -eq 0 -and (IsTrue $codec['completed']) -and (IsTrue $codec['allPassed'])) 'CODEC_TOTALS'
Require ($codec['trust'] -ceq 'NOT_ASSESSED' -and $codec['references'] -ceq 'NOT_ASSESSED' -and (IsFalse $codec['productJcaAdapterQualified'])) 'CODEC_SCOPE'
Require (IsTrue $codec['providerIdentityAndOrderUnchanged']) 'CODEC_PROVIDER'
$expectedCodec=@(for($index=1;$index -le 165;$index++){@{id=('EF'+$index.ToString('D3'));status='PASS';observation='MATCH'}})
RequireRows @($codec['cases']) $expectedCodec 'CODEC'
$keystore=$report['keystoreReport']
Require ($keystore['schema'] -ceq 'android-ec-keystore-v1' -and $keystore['count'] -eq 24 -and (IsTrue $keystore['completed']) -and (IsTrue $keystore['allPassed'])) 'KEYSTORE_TOTALS'
$matrix=Get-Content -LiteralPath (($prepared.assets|Where-Object asset -CEQ 'android-matrix.json').path) -Raw|ConvertFrom-Json -AsHashtable
RequireRows @($keystore['cases']) @($matrix.keystoreRows) 'KEYSTORE'
Require ($keystore['privateEncodingOrFormatRead'] -ceq 'NOT_PERFORMED' -and $keystore['hardwareOrPhysicalDeviceQualification'] -ceq 'NOT_CLAIMED') 'KEYSTORE_SCOPE'
Require ($keystore['perOperationAuthentication'] -ceq 'NOT_TESTED' -and $keystore['nativeOperationInterruption'] -ceq 'NOT_CLAIMED') 'KEYSTORE_SCOPE'
$device=$report['deviceReport']
Require ($device['schema'] -ceq 'ecdsa-actual-android-device-v1' -and (IsTrue $device['completed']) -and (IsTrue $device['allPassed'])) 'DEVICE_TOTALS'
$api=if($Cell.StartsWith('api30',[StringComparison]::Ordinal)){30}else{37}
Require ($device['cell'] -ceq $Cell -and $device['api'] -eq $api -and $device['abi'] -ceq 'x86_64') 'DEVICE_CONDITION'
Require ($device['debuggable'] -is [bool] -and $device['debuggable'] -eq $Cell.EndsWith('debug',[StringComparison]::Ordinal)) 'DEVICE_DEBUG'
Require ($device['installedApkSha256'] -ceq $ExpectedApkSha256) 'DEVICE_APK'
$provider=$report['providerReport']
Require ((IsTrue $provider['completed']) -and (IsTrue $provider['allPassed']) -and (IsTrue $provider['identityAndOrderUnchanged'])) 'PROVIDER_CHANGED'
RequireArtifacts $report['generatedArtifacts']
[ordered]@{schema='ecdsa-android-report-readback-v1';passed=$true;cell=$Cell;engine=167;codec=165;keystore=24;nonDuplicateCases=356;sharedHostPendingPreserved=$true;generatedPublicArtifacts=240;independentFullXmlVerification='PENDING';trust='NOT_ASSESSED';releaseQualified=$false}|ConvertTo-Json
