# Report data admission only: actual parent/ADB/APK lineage must be admitted separately.
. "$PSScriptRoot/MultiReference-CaptureFunctions.ps1"

function Read-MrNativeBundle([string]$Text) {
    Assert-Dd ([regex]::Matches($Text,'(?m)^INSTRUMENTATION_CODE: .*\r?$').Count -eq 1 -and $Text -cmatch '(?m)^INSTRUMENTATION_CODE: -1\r?$' -and $Text -cnotmatch '(?m)^INSTRUMENTATION_FAILED:') 'MR_INSTRUMENT_TERMINAL'
    $names=@('multireferenceReport','mainReport','deviceReport','providerReport','pairedKeyUsage','generatedArtifacts','opaqueKeyReport')
    $result=@{}
    foreach($match in [regex]::Matches($Text,'(?m)^INSTRUMENTATION_RESULT: ([A-Za-z][A-Za-z0-9]*)=(.*)\r?$')){
        $name=$match.Groups[1].Value;$value=$match.Groups[2].Value.TrimEnd([char]13)
        if($name -ceq 'stream' -and $value.Length -eq 0){continue}
        Assert-Dd ($name -cin $names -and !$result.ContainsKey($name)) 'MR_NATIVE_REPORT_FIELD'
        $result[$name]=ConvertFrom-DdJson $value
    }
    Assert-DdMembers $result $names 'MR_NATIVE_REPORT_FIELD'
    $result
}

function Assert-MrAndroidReport($Report,$Context,[string]$Cell,[string]$ApkSha256) {
    Assert-Dd ($Cell -cin @('api30-debug','api30-r8','api37-debug','api37-r8') -and $ApkSha256 -cmatch '^[a-f0-9]{64}$') 'MR_CELL'
    Assert-DdMembers $Report @('multireferenceReport','mainReport','deviceReport','providerReport','pairedKeyUsage','generatedArtifacts','opaqueKeyReport') 'MR_REPORT_MEMBERSHIP'
    $shared=$Report.multireferenceReport
    Assert-DdMembers $shared @('schema','completed','allPassed','count','passed','notExecuted','creationCalls','verificationCalls','operations','explicitConstructorChecks','trust','profile','releaseQualified','observations','cases','hostObservationsSha256','classesJarSha256','sharedSourceManifestSha256','matrixSha256') 'MR_SHARED_MEMBERSHIP'
    Assert-Dd ($shared.schema -ceq 'multireference-actual-android-probe-v1' -and (Test-DdTrue $shared.completed) -and (Test-DdTrue $shared.allPassed)) 'MR_TOTALS'
    foreach($pair in @(@('count',89),@('passed',89),@('notExecuted',0),@('creationCalls',71),@('verificationCalls',75),@('operations',146),@('explicitConstructorChecks',2))){Assert-Dd ((Test-DdInteger $shared[$pair[0]]) -and $shared[$pair[0]] -eq $pair[1]) 'MR_TOTALS'}
    foreach($name in @('hostObservationsSha256','classesJarSha256','sharedSourceManifestSha256','matrixSha256')){Assert-Dd ($shared[$name] -is [string] -and $shared[$name] -ceq $Context.binding[$name]) 'MR_BINDING'}
    Assert-Dd ($shared.trust -ceq 'NOT_ASSESSED' -and $shared.profile -ceq 'NOT_ASSESSED' -and (Test-DdFalse $shared.releaseQualified)) 'MR_SCOPE'
    $wire=Read-DdEncoded $shared.observations 131072 'MR_OBSERVATION_ENCODING'
    $rows=Assert-MrWire $wire $Context 'ANDROID'
    Assert-Dd ($shared.cases -is [Array] -and $shared.cases.Count -eq 89) 'MR_ROW_COUNT'
    for($index=0;$index -lt 89;$index++){
        $row=$shared.cases[$index];$expected=$rows[$index]
        Assert-DdMembers $row @('id','status','creationCalls','verificationCalls','constructorChecks','details') 'MR_ROW_MEMBERSHIP'
        Assert-Dd ($row.id -is [string] -and $row.id -ceq $expected.id) 'MR_ROW_ID'
        Assert-Dd ($row.status -is [string] -and $row.status -ceq 'PASS') 'MR_ROW_STATUS'
        foreach($name in @('creationCalls','verificationCalls','constructorChecks')){Assert-Dd ((Test-DdInteger $row[$name]) -and $row[$name] -eq $expected[$name]) 'MR_ROW_COUNTS'}
        Assert-Dd ($row.details -is [Array] -and @($row.details|Where-Object{$_ -isnot [string]}).Count -eq 0 -and ($row.details -join '|') -ceq ($expected.details -join '|')) 'MR_ROW_DETAILS'
    }
    $main=$Report.mainReport
    Assert-DdMembers $main @('completed','allPassed','mainScope','sharedCaseContinuationsOnMain','privateCancellationWitness','publicWorkerWitness','scope') 'MR_MAIN'
    Assert-Dd ((Test-DdTrue $main.completed) -and (Test-DdTrue $main.allPassed) -and $main.mainScope -ceq 'ANDROID_MAIN' -and (Test-DdInteger $main.sharedCaseContinuationsOnMain) -and $main.sharedCaseContinuationsOnMain -eq 89 -and $main.scope -ceq 'ENTRY_RESUMPTION_AND_OBSERVED_CALLBACKS_NOT_TRANSITIVE_PROVIDER_PURITY') 'MR_MAIN'
    foreach($pair in @(@('privateCancellationWitness','F04'),@('publicWorkerWitness','F11'))){
        $details=@($rows|Where-Object id -CEQ $pair[1])[0].details
        Assert-Dd ($main[$pair[0]] -is [Array] -and @($main[$pair[0]]|Where-Object{$_ -isnot [string]}).Count -eq 0 -and ($main[$pair[0]] -join '|') -ceq ($details -join '|')) 'MR_MAIN_WITNESS'
    }
    $device=$Report.deviceReport;$api=if($Cell.StartsWith('api30',[StringComparison]::Ordinal)){30}else{37}
    Assert-DdMembers $device @('schema','completed','allPassed','cell','api','abi','debuggable','installedApkSha256','fingerprint') 'MR_DEVICE'
    Assert-Dd ($device.schema -ceq 'multireference-actual-android-device-v1' -and (Test-DdTrue $device.completed) -and (Test-DdTrue $device.allPassed) -and $device.cell -ceq $Cell -and (Test-DdInteger $device.api) -and $device.api -eq $api -and $device.abi -ceq 'x86_64' -and $device.debuggable -is [bool] -and $device.debuggable -eq $Cell.EndsWith('debug',[StringComparison]::Ordinal)) 'MR_DEVICE'
    Assert-Dd ($device.installedApkSha256 -ceq $ApkSha256 -and $device.fingerprint -is [string] -and $device.fingerprint.Length -gt 0 -and $device.fingerprint.Length -le 4096 -and !$device.fingerprint.Contains("`n")) 'MR_DEVICE_APK'
    $provider=$Report.providerReport
    Assert-DdMembers $provider @('completed','allPassed','identityAndOrderUnchanged') 'MR_PROVIDER'
    Assert-Dd ((Test-DdTrue $provider.completed) -and (Test-DdTrue $provider.allPassed) -and (Test-DdTrue $provider.identityAndOrderUnchanged)) 'MR_PROVIDER'
    $usage=Read-DdEncoded $Report.pairedKeyUsage 8192 'MR_KEY_USAGE'
    Assert-Dd ($usage -ceq $Context.usage) 'MR_KEY_USAGE'
    $artifacts=$Report.generatedArtifacts
    Assert-DdMembers $artifacts @('schema','portable','opaque','originalCaptures','opaqueSupplements','portableReferences','opaqueReferences','privateKeyMaterialIncluded','independentFullXmlVerification') 'MR_CAPTURE_HEADER'
    Assert-Dd ($artifacts.schema -ceq 'multireference-android-generated-public-fixtures-v1' -and (Test-DdFalse $artifacts.privateKeyMaterialIncluded) -and $artifacts.independentFullXmlVerification -ceq 'PENDING') 'MR_CAPTURE_SCOPE'
    foreach($pair in @(@('originalCaptures',29),@('opaqueSupplements',1),@('portableReferences',71),@('opaqueReferences',2))){Assert-Dd ((Test-DdInteger $artifacts[$pair[0]]) -and $artifacts[$pair[0]] -eq $pair[1]) 'MR_CAPTURE_SCOPE'}
    $portable=Read-MrArchive $artifacts.portable $Context 'portable';$opaque=Read-MrArchive $artifacts.opaque $Context 'opaque'
    $origin=$Report.opaqueKeyReport
    Assert-DdMembers $origin @('schema','completed','allPassed','keyGeneratorProvider','keyStoreProvider','algorithm','bits','ownedAlias','ownedAliasDeleted','privateEncodingUnavailable','publicKeySha256','privateKeyClass','privateOriginProof') 'MR_KEYSTORE_ORIGIN'
    Assert-Dd ($origin.schema -ceq 'multireference-actual-android-keystore-origin-v1' -and (Test-DdTrue $origin.completed) -and (Test-DdTrue $origin.allPassed) -and $origin.keyGeneratorProvider -ceq 'AndroidKeyStore' -and $origin.keyStoreProvider -ceq 'AndroidKeyStore' -and $origin.algorithm -ceq 'RSA' -and (Test-DdInteger $origin.bits) -and $origin.bits -eq 2048 -and $origin.ownedAlias -cmatch '^kxs-multireference-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -and (Test-DdTrue $origin.ownedAliasDeleted) -and (Test-DdTrue $origin.privateEncodingUnavailable) -and $origin.privateOriginProof -ceq 'ACTUAL_ANDROID_KEYSTORE_GENERATION_NOT_INFERRED_FROM_SPKI') 'MR_KEYSTORE_ORIGIN'
    Assert-Dd ($origin.publicKeySha256 -ceq (Get-DdHash ([byte[]]$opaque.files['K01/public-key.x509'])) -and $origin.privateKeyClass -is [string] -and $origin.privateKeyClass -cmatch '^android[.]security[.]keystore(?:2)?[.]AndroidKeyStoreRSAPrivateKey$') 'MR_KEYSTORE_ORIGIN'
    @{rows=$rows;wire=$wire;usage=$usage;portable=$portable;opaque=$opaque;assessment=@{schema='multireference-android-report-readback-v1';passed=$true;cell=$Cell;sharedCases=88;actualKeystoreCase='K01';creationCalls=71;verificationCalls=75;operations=146;explicitConstructorChecks=2;portableFiles=87;opaqueFiles=3;captureReferences=73;mainContinuationObservations=89;independentFullXmlVerification='PENDING';trust='NOT_ASSESSED';releaseQualified=$false;nativeLineage='REQUIRED_SEPARATELY'}}
}
