# Strict read-only report admission. Does not execute the product or grant native lineage by itself.
. "$PSScriptRoot/Detached-CaptureFunctions.ps1"
function Assert-DdAndroidReport($Report,$Context,[string]$Cell,[string]$ApkSha256) {
    Assert-Dd ($Cell -cin @('api30-debug','api30-r8','api37-debug','api37-r8') -and $ApkSha256 -cmatch '^[a-f0-9]{64}$') 'DD_CELL'
    Assert-DdMembers $Report @('detachedReport','mainReport','deviceReport','providerReport','pairedKeyUsage','generatedArtifacts') 'DD_REPORT_MEMBERSHIP'
    $shared=$Report.detachedReport
    Assert-DdMembers $shared @('schema','completed','allPassed','count','passed','notExecuted','cases','observations','operations','resolverCalls','deliveries','explicitConstructorChecks','trust','profile','releaseQualified','keystoreRule','hostObservationsSha256','classesJarSha256','sharedSourceManifestSha256','matrixSha256') 'DD_SHARED_MEMBERSHIP'
    Assert-Dd ($shared.schema -ceq 'detached-actual-android-probe-v1' -and (Test-DdTrue $shared.completed) -and (Test-DdTrue $shared.allPassed)) 'DD_TOTALS'
    foreach($pair in @(@('count',192),@('passed',192),@('notExecuted',0),@('operations',292),@('resolverCalls',126),@('deliveries',119),@('explicitConstructorChecks',3))){Assert-Dd ((Test-DdInteger $shared[$pair[0]]) -and $shared[$pair[0]] -eq $pair[1]) 'DD_TOTALS'}
    $binding=$Context.binding
    foreach($name in @('hostObservationsSha256','classesJarSha256','sharedSourceManifestSha256','matrixSha256')){Assert-Dd ($shared[$name] -is [string] -and $shared[$name] -ceq $binding[$name]) 'DD_BINDING'}
    Assert-Dd ($shared.trust -ceq 'NOT_ASSESSED' -and $shared.profile -ceq 'NOT_ASSESSED' -and (Test-DdFalse $shared.releaseQualified) -and $shared.keystoreRule -ceq 'DD192_REQUIRES_ACTUAL_OPAQUE_ANDROID_RSA2048') 'DD_SCOPE'
    $wire=Read-DdEncoded $shared.observations 131072 'DD_OBSERVATION_ENCODING'
    $rows=Assert-DdWire $wire $Context.expected 'ANDROID'
    Assert-Dd ($shared.explicitConstructorChecks -eq (Get-DetachedExplicitConstructorChecks $rows)) 'DD_CONSTRUCTOR_CHECKS'
    Assert-Dd ($shared.cases -is [Array] -and $shared.cases.Count -eq 192) 'DD_ROWS_COUNT'
    for($i=0;$i -lt 192;$i++){
        $row=$shared.cases[$i];$expected=$rows[$i]
        Assert-DdMembers $row @('id','status','observation','operations','resolverCalls','deliveries','details') 'DD_ROW_MEMBERSHIP'
        Assert-Dd ($row.id -is [string] -and $row.id -ceq $expected.id) 'DD_ROW_ID'
        Assert-Dd ($row.status -is [string] -and $row.status -ceq 'PASS') 'DD_ROW_STATUS'
        Assert-Dd ($row.observation -is [string] -and $row.observation -ceq $expected.observation) 'DD_ROW_OBSERVATION'
        foreach($name in @('operations','resolverCalls','deliveries')){Assert-Dd ((Test-DdInteger $row[$name]) -and $row[$name] -eq $expected[$name]) 'DD_ROW_COUNTS'}
        if($row.id -ceq 'DD185'){Assert-DdPrivateWorkerDetails $row.details}
        Assert-Dd ($row.details -is [Array] -and @($row.details | Where-Object { $_ -isnot [string] }).Count -eq 0 -and ($row.details -join '|') -ceq ($expected.details -join '|')) 'DD_ROW_DETAILS'
        if($row.id -cnotin @('DD190','DD191','DD192')){Assert-Dd (($row.details -join '|') -ceq ($Context.hostRows[$i].details -join '|')) 'DD_ROW_DETAILS'}
        if($row.id -ceq 'DD192'){Assert-Dd ($row.details.Count -eq 0) 'DD_ROW_DETAILS'}
    }
    $main=$Report.mainReport
    Assert-DdMembers $main @('completed','allPassed','sharedCaseContinuationsOnMain','mainScope','workerPrivateMetadataReads','workerPublicMetadataReads','workerResolverCalls','cancelledResolverCalls','cancelledResolverDeliveries','cancellationCases','scope') 'DD_MAIN'
    Assert-Dd ((Test-DdTrue $main.completed) -and (Test-DdTrue $main.allPassed) -and (Test-DdInteger $main.sharedCaseContinuationsOnMain) -and $main.sharedCaseContinuationsOnMain -eq 192 -and $main.mainScope -ceq 'ANDROID_MAIN' -and $main.scope -ceq 'ENTRY_RESUMPTION_AND_OBSERVED_CALLBACKS_NOT_TRANSITIVE_PROVIDER_PURITY') 'DD_MAIN'
    Assert-Dd ((Test-DdInteger $main.workerPrivateMetadataReads) -and $main.workerPrivateMetadataReads -eq 1 -and [string]$main.workerPrivateMetadataReads -ceq $rows[184].details[3].Substring('PRIVATE_READS='.Length)) 'DD_MAIN'
    Assert-Dd ((Test-DdInteger $main.workerPublicMetadataReads) -and $main.workerPublicMetadataReads -gt 0 -and [string]$main.workerPublicMetadataReads -ceq $rows[189].details[-1].Substring('PUBLIC_READS='.Length)) 'DD_MAIN_PUBLIC_WORKER'
    foreach($pair in @(@('workerResolverCalls',1),@('cancelledResolverCalls',1),@('cancelledResolverDeliveries',0))){Assert-Dd ((Test-DdInteger $main[$pair[0]]) -and $main[$pair[0]] -eq $pair[1]) 'DD_MAIN'}
    Assert-Dd ($main.cancellationCases -is [Array] -and ($main.cancellationCases -join ',') -ceq 'DD181,DD182,DD183,DD184,DD185,DD186,DD191') 'DD_CANCELLATION'
    $device=$Report.deviceReport
    Assert-DdMembers $device @('schema','completed','allPassed','cell','api','abi','debuggable','installedApkSha256','fingerprint') 'DD_DEVICE'
    $api=if($Cell.StartsWith('api30',[StringComparison]::Ordinal)){30}else{37}
    Assert-Dd ($device.schema -ceq 'detached-actual-android-device-v1' -and (Test-DdTrue $device.completed) -and (Test-DdTrue $device.allPassed) -and $device.cell -ceq $Cell -and (Test-DdInteger $device.api) -and $device.api -eq $api -and $device.abi -ceq 'x86_64' -and $device.debuggable -is [bool] -and $device.debuggable -eq $Cell.EndsWith('debug',[StringComparison]::Ordinal)) 'DD_DEVICE'
    Assert-Dd ($device.installedApkSha256 -ceq $ApkSha256) 'DD_DEVICE_APK'
    Assert-Dd ($device.fingerprint -is [string] -and $device.fingerprint.Length -gt 0 -and $device.fingerprint.Length -le 4096 -and !$device.fingerprint.Contains("`n")) 'DD_DEVICE'
    $provider=$Report.providerReport
    Assert-DdMembers $provider @('completed','allPassed','identityAndOrderUnchanged') 'DD_PROVIDER'
    Assert-Dd ((Test-DdTrue $provider.completed) -and (Test-DdTrue $provider.allPassed) -and (Test-DdTrue $provider.identityAndOrderUnchanged)) 'DD_PROVIDER'
    $usage=Read-DdEncoded $Report.pairedKeyUsage 8192 'DD_KEY_USAGE'
    Assert-Dd ($usage -ceq $Context.usage) 'DD_KEY_USAGE'
    $artifacts=$Report.generatedArtifacts
    Assert-DdMembers $artifacts @('schema','portable','opaque','originalCaptures','opaqueSupplements','privateKeyMaterialIncluded','independentFullXmlVerification') 'DD_CAPTURE_HEADER'
    Assert-Dd ($artifacts.schema -ceq 'detached-android-generated-public-fixtures-v1' -and (Test-DdInteger $artifacts.originalCaptures) -and $artifacts.originalCaptures -eq 40 -and (Test-DdInteger $artifacts.opaqueSupplements) -and $artifacts.opaqueSupplements -eq 1 -and (Test-DdFalse $artifacts.privateKeyMaterialIncluded) -and $artifacts.independentFullXmlVerification -ceq 'PENDING') 'DD_CAPTURE_SCOPE'
    $portable=Read-DdArchive $artifacts.portable $Context 'portable';$opaque=Read-DdArchive $artifacts.opaque $Context 'opaque'
    @{rows=$rows;wire=$wire;usage=$usage;portable=$portable;opaque=$opaque;assessment=@{schema='detached-android-report-readback-v1';passed=$true;cell=$Cell;sharedCases=192;hostSharedCases=191;actualKeystoreCase='DD192';operations=292;resolverCalls=126;deliveries=119;explicitConstructorChecks=(Get-DetachedExplicitConstructorChecks $rows);originalPublicCaptures=40;portableFiles=160;opaquePublicFiles=4;mainContinuationObservations=192;independentFullXmlVerification='PENDING';trust='NOT_ASSESSED';hardwareOrPhysicalDeviceQualification='NOT_CLAIMED';releaseQualified=$false}}
}
