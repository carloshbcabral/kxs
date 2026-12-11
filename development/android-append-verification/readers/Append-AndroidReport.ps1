Set-StrictMode -Version Latest
. "$PSScriptRoot/Read-AppendProbe.ps1"
. "$PSScriptRoot/Read-AppendCaptures.ps1"
function Ar-Require([bool]$Condition,[string]$Code){if(!$Condition){throw $Code}}
function Ar-True($Value){$Value -is [bool] -and $Value}
function Ar-Integer($Value){$Value -is [int] -or $Value -is [long]}
function Ar-Members($Value,[string[]]$Expected,[string]$Code){Ar-Require ($Value -is [Collections.IDictionary]) $Code;$actual=@($Value.GetEnumerator()|ForEach-Object Key);Ar-Require ($actual.Count -eq $Expected.Count -and (($actual|Sort-Object -CaseSensitive)-join '|') -ceq (($Expected|Sort-Object -CaseSensitive)-join '|')) $Code}
function Ar-VisitJson([System.Text.Json.JsonElement]$Element,[ref]$Visited){
    $Visited.Value++;Ar-Require ($Visited.Value -le 20000) 'APPEND_REPORT_JSON_NODES'
    switch($Element.ValueKind){
        ([System.Text.Json.JsonValueKind]::Object){$names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);foreach($property in $Element.EnumerateObject()){Ar-Require ($property.Name.Length -le 128 -and $names.Add($property.Name)) 'APPEND_REPORT_JSON_DUPLICATE_KEY';Ar-VisitJson $property.Value $Visited}}
        ([System.Text.Json.JsonValueKind]::Array){Ar-Require ($Element.GetArrayLength() -le 512) 'APPEND_REPORT_JSON_ARRAY';foreach($value in $Element.EnumerateArray()){Ar-VisitJson $value $Visited}}
        ([System.Text.Json.JsonValueKind]::String){Ar-Require ($Element.GetString().Length -le 524288) 'APPEND_REPORT_JSON_STRING'}
    }
}
function Convert-AppendReportJson([string]$Text){
    Ar-Require ($Text.Length -gt 0 -and $Text.Length -le 2097152) 'APPEND_REPORT_JSON_LIMIT'
    $options=[System.Text.Json.JsonDocumentOptions]::new();$options.MaxDepth=24;$options.AllowTrailingCommas=$false;$options.CommentHandling=[System.Text.Json.JsonCommentHandling]::Disallow
    $doc=[System.Text.Json.JsonDocument]::Parse($Text,$options)
    try{$visited=0;Ar-VisitJson $doc.RootElement ([ref]$visited)}finally{$doc.Dispose()}
    ConvertFrom-Json -InputObject $Text -AsHashtable -DateKind String -Depth 24
}
function Read-AppendNativeBundle([string]$Text){
    Ar-Require ($Text.Length -gt 0 -and $Text.Length -le 2097152) 'APPEND_NATIVE_BUNDLE_BOUND'
    $text=$Text.Replace("`r`n","`n");Ar-Require (!$text.Contains("`r")) 'APPEND_NATIVE_BUNDLE_ENDING'
    $names=@('appendReport','mainReport','deviceReport','providerReport','pairedKeyUsage','generatedArtifacts','opaqueKeyReport');$result=@{};$terminals=0
    foreach($line in $text.Split([char]10)){
        if($line -ceq ''){continue}
        if($line -ceq 'INSTRUMENTATION_CODE: -1'){$terminals++;continue}
        if($line -ceq 'INSTRUMENTATION_RESULT: stream='){continue}
        Ar-Require ($line -cmatch '^INSTRUMENTATION_RESULT: ([A-Za-z][A-Za-z0-9]*)=(.*)$') 'APPEND_NATIVE_BUNDLE_LINE'
        $name=$Matches[1];$value=$Matches[2];Ar-Require ($name -cin $names -and !$result.ContainsKey($name)) 'APPEND_NATIVE_BUNDLE_FIELD'
        $result[$name]=Convert-AppendReportJson $value
    }
    Ar-Require ($terminals -eq 1) 'APPEND_NATIVE_BUNDLE_TERMINAL';Ar-Members $result $names 'APPEND_NATIVE_BUNDLE_MEMBERS';$result
}
function Ar-Encoded($Value,[int]$Limit){
    Ar-Members $Value @('encoding','bytes','sha256','base64') 'APPEND_REPORT_ENCODING_MEMBERS'
    Ar-Require ($Value.encoding -ceq 'UTF8_BASE64' -and (Ar-Integer $Value.bytes) -and $Value.bytes -gt 0 -and $Value.bytes -le $Limit -and $Value.sha256 -cmatch '^[a-f0-9]{64}$' -and $Value.base64 -is [string]) 'APPEND_REPORT_ENCODING'
    $bytes=[Convert]::FromBase64String($Value.base64);Ar-Require ($bytes.Length -eq $Value.bytes -and [Convert]::ToBase64String($bytes) -ceq $Value.base64 -and [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($bytes)) -ceq $Value.sha256) 'APPEND_REPORT_ENCODING_BYTES'
    [Text.UTF8Encoding]::new($false,$true).GetString($bytes)
}
function Assert-AppendAndroidReportData($Report,$Context,[string]$Cell,[string]$ExpectedApkSha256){
    Ar-Require ($Cell -cin @('api30-debug','api30-r8','api37-debug','api37-r8') -and $ExpectedApkSha256 -cmatch '^[a-f0-9]{64}$') 'APPEND_REPORT_CELL'
    Ar-Members $Report @('appendReport','mainReport','deviceReport','providerReport','pairedKeyUsage','generatedArtifacts','opaqueKeyReport') 'APPEND_REPORT_FIELDS'
    $shared=$Report.appendReport
    Ar-Members $shared @('schema','completed','allPassed','count','passed','notExecuted','creationCalls','verificationCalls','operations','explicitConstructorChecks','trust','profile','releaseQualified','observations','cases','hostObservationsSha256','classesJarSha256','sharedSourceManifestSha256','matrixSha256') 'APPEND_REPORT_SHARED_MEMBERS'
    foreach($name in @('count','passed','notExecuted','creationCalls','verificationCalls','operations','explicitConstructorChecks')){Ar-Require (Ar-Integer $shared[$name]) 'APPEND_REPORT_INTEGER'}
    Ar-Require ($shared.cases -is [Array] -and $shared.cases.Count -eq 43) 'APPEND_REPORT_CASES'
    foreach($row in $shared.cases){Ar-Members $row @('id','status','creationCalls','verificationCalls','constructorChecks','details') 'APPEND_REPORT_ROW_MEMBERS';foreach($name in @('creationCalls','verificationCalls','constructorChecks')){Ar-Require (Ar-Integer $row[$name]) 'APPEND_REPORT_ROW_INTEGER'};Ar-Require ($row.details -is [Array] -and @($row.details|Where-Object {$_ -isnot [string]}).Count -eq 0) 'APPEND_REPORT_ROW_DETAILS'}
    $wire=Ar-Encoded $shared.observations 32768
    $facts=Assert-AppendProbe $shared $Context.binding $Context.matrix $Context.hostWire
    $main=$Report.mainReport
    Ar-Members $main @('completed','allPassed','mainScope','sharedCaseContinuationsOnMain','privateCancellationWitness','publicWorkerWitness','scope') 'APPEND_REPORT_MAIN_MEMBERS'
    Ar-Require ((Ar-True $main.completed) -and (Ar-True $main.allPassed) -and $main.mainScope -ceq 'ANDROID_MAIN' -and (Ar-Integer $main.sharedCaseContinuationsOnMain) -and $main.sharedCaseContinuationsOnMain -eq 43 -and $main.scope -ceq 'ENTRY_RESUMPTION_AND_OBSERVED_CALLBACKS_NOT_TRANSITIVE_PROVIDER_PURITY') 'APPEND_REPORT_MAIN'
    foreach($pair in @(@('privateCancellationWitness','Q05'),@('publicWorkerWitness','Q07'))){$row=@($shared.cases|Where-Object id -CEQ $pair[1]);Ar-Require ($row.Count -eq 1 -and $main[$pair[0]] -is [Array] -and ($main[$pair[0]]-join '|') -ceq ($row[0].details-join '|')) 'APPEND_REPORT_MAIN_WITNESS'}
    $device=$Report.deviceReport;$api=if($Cell.StartsWith('api30',[StringComparison]::Ordinal)){30}else{37}
    Ar-Members $device @('schema','completed','allPassed','cell','api','abi','debuggable','installedApkSha256','fingerprint') 'APPEND_REPORT_DEVICE_MEMBERS'
    Ar-Require ($device.schema -ceq 'append-actual-android-device-v1' -and (Ar-True $device.completed) -and (Ar-True $device.allPassed) -and $device.cell -ceq $Cell -and (Ar-Integer $device.api) -and $device.api -eq $api -and $device.abi -ceq 'x86_64' -and $device.debuggable -is [bool] -and $device.debuggable -eq $Cell.EndsWith('debug',[StringComparison]::Ordinal) -and $device.installedApkSha256 -ceq $ExpectedApkSha256) 'APPEND_REPORT_DEVICE'
    Ar-Require ($device.fingerprint -is [string] -and $device.fingerprint.Length -gt 0 -and $device.fingerprint.Length -le 4096 -and !$device.fingerprint.Contains("`n") -and !$device.fingerprint.Contains("`r")) 'APPEND_REPORT_FINGERPRINT'
    Ar-Members $Report.providerReport @('completed','allPassed','identityAndOrderUnchanged') 'APPEND_REPORT_PROVIDER_MEMBERS';foreach($name in @('completed','allPassed','identityAndOrderUnchanged')){Ar-Require (Ar-True $Report.providerReport[$name]) 'APPEND_REPORT_PROVIDERS'}
    $usage=Ar-Encoded $Report.pairedKeyUsage 8192;Ar-Require ($usage -ceq $Context.usage) 'APPEND_REPORT_KEY_USAGE'
    $artifacts=$Report.generatedArtifacts;Ar-Members $artifacts @('schema','portable','opaque','originalCaptures','opaqueSupplements','portableReferences','opaqueReferences','privateKeyMaterialIncluded','independentFullXmlVerification') 'APPEND_REPORT_CAPTURE_MEMBERS'
    foreach($name in @('originalCaptures','opaqueSupplements','portableReferences','opaqueReferences')){Ar-Require (Ar-Integer $artifacts[$name]) 'APPEND_REPORT_CAPTURE_INTEGER'}
    foreach($archive in @($artifacts.portable,$artifacts.opaque)){Ar-Members $archive @('count','bytes','sha256','entries','zipBase64') 'APPEND_REPORT_ARCHIVE_MEMBERS';Ar-Require ((Ar-Integer $archive.count) -and (Ar-Integer $archive.bytes) -and $archive.entries -is [Array]) 'APPEND_REPORT_ARCHIVE_TYPES';foreach($entry in $archive.entries){Ar-Members $entry @('name','bytes','sha256') 'APPEND_REPORT_ARCHIVE_ENTRY_MEMBERS';Ar-Require ((Ar-Integer $entry.bytes) -and $entry.name -is [string] -and $entry.sha256 -is [string]) 'APPEND_REPORT_ARCHIVE_ENTRY_TYPES'}}
    $captures=Assert-AppendCaptureReport $artifacts $Context.portableIds
    $origin=$Report.opaqueKeyReport
    Ar-Members $origin @('schema','completed','allPassed','keyGeneratorProvider','keyStoreProvider','algorithm','bits','ownedAlias','ownedAliasDeleted','privateEncodingUnavailable','publicKeySha256','privateKeyClass','privateOriginProof') 'APPEND_REPORT_KEY_ORIGIN_MEMBERS'
    Ar-Require ($origin.schema -ceq 'append-actual-android-keystore-origin-v1' -and (Ar-True $origin.completed) -and (Ar-True $origin.allPassed) -and $origin.keyGeneratorProvider -ceq 'AndroidKeyStore' -and $origin.keyStoreProvider -ceq 'AndroidKeyStore' -and $origin.algorithm -ceq 'RSA' -and (Ar-Integer $origin.bits) -and $origin.bits -eq 2048 -and $origin.ownedAlias -cmatch '^kxs-append-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -and (Ar-True $origin.ownedAliasDeleted) -and (Ar-True $origin.privateEncodingUnavailable) -and $origin.privateOriginProof -ceq 'ACTUAL_ANDROID_KEYSTORE_GENERATION_NOT_INFERRED_FROM_SPKI') 'APPEND_REPORT_KEY_ORIGIN'
    $newSpki=[byte[]]$captures.opaque['K01/new-public-key.x509'];Ar-Require ($origin.publicKeySha256 -ceq [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($newSpki)) -and $origin.privateKeyClass -is [string] -and $origin.privateKeyClass -cmatch '^android[.]security[.]keystore(?:2)?[.]AndroidKeyStoreRSAPrivateKey$') 'APPEND_REPORT_KEY_PUBLIC_BINDING'
    @{wire=$wire;usage=$usage;portable=$captures.portable;opaque=$captures.opaque;schema='append-android-report-data-v1';facts=$facts;device=$device;origin=$origin;rows=43;portableFiles=68;opaqueFiles=4;signatures=36;references=70;nativeLineage='REQUIRED_SEPARATELY';independentCrypto='PENDING';releaseQualified=$false}
}
