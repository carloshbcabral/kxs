Set-StrictMode -Version Latest
function Assert-AppendProbe([System.Collections.IDictionary]$Report,[System.Collections.IDictionary]$Binding,[System.Collections.IDictionary]$Matrix,[string]$HostWire) {
    if($Report.schema -cne 'append-actual-android-probe-v1' -or $Report.completed -isnot [bool] -or !$Report.completed -or $Report.allPassed -isnot [bool] -or !$Report.allPassed){throw 'APPEND_ANDROID_REPORT_STATUS'}
    if($Report.count -ne 43 -or $Report.passed -ne 43 -or $Report.notExecuted -ne 0 -or $Report.creationCalls -ne 35 -or $Report.verificationCalls -ne 53 -or $Report.operations -ne 88 -or $Report.explicitConstructorChecks -ne 0){throw 'APPEND_ANDROID_COUNTS'}
    if($Report.trust -cne 'NOT_ASSESSED' -or $Report.profile -cne 'NOT_ASSESSED' -or $Report.releaseQualified -isnot [bool] -or $Report.releaseQualified){throw 'APPEND_ANDROID_SCOPE'}
    foreach($name in @('hostObservationsSha256','classesJarSha256','sharedSourceManifestSha256','matrixSha256')){if($Binding[$name] -cnotmatch '^[a-f0-9]{64}$' -or $Report[$name] -cne $Binding[$name]){throw 'APPEND_ANDROID_BINDING'}}
    if($Matrix.schema -cne 'same-document-second-signature-shared-matrix-v1' -or $Matrix.cases.Count -ne 42){throw 'APPEND_ANDROID_MATRIX'}
    $hostLines=$HostWire.TrimEnd([char]10).Split([char]10)
    if($HostWire.Contains("`r") -or !$HostWire.EndsWith("`n",[StringComparison]::Ordinal) -or $hostLines.Count -ne 43){throw 'APPEND_ANDROID_HOST_WIRE'}
    $wire=$Report.observations
    if($wire.encoding -cne 'UTF8_BASE64' -or $wire.bytes -le 0 -or $wire.bytes -gt 32768){throw 'APPEND_ANDROID_WIRE_LIMIT'}
    $bytes=[Convert]::FromBase64String($wire.base64)
    if($bytes.Length -ne $wire.bytes -or [Convert]::ToBase64String($bytes) -cne $wire.base64 -or [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($bytes)) -cne $wire.sha256){throw 'APPEND_ANDROID_WIRE_BYTES'}
    $text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)
    if($text.Contains("`r") -or !$text.EndsWith("`n",[StringComparison]::Ordinal)){throw 'APPEND_ANDROID_WIRE_ENDING'}
    $lines=$text.TrimEnd([char]10).Split([char]10)
    if($lines.Count -ne 43 -or $Report.cases.Count -ne 43){throw 'APPEND_ANDROID_ROWS'}
    $creation=0;$verification=0
    for($index=0;$index -lt 43;$index++){
        $fields=$lines[$index].Split([char]9)
        if($fields.Count -ne 7){throw 'APPEND_ANDROID_WIRE_FIELDS'}
        $id=if($index -eq 42){'K01'}else{$Matrix.cases[$index].id}
        $c=if($index -eq 42){1}else{$Matrix.cases[$index].creationCalls}
        $v=if($index -eq 42){2}else{$Matrix.cases[$index].verificationCalls}
        if($fields[0] -cne $id -or $fields[1] -cne 'PASS' -or $fields[2] -cne [string]$c -or $fields[3] -cne [string]$v -or $fields[4] -cne '0' -or $fields[5] -cne [string]($c+$v)){throw 'APPEND_ANDROID_WIRE_IDENTITY_COUNTS'}
        $case=$Report.cases[$index]
        if($case.id -cne $id -or $case.status -cne 'PASS' -or $case.creationCalls -ne $c -or $case.verificationCalls -ne $v -or $case.constructorChecks -ne 0 -or ($case.details -join '|') -cne $fields[6]){throw 'APPEND_ANDROID_JSON_WIRE_IDENTITY'}
        switch -CaseSensitive ($id){
            'Q05' { $expected='ENTRY_MAIN=true|PRIVATE_METADATA_WORKER=true|RESUMED_MAIN=true|PRIVATE_READS=1|EXPORT_READS=0|SAME_CANCELLATION=true';if($fields[6] -cne $expected){throw 'APPEND_ANDROID_CANCELLATION'} }
            'Q07' { if($fields[6] -cnotmatch '^ANDROID_MAIN[|]ENTRY_MAIN=true[|]RESUMED_MAIN=true[|]PUBLIC_READS=[1-9][0-9]*[|]PAYLOAD_READ_DISPATCHED=true[|]ORIGINAL_NATIVE_PRIVATE_HANDLE=true$'){throw 'APPEND_ANDROID_MAIN_WORKER'} }
            'K01' { $expected='OLD_PORTABLE_VALID=true|NEW_ANDROID_KEYSTORE_VALID=true|ALL_FOUR_REFERENCES_VALID=true|KEY_ORIGIN_REQUIRES_ACTUAL_PLATFORM_REPORT=true';if($fields[6] -cne $expected){throw 'APPEND_ANDROID_OPAQUE'} }
            default {if($lines[$index] -cne $hostLines[$index]){throw 'APPEND_ANDROID_HOST_EQUIVALENCE'}}
        }
        $creation+=$c;$verification+=$v
    }
    if($creation -ne 35 -or $verification -ne 53){throw 'APPEND_ANDROID_DERIVED_COUNTS'}
    @{schema='append-android-wire-facts-v1';rows=43;creationCalls=$creation;verificationCalls=$verification;publicCalls=88;nativeProvenanceAssessed=$false;deviceAssessed=$false;keyOriginAssessed=$false;cryptoInteropAssessed=$false;productQualified=$false;releaseQualified=$false}
}
