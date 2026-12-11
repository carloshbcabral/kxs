. "$PSScriptRoot/Append-NativeFunctions.ps1"
function Get-AppendTransportMutations {
    return @(
    @{id='WRONG_COUNTS';change={$args[0].appendReport.operations=85}},
    @{id='NUMERIC_STRING';change={$args[0].appendReport.count='43'}},
    @{id='MAIN_FALSE';change={$args[0].mainReport.mainScope='HOST_MAIN_SURROGATE'}},
    @{id='CANCELLATION_CHANGED';change={$args[0].mainReport.privateCancellationWitness=@('CHANGED')}},
    @{id='WRONG_APK';change={$args[0].deviceReport.installedApkSha256=('f'*64)}},
    @{id='PROVIDER_CHANGED';change={$args[0].providerReport.identityAndOrderUnchanged=$false}},
    @{id='ALIAS_NOT_DELETED';change={$args[0].opaqueKeyReport.ownedAliasDeleted=$false}},
    @{id='WRONG_KEY_HASH';change={$args[0].opaqueKeyReport.publicKeySha256=('f'*64)}},
    @{id='CAPTURE_CHANGED';change={$args[0].generatedArtifacts.opaque.sha256=('f'*64)}},
    @{id='MISSING_FIELD';change={$args[0].Remove('deviceReport')|Out-Null}},
    @{id='DUPLICATE_FIELD';wire='DUPLICATE_FIELD'},
    @{id='UNKNOWN_FIELD';wire='UNKNOWN_FIELD'},
    @{id='DUPLICATE_JSON_KEY';wire='DUPLICATE_JSON_KEY'},
    @{id='FAILURE_TERMINAL';wire='FAILURE_TERMINAL'}
)
}
function Bundle-AppendReport($Report){$lines=@(foreach($entry in $Report.GetEnumerator()){'INSTRUMENTATION_RESULT: '+$entry.Key+'='+($entry.Value|ConvertTo-Json -Depth 24 -Compress)});(($lines+@('INSTRUMENTATION_CODE: -1'))-join "`n")+"`n"}
function Test-AppendTransportSet($Report,$Context,[string]$Cell,[string]$ApkSha256){
    $null=Assert-AppendAndroidReportData $Report $Context $Cell $ApkSha256
    $mutations=Get-AppendTransportMutations
    Ar-Require ($mutations.Count -eq 14) 'APPEND_TRANSPORT_MATRIX_FOURTEEN'
    $results=@(foreach($mutation in $mutations){
        $copy=$Report|ConvertTo-Json -Depth 24|ConvertFrom-Json -AsHashtable -DateKind String
        if($mutation.ContainsKey('change')){& $mutation.change $copy}
        $text=Bundle-AppendReport $copy
        if($mutation.ContainsKey('wire')){switch($mutation.wire){
            'DUPLICATE_FIELD'{$text='INSTRUMENTATION_RESULT: deviceReport='+($copy.deviceReport|ConvertTo-Json -Depth 12 -Compress)+"`n"+$text}
            'UNKNOWN_FIELD'{$text="INSTRUMENTATION_RESULT: unknown={}`n"+$text}
            'DUPLICATE_JSON_KEY'{$text=$text.Replace('INSTRUMENTATION_RESULT: deviceReport={','INSTRUMENTATION_RESULT: deviceReport={"schema":"duplicate",')}
            'FAILURE_TERMINAL'{$text=$text.Replace('INSTRUMENTATION_CODE: -1','INSTRUMENTATION_CODE: 0')}
        }}
        $rejected=$false;try{$parsed=Read-AppendNativeBundle $text;$null=Assert-AppendAndroidReportData $parsed $Context $Cell $ApkSha256}catch{$rejected=$true}
        Ar-Require $rejected ('APPEND_TRANSPORT_NOT_REJECTED_'+$mutation.id)
        @{id=$mutation.id;rejected=$true;nativeProcessesStarted=0}
    })
    $results
}
