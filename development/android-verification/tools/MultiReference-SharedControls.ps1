# Same predeclared 24/35 matrix on actual host and every Android context.
. "$PSScriptRoot/MultiReference-SharedEnvelope.ps1"
function Get-MrSharedControlRecipes {
    @(
        @{id='SC001';category='POSITIVE';probes=@(@{name='ORIGINAL';accept=$true;reason=$null})},
        @{id='SC002';category='MISSING_ID';probes=@(@{name='MISSING_ID';accept=$false;reason='MR_COMMON_ROWS_COUNT'})},
        @{id='SC003';category='DUPLICATE_ID';probes=@(@{name='DUPLICATE_ID';accept=$false;reason='MR_COMMON_ROW_DUPLICATE'})},
        @{id='SC004';category='UNKNOWN_ID';probes=@(@{name='UNKNOWN_ID';accept=$false;reason='MR_COMMON_ROW_UNKNOWN'})},
        @{id='SC005';category='REORDERED_ROW';probes=@(@{name='REORDERED_ROW';accept=$false;reason='MR_COMMON_ROW_ORDER'})},
        @{id='SC006';category='TYPED_REJECTION';probes=@(@{name='TYPED_REJECTION';accept=$false;reason='MR_COMMON_TYPED_OBSERVATION'})},
        @{id='SC007';category='PLATFORM_KEYSTORE_STATE';probes=@(@{name='PLATFORM_KEYSTORE_STATE';accept=$false;reason='MR_COMMON_PLATFORM_KEYSTORE_STATE'})},
        @{id='SC008';category='PORTABLE_NEX';probes=@(@{name='PORTABLE_NEX';accept=$false;reason='MR_COMMON_ROW_STATUS'})},
        @{id='SC009';category='COMPLETION_STATE';probes=@(@{name='COMPLETED';accept=$false;reason='MR_COMMON_STATE'},@{name='ALL_PASSED';accept=$false;reason='MR_COMMON_STATE'},@{name='RELEASE_QUALIFIED';accept=$false;reason='MR_COMMON_STATE'})},
        @{id='SC010';category='BOOLEAN_TYPE';probes=@(@{name='BOOLEAN_STRING';accept=$false;reason='MR_COMMON_BOOLEAN_TYPE'})},
        @{id='SC011';category='SIGNATURE_CALL_COUNT';probes=@(@{name='SIGNATURE_CALL_COUNT';accept=$false;reason='MR_COMMON_CALL_COUNT'})},
        @{id='SC012';category='EXACT_URI';probes=@(@{name='EXACT_URI';accept=$false;reason='MR_CAPTURE_TARGET_WIRE'})},
        @{id='SC013';category='TARGET_DECLARATION_LENGTH_HASH';probes=@(@{name='TARGET_LENGTH';accept=$false;reason='MR_CAPTURE_ENTRY_HASH'},@{name='TARGET_HASH';accept=$false;reason='MR_CAPTURE_ENTRY_HASH'})},
        @{id='SC014';category='OWNED_TARGETS';probes=@(@{name='OWNED_TARGETS';accept=$false;reason='MR_COMMON_OWNERSHIP'})},
        @{id='SC015';category='XML_KEY_HASH';probes=@(@{name='XML_HASH';accept=$false;reason='MR_CAPTURE_ENTRY_HASH'},@{name='PUBLIC_KEY_HASH';accept=$false;reason='MR_CAPTURE_ENTRY_HASH'})},
        @{id='SC016';category='KEY_ROLE';probes=@(@{name='KEY_ROLE';accept=$false;reason='MR_CAPTURE_KEY'})},
        @{id='SC017';category='MISSING_CAPTURE';probes=@(@{name='MISSING_CAPTURE';accept=$false;reason='MR_CAPTURE_ENVELOPE'})},
        @{id='SC018';category='EXTRA_CAPTURE';probes=@(@{name='EXTRA_CAPTURE';accept=$false;reason='MR_CAPTURE_ENVELOPE'})},
        @{id='SC019';category='CAPTURE_PATH';probes=@(@{name='RENAMED_CAPTURE';accept=$false;reason='MR_CAPTURE_ZIP_NAME'},@{name='TRAVERSAL_CAPTURE';accept=$false;reason='MR_CAPTURE_ZIP_NAME'})},
        @{id='SC020';category='DUPLICATE_ZIP_MEMBER';probes=@(@{name='DUPLICATE_ZIP_MEMBER';accept=$false;reason='MR_CAPTURE_ZIP_NAME'})},
        @{id='SC021';category='MAIN_WORKER';probes=@(@{name='MAIN';accept=$false;reason='MR_COMMON_MAIN'},@{name='WORKER';accept=$false;reason='MR_COMMON_WORKER'},@{name='PUBLIC_WORKER';accept=$false;reason='MR_COMMON_PUBLIC_WORKER'},@{name='PRIVATE_WORKER_WITNESS';accept=$false;reason='MR_COMMON_PRIVATE_WORKER_WITNESS'})},
        @{id='SC022';category='PROVIDER_ORDER';probes=@(@{name='PROVIDER_ORDER';accept=$false;reason='MR_COMMON_PROVIDER'})},
        @{id='SC023';category='CANCELLATION';probes=@(@{name='CANCELLATION';accept=$false;reason='MR_COMMON_CANCELLATION'})},
        @{id='SC024';category='NATIVE_LINEAGE';probes=@(@{name='NATIVE_PID';accept=$false;reason='MR_COMMON_NATIVE_PID'},@{name='NATIVE_LAUNCH';accept=$false;reason='MR_COMMON_NATIVE_LAUNCH'},@{name='NATIVE_ARGUMENT';accept=$false;reason='MR_COMMON_NATIVE_ARGUMENTS'},@{name='NATIVE_TERMINAL';accept=$false;reason='MR_COMMON_NATIVE_TERMINAL'})}
    )
}
function New-MrSharedMutation($Original,[string]$Name,$Context) {
    $value=Copy-MrSharedValue $Original
    switch($Name){
        ORIGINAL {}
        MISSING_ID {$value.rows=@($value.rows|Select-Object -SkipLast 1)}
        DUPLICATE_ID {$value.rows[1].id=$value.rows[0].id}
        UNKNOWN_ID {$value.rows[0].id='UNKNOWN'}
        REORDERED_ROW {$value.rows[0],$value.rows[1]=$value.rows[1],$value.rows[0]}
        TYPED_REJECTION {@($value.rows|Where-Object id -CEQ 'F03')[0].details[0]='SIGNATURE.KEY_TYPE'}
        PLATFORM_KEYSTORE_STATE {$value.rows[-1].status=if($value.source.platform -ceq 'HOST'){'PASS'}else{'NOT_EXECUTED_PLATFORM_CAPABILITY'}}
        PORTABLE_NEX {$value.rows[1].status='NOT_EXECUTED_PLATFORM_CAPABILITY'}
        COMPLETED {$value.state.completed=!$value.state.completed}
        ALL_PASSED {$value.state.allPassed=!$value.state.allPassed}
        RELEASE_QUALIFIED {$value.state.releaseQualified=$true}
        BOOLEAN_STRING {$value.state.completed=if($value.state.completed){'true'}else{'false'}}
        SIGNATURE_CALL_COUNT {$value.rows[0].creationCalls++}
        TARGET_LENGTH {@($value.portable.entries|Where-Object name -CEQ 'A01/targets.tsv')[0].bytes++}
        TARGET_HASH {@($value.portable.entries|Where-Object name -CEQ 'A01/targets.tsv')[0].sha256='0'*64}
        OWNED_TARGETS {@($value.rows|Where-Object id -CEQ 'F10')[0].details[1]='OWNED_TARGETS=B,A'}
        XML_HASH {@($value.portable.entries|Where-Object name -CEQ 'A01/document.xml')[0].sha256='0'*64}
        PUBLIC_KEY_HASH {@($value.portable.entries|Where-Object name -CEQ 'A01/public-key.x509')[0].sha256='0'*64}
        MAIN {$value.main.entryOnMain=$false}
        WORKER {$value.main.workerPrivateMetadataReads=0}
        PUBLIC_WORKER {$value.main.workerPublicMetadataReads=0}
        PRIVATE_WORKER_WITNESS {@($value.rows|Where-Object id -CEQ 'F04')[0].details[1]='PRIVATE_METADATA_WORKER=false'}
        PROVIDER_ORDER {$value.provider.identityAndOrderUnchanged=$false}
        CANCELLATION {@($value.rows|Where-Object id -CEQ 'F06')[0].details[0]='CANCELLED=false'}
        NATIVE_PID {$value.native.controllerPid++}
        NATIVE_LAUNCH {$value.native.launch.sha256='0'*64}
        NATIVE_ARGUMENT {$value.native.arguments[0]+='.synthetic-mismatch'}
        NATIVE_TERMINAL {$value.native.terminal.nativeExit=1}
        {$_ -cin @('EXACT_URI','KEY_ROLE','MISSING_CAPTURE','EXTRA_CAPTURE','RENAMED_CAPTURE','TRAVERSAL_CAPTURE','DUPLICATE_ZIP_MEMBER')} {
            $parsed=Read-MrArchive $Original.portable $Context 'portable'
            $files=[ordered]@{};foreach($fileName in $parsed.files.psbase.Keys){$files[$fileName]=[byte[]]$parsed.files[$fileName]}
            $overrides=$null
            switch($Name){
                EXACT_URI {$files['A01/targets.tsv']=[Text.UTF8Encoding]::new($false).GetBytes(([Text.UTF8Encoding]::new($false,$true).GetString($files['A01/targets.tsv'])).Replace('#A','#a'))}
                KEY_ROLE {$files['A03/public-key.x509']=$files['A01/public-key.x509']}
                MISSING_CAPTURE {$files.Remove('F12/document.xml')}
                EXTRA_CAPTURE {$files.Add('F12/extra.bin',[byte[]]@(1))}
                RENAMED_CAPTURE {$overrides=[ordered]@{'F12/targets.tsv'='F12/renamed-targets.tsv'}}
                TRAVERSAL_CAPTURE {$overrides=[ordered]@{'F12/targets.tsv'='../F12/targets.tsv'}}
                DUPLICATE_ZIP_MEMBER {$overrides=[ordered]@{'F12/targets.tsv'='A01/targets.tsv'}}
            }
            $value.portable=New-MrSharedArchive $files $overrides
        }
        default {throw 'MR_COMMON_UNKNOWN_MUTATION'}
    }
    $value
}
function Assert-MrSharedStoredBytes([string]$Path,[byte[]]$Expected,[bool]$ReadOnly) {
    if($ReadOnly){Assert-MultiReferenceNoReparse $Path;Assert-Dd ([Linq.Enumerable]::SequenceEqual[byte]($Expected,[IO.File]::ReadAllBytes($Path))) 'MR_COMMON_MUTANT_BYTES'}
    else{$stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$stream.Write($Expected)}finally{$stream.Dispose()}}
}
function Assert-MrSharedControlSet([string]$PreparedInputs,[ValidateSet('HOST','ANDROID')][string]$Platform,[string]$SourceDirectory,[string]$NativeControllerReceipt,[string]$Cell,[string]$Directory,[bool]$ReadOnly) {
    $context=Get-MrContext $PreparedInputs
    $expected=Get-MrSharedEnvelope $context $Platform $SourceDirectory $NativeControllerReceipt $Cell
    $null=Assert-MrSharedEnvelope $expected $expected $context
    $ownedOutput=Get-MrSharedOutputRoot $context
    if($ReadOnly){$output=Assert-MrContained $Directory $ownedOutput 'MR_COMMON_OUTPUT_ROOT'}else{$output=Assert-NewOutput $Directory $ownedOutput;[void][IO.Directory]::CreateDirectory($output)}
    $recipes=@(Get-MrSharedControlRecipes)
    Assert-Dd ($recipes.Count -eq 24 -and ($recipes.id -join ',') -ceq (@(1..24|ForEach-Object{'SC'+$_.ToString('D3')})-join ',') -and @($recipes|ForEach-Object probes).Count -eq 35) 'MR_COMMON_CONTROL_MATRIX'
    $positivePath=Join-Path $output 'actual-source-io-envelope.json'
    Assert-MrSharedStoredBytes $positivePath (ConvertTo-MrJsonBytes $expected) $ReadOnly
    $rows=@(foreach($recipe in $recipes){
        $subprobes=@(foreach($probe in $recipe.probes){
            $mutated=New-MrSharedMutation $expected $probe.name $context
            $wrapper=@{schema='multireference-shared-synthetic-control-input-v1';controlId=$recipe.id;category=$recipe.category;subprobe=$probe.name;syntheticMutation=(!$probe.accept);nativeReportRewritten=$false;envelope=$mutated}
            $path=Join-Path $output ($recipe.id+'-'+$probe.name+'.json')
            Assert-MrSharedStoredBytes $path (ConvertTo-MrJsonBytes $wrapper) $ReadOnly
            $stored=Read-DdJson $path
            Assert-Dd ($stored.schema -ceq $wrapper.schema -and $stored.controlId -ceq $recipe.id -and $stored.category -ceq $recipe.category -and $stored.subprobe -ceq $probe.name -and $stored.syntheticMutation -is [bool] -and $stored.syntheticMutation -eq (!$probe.accept) -and (Test-DdFalse $stored.nativeReportRewritten)) 'MR_COMMON_MUTANT_SCOPE'
            $diagnostic=$null;try{$null=Assert-MrSharedEnvelope $stored.envelope $expected $context}catch{$diagnostic=$_.Exception.Message}
            Assert-Dd ((($null -eq $diagnostic) -eq $probe.accept) -and $diagnostic -ceq $probe.reason) ('MR_COMMON_CONTROL_DIAGNOSTIC_'+$recipe.id+'_'+$probe.name+':'+$diagnostic)
            @{name=$probe.name;expectedAccepted=$probe.accept;actualAccepted=($null -eq $diagnostic);expectedDiagnostic=$probe.reason;diagnostic=$diagnostic;passed=$true;syntheticMutation=(!$probe.accept);preservedInput=(Get-FileRecord $path)}
        })
        @{id=$recipe.id;category=$recipe.category;passed=$true;positive=($recipe.id -ceq 'SC001');subprobeCount=$subprobes.Count;subprobes=$subprobes}
    })
    $after=Get-MrSharedEnvelope $context $Platform $SourceDirectory $NativeControllerReceipt $Cell
    Assert-Dd (Test-MrSharedEqual $expected $after) 'MR_COMMON_ACTUAL_SOURCE_CHANGED'
    $result=@{schema='multireference-shared-io-controls-v1';scope='IO_ONLY_NO_PRODUCT_CRYPTO_COVERAGE_OR_ANDROID_EXECUTION_CREDIT';source=$expected.source;sourceEnvelope=(Get-FileRecord $positivePath);sourceBindings=$expected.sourceBindings;matrixSha256=$context.binding.matrixSha256;allPassed=$true;positivePassed=$true;controlCount=24;negativeCount=23;subprobeCount=35;rows=$rows;nativeReportsModified=$false;nativeProcessesStarted=0;productCaseCredit=0;coverageCredit=0;androidExecutionCredit=0;readerSources=@((Get-FileRecord "$PSScriptRoot/MultiReference-SharedEnvelope.ps1"),(Get-FileRecord "$PSScriptRoot/MultiReference-SharedControls.ps1"));releaseQualified=$false}
    $resultPath=Join-Path $output 'result.json'
    Assert-MrSharedStoredBytes $resultPath (ConvertTo-MrJsonBytes $result) $ReadOnly
    if($ReadOnly){Assert-Dd (Test-MrSharedEqual (Read-DdJson $resultPath) $result) 'MR_COMMON_RESULT_CHANGED'}
    $required=@('actual-source-io-envelope.json','result.json')+@(foreach($recipe in $recipes){foreach($probe in $recipe.probes){$recipe.id+'-'+$probe.name+'.json'}})
    $entries=@(Get-ChildItem -LiteralPath $output -Force)
    Assert-Dd ($entries.Count -eq 37 -and @($entries|Where-Object{$_.PSIsContainer -or $_.Name -cnotin $required}).Count -eq 0) 'MR_COMMON_OUTPUT_MEMBERSHIP'
    foreach($entry in $entries){Assert-MultiReferenceNoReparse $entry.FullName}
    $result
}
