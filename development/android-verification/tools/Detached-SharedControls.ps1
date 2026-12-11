# One fixed matrix of 24 IO controls, with identical nested membership on every target.
. "$PSScriptRoot/Detached-SharedEnvelope.ps1"
function Get-DdSharedControlRecipes {
    @(
        @{id='SC001';category='POSITIVE';probes=@(@{name='ORIGINAL';accept=$true;reason=$null})},
        @{id='SC002';category='MISSING_ID';probes=@(@{name='MISSING_ID';accept=$false;reason='DD_COMMON_ROWS_COUNT'})},
        @{id='SC003';category='DUPLICATE_ID';probes=@(@{name='DUPLICATE_ID';accept=$false;reason='DD_COMMON_ROW_DUPLICATE'})},
        @{id='SC004';category='UNKNOWN_ID';probes=@(@{name='UNKNOWN_ID';accept=$false;reason='DD_COMMON_ROW_UNKNOWN'})},
        @{id='SC005';category='REORDERED_ROW';probes=@(@{name='REORDERED_ROW';accept=$false;reason='DD_COMMON_ROW_ORDER'})},
        @{id='SC006';category='TYPED_REJECTION';probes=@(@{name='TYPED_REJECTION';accept=$false;reason='DD_COMMON_TYPED_OBSERVATION'})},
        @{id='SC007';category='PLATFORM_KEYSTORE_STATE';probes=@(@{name='PLATFORM_KEYSTORE_STATE';accept=$false;reason='DD_COMMON_PLATFORM_KEYSTORE_STATE'})},
        @{id='SC008';category='PORTABLE_NEX';probes=@(@{name='PORTABLE_NEX';accept=$false;reason='DD_COMMON_ROW_STATUS'})},
        @{id='SC009';category='COMPLETION_STATE';probes=@(@{name='COMPLETED';accept=$false;reason='DD_COMMON_STATE'},@{name='ALL_PASSED';accept=$false;reason='DD_COMMON_STATE'},@{name='RELEASE_QUALIFIED';accept=$false;reason='DD_COMMON_STATE'})},
        @{id='SC010';category='BOOLEAN_TYPE';probes=@(@{name='BOOLEAN_STRING';accept=$false;reason='DD_COMMON_BOOLEAN_TYPE'})},
        @{id='SC011';category='CALLBACK_COUNT';probes=@(@{name='CALLBACK_COUNT';accept=$false;reason='DD_COMMON_CALLBACK_COUNT'})},
        @{id='SC012';category='EXACT_URI';probes=@(@{name='EXACT_URI';accept=$false;reason='DD_CAPTURE_URI'})},
        @{id='SC013';category='RESOURCE_LENGTH_HASH';probes=@(@{name='RESOURCE_LENGTH';accept=$false;reason='DD_CAPTURE_ENTRY_HASH'},@{name='RESOURCE_HASH';accept=$false;reason='DD_CAPTURE_ENTRY_HASH'})},
        @{id='SC014';category='EMPTY_FALSELY_MISSING';probes=@(@{name='EMPTY_FALSELY_MISSING';accept=$false;reason='DD_CAPTURE_ENVELOPE'})},
        @{id='SC015';category='XML_KEY_HASH';probes=@(@{name='XML_HASH';accept=$false;reason='DD_CAPTURE_ENTRY_HASH'},@{name='PUBLIC_KEY_HASH';accept=$false;reason='DD_CAPTURE_ENTRY_HASH'})},
        @{id='SC016';category='KEY_ROLE';probes=@(@{name='KEY_ROLE';accept=$false;reason='DD_CAPTURE_KEY_ROLE'})},
        @{id='SC017';category='MISSING_CAPTURE';probes=@(@{name='MISSING_CAPTURE';accept=$false;reason='DD_CAPTURE_ENVELOPE'})},
        @{id='SC018';category='EXTRA_CAPTURE';probes=@(@{name='EXTRA_CAPTURE';accept=$false;reason='DD_CAPTURE_ENVELOPE'})},
        @{id='SC019';category='CAPTURE_PATH';probes=@(@{name='RENAMED_CAPTURE';accept=$false;reason='DD_CAPTURE_ZIP_NAME'},@{name='TRAVERSAL_CAPTURE';accept=$false;reason='DD_CAPTURE_ZIP_NAME'})},
        @{id='SC020';category='DUPLICATE_ZIP_MEMBER';probes=@(@{name='DUPLICATE_ZIP_MEMBER';accept=$false;reason='DD_CAPTURE_ZIP_NAME'})},
        @{id='SC021';category='MAIN_WORKER';probes=@(@{name='MAIN';accept=$false;reason='DD_COMMON_MAIN'},@{name='WORKER';accept=$false;reason='DD_COMMON_WORKER'},@{name='PUBLIC_WORKER';accept=$false;reason='DD_COMMON_PUBLIC_WORKER'},@{name='PRIVATE_WORKER_WITNESS';accept=$false;reason='DD_COMMON_PRIVATE_WORKER_WITNESS'})},
        @{id='SC022';category='PROVIDER_ORDER';probes=@(@{name='PROVIDER_ORDER';accept=$false;reason='DD_COMMON_PROVIDER'})},
        @{id='SC023';category='CANCELLATION';probes=@(@{name='CANCELLATION';accept=$false;reason='DD_COMMON_CANCELLATION'})},
        @{id='SC024';category='NATIVE_LINEAGE';probes=@(@{name='NATIVE_PID';accept=$false;reason='DD_COMMON_NATIVE_PID'},@{name='NATIVE_LAUNCH';accept=$false;reason='DD_COMMON_NATIVE_LAUNCH'},@{name='NATIVE_ARGUMENT';accept=$false;reason='DD_COMMON_NATIVE_ARGUMENTS'},@{name='NATIVE_TERMINAL';accept=$false;reason='DD_COMMON_NATIVE_TERMINAL'})}
    )
}
function New-DdSharedMutation($Original,[string]$Name,$Context) {
    $value=Copy-DdSharedValue $Original
    switch($Name){
        ORIGINAL {}
        MISSING_ID {$value.rows=@($value.rows|Select-Object -SkipLast 1)}
        DUPLICATE_ID {$value.rows[1].id=$value.rows[0].id}
        UNKNOWN_ID {$value.rows[0].id='DD999'}
        REORDERED_ROW {$value.rows[0],$value.rows[1]=$value.rows[1],$value.rows[0]}
        TYPED_REJECTION {$value.rows[129].observation='SIGNATURE.KEY_UNUSABLE'}
        PLATFORM_KEYSTORE_STATE {$value.rows[191].status=if($value.source.platform -ceq 'HOST'){'PASS'}else{'NOT_EXECUTED'}}
        PORTABLE_NEX {$value.rows[1].status='NOT_EXECUTED'}
        COMPLETED {$value.state.completed=!$value.state.completed}
        ALL_PASSED {$value.state.allPassed=!$value.state.allPassed}
        RELEASE_QUALIFIED {$value.state.releaseQualified=$true}
        BOOLEAN_STRING {$value.state.completed=if($value.state.completed){'true'}else{'false'}}
        CALLBACK_COUNT {$value.rows[0].resolverCalls++}
        RESOURCE_LENGTH {@($value.portable.entries|Where-Object name -CEQ 'DD002/resource.bin')[0].bytes++}
        RESOURCE_HASH {@($value.portable.entries|Where-Object name -CEQ 'DD002/resource.bin')[0].sha256='0'*64}
        XML_HASH {@($value.portable.entries|Where-Object name -CEQ 'DD001/document.xml')[0].sha256='0'*64}
        PUBLIC_KEY_HASH {@($value.portable.entries|Where-Object name -CEQ 'DD001/public-key.x509')[0].sha256='0'*64}
        MAIN {$value.main.entryOnMain=$false}
        WORKER {$value.main.workerPrivateMetadataReads=0}
        PUBLIC_WORKER {$value.main.workerPublicMetadataReads=0}
        PRIVATE_WORKER_WITNESS {$value.rows[184].details[1]='PRIVATE_METADATA_WORKER=false'}
        PROVIDER_ORDER {$value.provider.identityAndOrderUnchanged=$false}
        CANCELLATION {$value.rows[182].observation='SIGNATURE.RESOURCE_RESOLUTION_FAILURE'}
        NATIVE_PID {$value.native.controllerPid++}
        NATIVE_LAUNCH {$value.native.launch.sha256='0'*64}
        NATIVE_ARGUMENT {$value.native.arguments[0]+='.synthetic-mismatch'}
        NATIVE_TERMINAL {$value.native.terminal.nativeExit=1}
        {$_ -cin @('EXACT_URI','EMPTY_FALSELY_MISSING','KEY_ROLE','MISSING_CAPTURE','EXTRA_CAPTURE','RENAMED_CAPTURE','TRAVERSAL_CAPTURE','DUPLICATE_ZIP_MEMBER')} {
            $parsed=Read-DdArchive $Original.portable $Context 'portable'
            $files=[ordered]@{};foreach($key in $parsed.files.Keys){$files[$key]=[byte[]]$parsed.files[$key]}
            $overrides=$null
            switch($Name){
                EXACT_URI {$files['DD001/reference-uri.txt']=[Text.UTF8Encoding]::new($false).GetBytes('urn:kxs:detached:payloaD')}
                EMPTY_FALSELY_MISSING {$files.Remove('DD001/resource.bin')}
                KEY_ROLE {$files['DD005/public-key.x509']=$files['DD001/public-key.x509']}
                MISSING_CAPTURE {$files.Remove('DD040/document.xml')}
                EXTRA_CAPTURE {$files.Add('DD040/extra.bin',[byte[]]@(1))}
                RENAMED_CAPTURE {$overrides=[ordered]@{'DD040/reference-uri.txt'='DD040/renamed-uri.txt'}}
                TRAVERSAL_CAPTURE {$overrides=[ordered]@{'DD040/reference-uri.txt'='../DD040/reference-uri.txt'}}
                DUPLICATE_ZIP_MEMBER {$overrides=[ordered]@{'DD040/reference-uri.txt'='DD001/reference-uri.txt'}}
            }
            $value.portable=New-DdSharedArchive $files $overrides
        }
        default {throw 'DD_COMMON_UNKNOWN_MUTATION'}
    }
    $value
}
function Assert-DdSharedStoredBytes([string]$Path,[byte[]]$Expected,[bool]$ReadOnly) {
    if($ReadOnly){Assert-DetachedNoReparse $Path;Assert-Dd ([Linq.Enumerable]::SequenceEqual[byte]($Expected,[IO.File]::ReadAllBytes($Path))) 'DD_COMMON_MUTANT_BYTES'}
    else{$stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$stream.Write($Expected)}finally{$stream.Dispose()}}
}
function Assert-DdSharedControlSet([string]$PreparedInputs,[ValidateSet('HOST','ANDROID')][string]$Platform,[string]$SourceDirectory,[string]$NativeControllerReceipt,[string]$Cell,[string]$Directory,[bool]$ReadOnly) {
    $context=Get-DdContext $PreparedInputs
    $expected=Get-DdSharedEnvelope $context $Platform $SourceDirectory $NativeControllerReceipt $Cell
    $null=Assert-DdSharedEnvelope $expected $expected $context
    if($ReadOnly){$output=Assert-DdContained $Directory $context.build 'DD_COMMON_OUTPUT_ROOT'}else{$output=Assert-NewOutput $Directory $context.build;[void][IO.Directory]::CreateDirectory($output)}
    $recipes=@(Get-DdSharedControlRecipes)
    Assert-Dd ($recipes.Count -eq 24 -and (@($recipes.id)-join ',') -ceq (@(1..24|ForEach-Object {'SC'+$_.ToString('D3')})-join ',') -and @($recipes|ForEach-Object probes).Count -eq 35) 'DD_COMMON_CONTROL_MATRIX'
    $positivePath=Join-Path $output 'actual-source-io-envelope.json'
    Assert-DdSharedStoredBytes $positivePath (ConvertTo-DdJsonBytes $expected) $ReadOnly
    $rows=@(foreach($recipe in $recipes){
        $subprobes=@(foreach($probe in $recipe.probes){
            $mutated=New-DdSharedMutation $expected $probe.name $context
            $wrapper=@{schema='detached-shared-synthetic-control-input-v1';controlId=$recipe.id;category=$recipe.category;subprobe=$probe.name;syntheticMutation=(!$probe.accept);nativeReportRewritten=$false;envelope=$mutated}
            $path=Join-Path $output ($recipe.id+'-'+$probe.name+'.json')
            Assert-DdSharedStoredBytes $path (ConvertTo-DdJsonBytes $wrapper) $ReadOnly
            $stored=Read-DdJson $path
            Assert-Dd ($stored.schema -ceq $wrapper.schema -and $stored.controlId -ceq $recipe.id -and $stored.category -ceq $recipe.category -and $stored.subprobe -ceq $probe.name -and $stored.syntheticMutation -is [bool] -and $stored.syntheticMutation -eq (!$probe.accept) -and (Test-DdFalse $stored.nativeReportRewritten)) 'DD_COMMON_MUTANT_SCOPE'
            $diagnostic=$null;try{$null=Assert-DdSharedEnvelope $stored.envelope $expected $context}catch{$diagnostic=$_.Exception.Message}
            Assert-Dd ((($null -eq $diagnostic) -eq $probe.accept) -and $diagnostic -ceq $probe.reason) ('DD_COMMON_CONTROL_DIAGNOSTIC_'+$recipe.id+'_'+$probe.name)
            @{name=$probe.name;expectedAccepted=$probe.accept;actualAccepted=($null -eq $diagnostic);expectedDiagnostic=$probe.reason;diagnostic=$diagnostic;passed=$true;syntheticMutation=(!$probe.accept);preservedInput=(Get-FileRecord $path)}
        })
        @{id=$recipe.id;category=$recipe.category;passed=$true;positive=($recipe.id -ceq 'SC001');subprobeCount=$subprobes.Count;subprobes=$subprobes}
    })
    # Re-open the actual source and every native/source record after the synthetic IO checks.
    $after=Get-DdSharedEnvelope $context $Platform $SourceDirectory $NativeControllerReceipt $Cell
    Assert-Dd (Test-DdSharedEqual $expected $after) 'DD_COMMON_ACTUAL_SOURCE_CHANGED'
    $result=@{schema='detached-shared-io-controls-v1';scope='IO_ONLY_NO_PRODUCT_CRYPTO_COVERAGE_OR_ANDROID_EXECUTION_CREDIT';source=$expected.source;sourceEnvelope=(Get-FileRecord $positivePath);sourceBindings=$expected.sourceBindings;matrixSha256=$context.binding.matrixSha256;allPassed=$true;positivePassed=$true;controlCount=24;negativeCount=23;subprobeCount=35;rows=$rows;nativeReportsModified=$false;nativeProcessesStarted=0;productCaseCredit=0;coverageCredit=0;androidExecutionCredit=0;readerSources=@((Get-FileRecord "$PSScriptRoot/Detached-SharedEnvelope.ps1"),(Get-FileRecord "$PSScriptRoot/Detached-SharedControls.ps1"));releaseQualified=$false}
    $resultPath=Join-Path $output 'result.json'
    Assert-DdSharedStoredBytes $resultPath (ConvertTo-DdJsonBytes $result) $ReadOnly
    if($ReadOnly){$stored=Read-DdJson $resultPath;Assert-Dd (Test-DdSharedEqual $stored $result) 'DD_COMMON_RESULT_CHANGED'}
    $requiredNames=@('actual-source-io-envelope.json','result.json')+@(foreach($recipe in $recipes){foreach($probe in $recipe.probes){$recipe.id+'-'+$probe.name+'.json'}})
    $outputEntries=@(Get-ChildItem -LiteralPath $output -Force)
    Assert-Dd ($outputEntries.Count -eq 37 -and @($outputEntries|Where-Object {$_.PSIsContainer -or $_.Name -cnotin $requiredNames}).Count -eq 0) 'DD_COMMON_OUTPUT_MEMBERSHIP'
    foreach($entry in $outputEntries){Assert-DetachedNoReparse $entry.FullName}
    $result
}
