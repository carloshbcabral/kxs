. "$PSScriptRoot/../art-tools/Append-ReadbackFunctions.ps1"
. "$PSScriptRoot/Recipes.ps1"
function CRequire([bool]$Value,[string]$Reason){if(!$Value){throw $Reason}}
function CCopy($Value){$Value|ConvertTo-Json -Depth 45|ConvertFrom-Json -AsHashtable -DateKind String}
function CEqual($Left,$Right){$a=Bytes-AppendJson $Left;$b=Bytes-AppendJson $Right;[Linq.Enumerable]::SequenceEqual[byte]($a,$b)}
function CHash([byte[]]$Bytes){[Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($Bytes))}
function CZip($Files,$Overrides=$null){
    $names=[string[]]@($Files.GetEnumerator()|ForEach-Object Key);[Array]::Sort($names,[StringComparer]::Ordinal)
    $memory=[IO.MemoryStream]::new();$zip=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Create,$true);$entries=@()
    try{foreach($name in $names){$physical=if($null -ne $Overrides -and $Overrides.Contains($name)){$Overrides[$name]}else{$name};$entry=$zip.CreateEntry($physical,[IO.Compression.CompressionLevel]::NoCompression);$entry.LastWriteTime=[DateTimeOffset]::new(2000,1,1,0,0,0,[TimeSpan]::Zero);[byte[]]$bytes=$Files[$name];$stream=$entry.Open();try{$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()};$entries+=@{name=$name;bytes=$bytes.Length;sha256=CHash $bytes}}}finally{$zip.Dispose()};$bytes=$memory.ToArray();$memory.Dispose();@{count=$entries.Count;bytes=$bytes.Length;sha256=CHash $bytes;entries=$entries;zipBase64=[Convert]::ToBase64String($bytes)}
}
function CArchive($Archive,$ExpectedFiles){
    CRequire ($Archive.count -eq 68 -and $Archive.entries.Count -eq 68) 'APPEND_CAPTURE_ENVELOPE'
    $bytes=[Convert]::FromBase64String($Archive.zipBase64);CRequire ($bytes.Length -eq $Archive.bytes -and (CHash $bytes) -ceq $Archive.sha256) 'APPEND_CAPTURE_ENTRY_HASH'
    $declared=@{};foreach($r in $Archive.entries){CRequire (!$declared.ContainsKey($r.name) -and $ExpectedFiles.Contains($r.name)) 'APPEND_CAPTURE_ZIP_NAME';$declared[$r.name]=$r}
    $stream=[IO.MemoryStream]::new($bytes,$false);$zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read,$false);$files=[ordered]@{};$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    try{CRequire ($zip.Entries.Count -eq 68) 'APPEND_CAPTURE_ENVELOPE';foreach($candidate in $zip.Entries){CRequire ($seen.Add($candidate.FullName) -and $declared.ContainsKey($candidate.FullName) -and $ExpectedFiles.Contains($candidate.FullName)) 'APPEND_CAPTURE_ZIP_NAME'};$seen.Clear();foreach($entry in $zip.Entries){$name=$entry.FullName;CRequire ($seen.Add($name) -and $declared.ContainsKey($name) -and $ExpectedFiles.Contains($name)) 'APPEND_CAPTURE_ZIP_NAME';$entryStream=$entry.Open();$output=[IO.MemoryStream]::new();try{$entryStream.CopyTo($output);$data=$output.ToArray()}finally{$entryStream.Dispose();$output.Dispose()};CRequire ($entry.Length -gt 0 -and $entry.Length -le 65536 -and $entry.Length -eq $declared[$name].bytes -and (CHash $data) -ceq $declared[$name].sha256) 'APPEND_CAPTURE_ENTRY_HASH';$files[$name]=$data}}
    finally{$zip.Dispose();$stream.Dispose()}
    foreach($name in $files.Keys){
        if($name.EndsWith('/signatures.tsv',[StringComparison]::Ordinal)){
            $actual=[Text.UTF8Encoding]::new($false,$true).GetString([byte[]]$files[$name]).Replace("`r`n","`n")
            $expected=[Text.UTF8Encoding]::new($false,$true).GetString([byte[]]$ExpectedFiles[$name]).Replace("`r`n","`n")
            $a=$actual.TrimEnd([char]10).Split([char]10);$b=$expected.TrimEnd([char]10).Split([char]10)
            CRequire ($a.Count -eq $b.Count) 'APPEND_CAPTURE_TARGET_WIRE'
            for($i=0;$i -lt $a.Count;$i++){$af=$a[$i].Split([char]9);$bf=$b[$i].Split([char]9);if($bf[0] -ceq 'signature'){CRequire ($af.Count -eq $bf.Count -and $af[3] -ceq $bf[3]) 'APPEND_CAPTURE_KEY'};CRequire ($a[$i] -ceq $b[$i]) 'APPEND_CAPTURE_TARGET_WIRE'}
        }else{CRequire ([Linq.Enumerable]::SequenceEqual[byte]([byte[]]$files[$name],[byte[]]$ExpectedFiles[$name])) 'APPEND_COMMON_CAPTURE_SOURCE'}
    }
    return $files
}
function CNative([string]$Path){$native=Read-AppendArtJson $Path;$directory=Split-Path -Parent $Path;$launch=Read-AppendArtJson "$directory/launch.json";CRequire ($native.passed -and $native.exited -and !$native.timedOut -and $native.nativeExit -eq 0 -and $native.warnings.Count -eq 0 -and $native.pid -gt 0 -and $native.pid -eq $launch.pid) 'APPEND_COMMON_NATIVE_TERMINAL';ASdkCheck $launch.executable;foreach($s in @('stdout','stderr')){CRequire ([IO.File]::ReadAllText("$directory/$s.log") -ceq $native[$s]) 'APPEND_COMMON_NATIVE_SOURCE'};@{controllerPid=$native.pid;launch=ASdkRecord "$directory/launch.json";arguments=$launch.arguments;terminal=@{passed=$native.passed;exited=$native.exited;timedOut=$native.timedOut;nativeExit=$native.nativeExit;warningCount=$native.warnings.Count}}}
function CEnvelope([string]$PreparedInputs,[string]$Cell,[string]$CellResult,[string]$NativeControllerReceipt,[string]$HostJavaToolOptions){
    $module=Split-Path -Parent $PSScriptRoot;$context=Get-AppendArtContext $PreparedInputs;$records=@($context.preparation,$context.packaging,$context.sdk,$context.sourceConfig)
    if($Cell -ceq 'HOST'){
        . "$module/tools/Common.ps1"
        . "$module/tools/Host-Inputs.ps1"
        $repo=[IO.Path]::GetFullPath('../..',$module)
        $consumer=$context.prepared;$oldBinding=$consumer.hostBinding
        $synthetic=@($consumer.assets|Where-Object asset -CEQ 'paired/SYNTHETIC-KEYS.tsv');CRequire ($synthetic.Count -eq 1) 'APPEND_COMMON_HOST_KEY_DECLARATION'
        $binding=Get-AppendHostBinding $repo $oldBinding.inputs.path $oldBinding.native.path $oldBinding.observations.path (Split-Path -Parent $synthetic[0].origin.path) $consumer.jdk.home $HostJavaToolOptions (Ac-Record $consumer.friendClassesJar) @($consumer.sourceOriginMap|Where-Object scope -CEQ 'SHARED_HOST_ANDROID')
        CRequire (CEqual $binding $oldBinding) 'APPEND_COMMON_HOST_BINDING'
        $hostInputs=Read-AppendArtJson $binding.inputs.path
        $platform='HOST';$root=Split-Path -Parent $binding.observations.path;$controller=$binding.native.path
        $wire=[IO.File]::ReadAllText($binding.observations.path).Replace("`r`n","`n");$files=[ordered]@{}
        foreach($file in Get-ChildItem "$root/portable" -Recurse -File){$name=[IO.Path]::GetRelativePath("$root/portable",$file.FullName).Replace([char]92,[char]47);$files[$name]=[IO.File]::ReadAllBytes($file.FullName)}
        CRequire ($files.Count -eq 68) 'APPEND_COMMON_CAPTURE_SET';$portable=CZip $files;$opaque=$null
        $records+=@($binding.inputs,$binding.native,$binding.launch,$binding.argumentFile,$binding.observations,$binding.matrix,$binding.sourceManifest)+@($hostInputs.sourceRecords)+@($hostInputs.inputFiles)+@($hostInputs.outputFiles)+@($hostInputs.runtimeJars)+@($hostInputs.productJar)
        $records+=@(Get-ChildItem "$root/portable" -Recurse -File|ForEach-Object {ASdkRecord $_.FullName})
        $native=CNative $controller;$native.parentRelation='DIRECT_HOST_JAVA_FROM_CURRENT_PUBLIC_HOST_INPUTS';$native.workloadParentPid=$null
        $provider=@{identityAndOrderUnchanged=$true;evidence='BOUND_CURRENT_SHARED_SOURCE_COMPILED_OUTPUT_AND_ACTUAL_HOST_POSTCONDITION'}
        $stateCompleted=$false;$passed=42;$nex=1
    }else{
        CRequire (![string]::IsNullOrWhiteSpace($CellResult) -and ![string]::IsNullOrWhiteSpace($NativeControllerReceipt)) 'APPEND_COMMON_EXPLICIT_ANDROID_PARENT'
        $platform='ANDROID';$root=Split-Path -Parent ([IO.Path]::GetFullPath($CellResult));$controller=[IO.Path]::GetFullPath($NativeControllerReceipt)
        $admission=& "$module/art-tools/Read-AppendCell.ps1" -PreparedInputs $PreparedInputs -CellResult $CellResult -NativeControllerReceipt $controller|Out-String|ConvertFrom-Json -AsHashtable -DateKind String
        CRequire ($admission.passed -and $admission.cell -ceq $Cell) 'APPEND_COMMON_ANDROID_ADMISSION'
        $report=Read-AppendArtJson $admission.reports.path;$wire=Ar-Encoded $report.appendReport.observations 32768
        $portable=CCopy $report.generatedArtifacts.portable;$opaque=CCopy $report.generatedArtifacts.opaque;$files=[ordered]@{}
        foreach($file in Get-ChildItem "$root/readback/portable" -Recurse -File){$files[[IO.Path]::GetRelativePath("$root/readback/portable",$file.FullName).Replace([char]92,[char]47)]=[IO.File]::ReadAllBytes($file.FullName)}
        $records+=@($admission.sourceBindings)+@($admission.generatedFiles)+@($admission.reports,$admission.cellResult,$admission.nativeController,$admission.observations,$admission.portableArchive,$admission.opaqueArchive)
        $native=CNative $controller;$native.parentRelation='ACTUAL_COMMON_CELL_PARENT_AND_TEN_ADB_CHILDREN';$native.workloadParentPid=$admission.nativeParentPid
        CRequire ($native.controllerPid -eq $native.workloadParentPid) 'APPEND_COMMON_NATIVE_PID';$provider=@{identityAndOrderUnchanged=$report.providerReport.identityAndOrderUnchanged;evidence='ACTUAL_ANDROID_PROVIDER_REPORT_BOUND_TO_CURRENT_APK_AND_CELL_PARENT'}
        $stateCompleted=$true;$passed=43;$nex=0
    }
    $rows=@(foreach($line in $wire.TrimEnd([char]10).Split([char]10)){$f=$line.Split([char]9);CRequire ($f.Count -eq 7) 'APPEND_COMMON_WIRE';@{id=$f[0];status=$f[1];creationCalls=[int]$f[2];verificationCalls=[int]$f[3];constructorChecks=[int]$f[4];operations=[int]$f[5];details=if($f[6].Length){@($f[6].Split('|'))}else{@()}}})
    CRequire ($rows.Count -eq 43) 'APPEND_COMMON_ROWS_COUNT'
    $private=@($rows|Where-Object id -CEQ 'Q05')[0];$public=@($rows|Where-Object id -CEQ 'Q07')[0]
    $main=@{scope=$public.details[0];entryOnMain=($public.details[1] -ceq 'ENTRY_MAIN=true');resumedOnMain=($public.details[2] -ceq 'RESUMED_MAIN=true');workerPrivateMetadataReads=[int]$private.details[3].Substring('PRIVATE_READS='.Length);workerPublicMetadataReads=[int]$public.details[3].Substring('PUBLIC_READS='.Length);privateExportReads=[int]$private.details[4].Substring('EXPORT_READS='.Length);payloadReadDispatched=($public.details[4] -ceq 'PAYLOAD_READ_DISPATCHED=true')}
    $binding=$context.binding;$distinct=@{};foreach($r in $records){ASdkCheck $r;$distinct[[IO.Path]::GetFullPath($r.path)]=ASdkRecord $r.path}
    $value=CCopy @{schema='append-shared-io-envelope-v1';scope='IO_DERIVED_FROM_CURRENT_ACTUAL_SOURCE_NOT_A_NATIVE_REPORT';source=@{platform=$platform;directory=$root;nativeController=ASdkRecord $controller;cell=$Cell};binding=$binding;state=@{completed=$stateCompleted;allPassed=$stateCompleted;sharedWorkloadCompleted=$true;releaseQualified=$false;count=43;passed=$passed;notExecuted=$nex;creationCalls=[int]($rows.creationCalls|Measure-Object -Sum).Sum;verificationCalls=[int]($rows.verificationCalls|Measure-Object -Sum).Sum;operations=[int]($rows.operations|Measure-Object -Sum).Sum;explicitConstructorChecks=0;captureDocuments=if($platform -ceq 'HOST'){17}else{18};captureReferences=if($platform -ceq 'HOST'){66}else{70}};rows=$rows;main=$main;provider=$provider;native=$native;portable=$portable;opaque=$opaque;sourceBindings=@($distinct.Values|Sort-Object path);releaseQualified=$false}
    @{envelope=$value;portableFiles=$files;context=$context}
}
function CAssert($Value,$Expected,$Files){
    foreach($name in @('source','binding','sourceBindings')){CRequire (CEqual $Value[$name] $Expected[$name]) 'APPEND_COMMON_SOURCE_BINDING'}
    foreach($record in $Value.sourceBindings){ASdkCheck $record}
    CRequire ($Value.schema -ceq 'append-shared-io-envelope-v1' -and !$Value.releaseQualified) 'APPEND_COMMON_SCOPE'
    foreach($name in @('completed','allPassed','sharedWorkloadCompleted','releaseQualified')){CRequire ($Value.state[$name] -is [bool]) 'APPEND_COMMON_BOOLEAN_TYPE';CRequire ($Value.state[$name] -eq $Expected.state[$name]) 'APPEND_COMMON_STATE'}
    foreach($name in @('count','passed','notExecuted','creationCalls','verificationCalls','operations','explicitConstructorChecks','captureDocuments','captureReferences')){CRequire ((Ar-Integer $Value.state[$name]) -and $Value.state[$name] -eq $Expected.state[$name]) 'APPEND_COMMON_TOTALS'}
    CRequire ($Value.rows.Count -eq 43) 'APPEND_COMMON_ROWS_COUNT';$ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($row in $Value.rows){CRequire ($row.id -cin $Expected.rows.id) 'APPEND_COMMON_ROW_UNKNOWN';CRequire ($ids.Add($row.id)) 'APPEND_COMMON_ROW_DUPLICATE'}
    for($i=0;$i -lt 43;$i++){$row=$Value.rows[$i];$expectedRow=$Expected.rows[$i];CRequire ($row.id -ceq $expectedRow.id) 'APPEND_COMMON_ROW_ORDER';$reason=if($row.id -ceq 'K01'){'APPEND_COMMON_PLATFORM_KEYSTORE_STATE'}else{'APPEND_COMMON_ROW_STATUS'};CRequire ($row.status -ceq $expectedRow.status) $reason;foreach($name in @('creationCalls','verificationCalls')){CRequire ((Ar-Integer $row[$name]) -and $row[$name] -eq $expectedRow[$name]) 'APPEND_COMMON_CALL_COUNT'};foreach($name in @('constructorChecks','operations')){CRequire ($row[$name] -eq $expectedRow[$name]) 'APPEND_COMMON_ROW_COUNTS'}
        $reason=switch($row.id){'N01'{'APPEND_COMMON_TYPED_OBSERVATION'};'Q05'{'APPEND_COMMON_PRIVATE_WORKER_WITNESS'};'Q08'{'APPEND_COMMON_OWNERSHIP'};'Q06'{'APPEND_COMMON_CANCELLATION'};default{'APPEND_COMMON_ROW_DETAILS'}};CRequire (CEqual $row.details $expectedRow.details) $reason
    }
    CRequire ($Value.main.entryOnMain -and $Value.main.resumedOnMain -and $Value.main.scope -ceq $Expected.main.scope) 'APPEND_COMMON_MAIN'
    CRequire ($Value.main.workerPrivateMetadataReads -eq 1 -and $Value.main.privateExportReads -eq 0) 'APPEND_COMMON_WORKER'
    CRequire ($Value.main.workerPublicMetadataReads -gt 0 -and $Value.main.workerPublicMetadataReads -eq $Expected.main.workerPublicMetadataReads -and $Value.main.payloadReadDispatched) 'APPEND_COMMON_PUBLIC_WORKER'
    CRequire (CEqual $Value.main $Expected.main) 'APPEND_COMMON_MAIN';CRequire ($Value.provider.identityAndOrderUnchanged -and $Value.provider.evidence -ceq $Expected.provider.evidence) 'APPEND_COMMON_PROVIDER'
    CRequire ($Value.native.controllerPid -eq $Expected.native.controllerPid -and $Value.native.workloadParentPid -eq $Expected.native.workloadParentPid -and $Value.native.parentRelation -ceq $Expected.native.parentRelation) 'APPEND_COMMON_NATIVE_PID'
    CRequire (CEqual $Value.native.launch $Expected.native.launch) 'APPEND_COMMON_NATIVE_LAUNCH';CRequire (CEqual $Value.native.arguments $Expected.native.arguments) 'APPEND_COMMON_NATIVE_ARGUMENTS';CRequire (CEqual $Value.native.terminal $Expected.native.terminal) 'APPEND_COMMON_NATIVE_TERMINAL'
    $null=CArchive $Value.portable $Files;CRequire (CEqual $Value.portable $Expected.portable) 'APPEND_COMMON_CAPTURE_SOURCE';CRequire (CEqual $Value.opaque $Expected.opaque) 'APPEND_COMMON_OPAQUE_SOURCE';$true
}
function CMutate($Original,[string]$Name,$Files){
    $v=CCopy $Original
    switch($Name){
        ORIGINAL {}
        MISSING_ID {$v.rows=@($v.rows|Select-Object -SkipLast 1)}
        DUPLICATE_ID {$v.rows[1].id=$v.rows[0].id}
        UNKNOWN_ID {$v.rows[0].id='UNKNOWN'}
        REORDERED_ROW {$v.rows[0],$v.rows[1]=$v.rows[1],$v.rows[0]}
        TYPED_REJECTION {@($v.rows|Where-Object id -CEQ 'N01')[0].details[0]='SIGNATURE.KEY_TYPE'}
        PLATFORM_KEYSTORE_STATE {$v.rows[-1].status=if($v.source.platform -ceq 'HOST'){'PASS'}else{'NOT_EXECUTED_PLATFORM_CAPABILITY'}}
        PORTABLE_NEX {$v.rows[1].status='NOT_EXECUTED_PLATFORM_CAPABILITY'}
        COMPLETED {$v.state.completed=!$v.state.completed}
        ALL_PASSED {$v.state.allPassed=!$v.state.allPassed}
        RELEASE_QUALIFIED {$v.state.releaseQualified=$true}
        BOOLEAN_STRING {$v.state.completed='true'}
        SIGNATURE_CALL_COUNT {$v.rows[0].creationCalls++}
        TARGET_LENGTH {@($v.portable.entries|Where-Object name -CEQ 'P01/signatures.tsv')[0].bytes++}
        TARGET_HASH {@($v.portable.entries|Where-Object name -CEQ 'P01/signatures.tsv')[0].sha256=('0'*64)}
        OWNED_TARGETS {@($v.rows|Where-Object id -CEQ 'Q08')[0].details[2]='TARGET_ORDER=B,A'}
        XML_HASH {@($v.portable.entries|Where-Object name -CEQ 'P01/document.xml')[0].sha256=('0'*64)}
        PUBLIC_KEY_HASH {@($v.portable.entries|Where-Object name -CEQ 'P01/new-public-key.x509')[0].sha256=('0'*64)}
        MAIN {$v.main.entryOnMain=$false}
        WORKER {$v.main.workerPrivateMetadataReads=0}
        PUBLIC_WORKER {$v.main.workerPublicMetadataReads=0}
        PRIVATE_WORKER_WITNESS {@($v.rows|Where-Object id -CEQ 'Q05')[0].details[1]='PRIVATE_METADATA_WORKER=false'}
        PROVIDER_ORDER {$v.provider.identityAndOrderUnchanged=$false}
        CANCELLATION {@($v.rows|Where-Object id -CEQ 'Q06')[0].details[0]='PRE_CANCELLED=false'}
        NATIVE_PID {$v.native.controllerPid++}
        NATIVE_LAUNCH {$v.native.launch.sha256=('0'*64)}
        NATIVE_ARGUMENT {$v.native.arguments[0]+='.synthetic-mismatch'}
        NATIVE_TERMINAL {$v.native.terminal.nativeExit=1}
        {$_ -cin @('EXACT_URI','KEY_ROLE','MISSING_CAPTURE','EXTRA_CAPTURE','RENAMED_CAPTURE','TRAVERSAL_CAPTURE','DUPLICATE_ZIP_MEMBER')} {
            $f=[ordered]@{};foreach($entry in $Files.GetEnumerator()){$f[$entry.Key]=[byte[]]$entry.Value.Clone()};$overrides=@{}
            switch($Name){
                EXACT_URI {$text=[Text.Encoding]::UTF8.GetString($f['P01/signatures.tsv']).Replace('#A','#a');$f['P01/signatures.tsv']=[Text.Encoding]::UTF8.GetBytes($text)}
                KEY_ROLE {$text=[Text.Encoding]::UTF8.GetString($f['P01/signatures.tsv']).Replace('RSA_2048_02','UNDECLARED_ROLE');$f['P01/signatures.tsv']=[Text.Encoding]::UTF8.GetBytes($text)}
                MISSING_CAPTURE {$f.Remove('P01/signatures.tsv')}
                EXTRA_CAPTURE {$f['EXTRA/document.xml']=[Text.Encoding]::UTF8.GetBytes('<extra/>')}
                RENAMED_CAPTURE {$overrides['P01/document.xml']='P01/renamed.xml'}
                TRAVERSAL_CAPTURE {$overrides['P01/document.xml']='../document.xml'}
                DUPLICATE_ZIP_MEMBER {$overrides['P01/document.xml']='P02/document.xml'}
            };$v.portable=CZip $f $overrides
        }
        default {throw ('UNDECLARED_COMMON_MUTATION_'+$Name)}
    };$v
}
function Invoke-AppendCommon([string]$PreparedInputs,[string]$Cell,[string]$CellResult,[string]$NativeControllerReceipt,[string]$HostJavaToolOptions,[string]$OutputDirectory){
    CRequire (!(Test-Path $OutputDirectory)) 'PRESERVE_COMMON_CONTROLS';[IO.Directory]::CreateDirectory($OutputDirectory)|Out-Null
    $built=CEnvelope $PreparedInputs $Cell $CellResult $NativeControllerReceipt $HostJavaToolOptions;$expected=$built.envelope;$files=$built.portableFiles;$null=CAssert $expected $expected $files
    $recipes=@(Get-AppendCommonRecipes);CRequire ($recipes.Count -eq 24 -and @($recipes|ForEach-Object probes).Count -eq 35) 'APPEND_COMMON_MATRIX_24_35'
    Save-AppendArt "$OutputDirectory/actual-source-io-envelope.json" $expected
    $rows=@(foreach($recipe in $recipes){$probes=@(foreach($probe in $recipe.probes){$value=CMutate $expected $probe.name $files;$path="$OutputDirectory/$($recipe.id)-$($probe.name).json";Save-AppendArt $path @{schema='append-shared-synthetic-control-input-v1';controlId=$recipe.id;category=$recipe.category;subprobe=$probe.name;syntheticMutation=(!$probe.accept);nativeReportRewritten=$false;envelope=$value};$stored=Read-AppendArtJson $path;$reason=$null;try{$null=CAssert $stored.envelope $expected $files}catch{$reason=$_.Exception.Message};CRequire ((($null -eq $reason) -eq $probe.accept) -and $reason -ceq $probe.reason) ('APPEND_COMMON_CONTROL_DIAGNOSTIC_'+$recipe.id+'_'+$probe.name+':'+$reason);@{name=$probe.name;expectedAccepted=$probe.accept;actualAccepted=($null -eq $reason);expectedDiagnostic=$probe.reason;diagnostic=$reason;passed=$true;input=ASdkRecord $path}});@{id=$recipe.id;category=$recipe.category;passed=$true;subprobeCount=$probes.Count;probes=$probes}})
    foreach($record in $expected.sourceBindings){ASdkCheck $record}
    $result=@{schema='append-shared-io-controls-v1';scope='IO_ONLY_NO_NEW_PRODUCT_CRYPTO_COVERAGE_OR_ANDROID_EXECUTION_CREDIT';cell=$Cell;source=$expected.source;sourceEnvelope=ASdkRecord "$OutputDirectory/actual-source-io-envelope.json";sourceBindings=$expected.sourceBindings;matrixSha256=$expected.binding.matrixSha256;allPassed=$true;controlCount=24;negativeCount=23;subprobeCount=35;rows=$rows;nativeReportsModified=$false;nativeProcessesStarted=0;productCaseCredit=0;coverageCredit=0;androidExecutionCredit=0;readerSources=@((ASdkRecord "$PSScriptRoot/Envelope.ps1"),(ASdkRecord "$PSScriptRoot/Recipes.ps1"));releaseQualified=$false}
    Save-AppendArt "$OutputDirectory/result.json" $result
    CRequire (@(Get-ChildItem $OutputDirectory -File).Count -eq 37) 'APPEND_COMMON_OUTPUT_CLOSURE';ASdkRecord "$OutputDirectory/result.json"
}
