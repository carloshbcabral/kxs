# Common views are IO projections of admitted actual evidence, never new native reports.
if ($null -eq (Get-Command Get-MrContext -CommandType Function -ErrorAction SilentlyContinue)) {
    . "$PSScriptRoot/MultiReference-TransportFunctions.ps1"
}
function Copy-MrSharedValue($Value) { ConvertFrom-DdJson ($Value|ConvertTo-Json -Depth 90) }
function Test-MrSharedEqual($Left,$Right) { [Linq.Enumerable]::SequenceEqual[byte]((ConvertTo-MrJsonBytes $Left),(ConvertTo-MrJsonBytes $Right)) }
function New-MrSharedArchive($Files,$NameOverrides=$null) {
    $names=[string[]]@($Files.psbase.Keys);[Array]::Sort($names,[StringComparer]::Ordinal)
    $memory=[IO.MemoryStream]::new();$archive=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Create,$true);$records=@()
    try{
        foreach($name in $names){
            $bytes=[byte[]]$Files[$name]
            $physical=if($null -ne $NameOverrides -and $NameOverrides.Contains($name)){$NameOverrides[$name]}else{$name}
            $entry=$archive.CreateEntry($physical,[IO.Compression.CompressionLevel]::NoCompression)
            $entry.LastWriteTime=[DateTimeOffset]::new(2000,1,1,0,0,0,[TimeSpan]::Zero)
            $stream=$entry.Open();try{$stream.Write($bytes)}finally{$stream.Dispose()}
            $records+=@{name=$name;bytes=$bytes.Length;sha256=(Get-DdHash $bytes)}
        }
    }finally{$archive.Dispose()}
    try{$bytes=$memory.ToArray()}finally{$memory.Dispose()}
    Copy-MrSharedValue @{count=$names.Count;bytes=$bytes.Length;sha256=(Get-DdHash $bytes);entries=$records;zipBase64=[Convert]::ToBase64String($bytes)}
}
function Get-MrSharedEntries([string]$Root) {
    Assert-MultiReferenceNoReparse $Root
    $pending=[Collections.Generic.Stack[string]]::new();$pending.Push([IO.Path]::GetFullPath($Root))
    $entries=[Collections.Generic.List[object]]::new()
    while($pending.Count -gt 0){
        foreach($entry in Get-ChildItem -LiteralPath $pending.Pop() -Force){
            Assert-Dd (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'MR_COMMON_REPARSE'
            Assert-Dd ($entries.Count -lt 512) 'MR_COMMON_SOURCE_BOUND';$entries.Add($entry)
            if($entry.PSIsContainer){$pending.Push($entry.FullName)}
        }
    }
    ,$entries.ToArray()
}
function Get-MrSharedPortableFiles([string]$Root,$Context) {
    $expected=@(foreach($id in $Context.matrix.captureIds){foreach($name in @('document.xml','public-key.x509','targets.tsv')){$id+'/'+$name}})
    $entries=Get-MrSharedEntries $Root;$files=@($entries|Where-Object {!$_.PSIsContainer});$directories=@($entries|Where-Object PSIsContainer)
    $names=@($files|ForEach-Object{[IO.Path]::GetRelativePath($Root,$_.FullName).Replace('\','/')})
    Assert-Dd ($files.Count -eq 87 -and @($names|Where-Object{$_ -cnotin $expected}).Count -eq 0 -and @($names|Sort-Object -Unique -CaseSensitive).Count -eq 87) 'MR_COMMON_CAPTURE_SET'
    Assert-Dd ($directories.Count -eq 29 -and @($directories|Where-Object{[IO.Path]::GetRelativePath($Root,$_.FullName) -cnotin $Context.matrix.captureIds}).Count -eq 0) 'MR_COMMON_CAPTURE_SET'
    $result=[ordered]@{}
    foreach($file in $files){Assert-Dd ($file.Length -gt 0 -and $file.Length -le 65536) 'MR_COMMON_CAPTURE_BOUND';$result[[IO.Path]::GetRelativePath($Root,$file.FullName).Replace('\','/')]=[IO.File]::ReadAllBytes($file.FullName)}
    $result
}
function Get-MrSharedNative([string]$Receipt,[string]$LaunchPath,[string]$Relation,$WorkloadParentPid) {
    $native=Read-DdJson $Receipt;$launch=Read-DdJson $LaunchPath
    Assert-MrHostNativeIdentity $native $launch
    Assert-MultiReferenceBoundFile $launch.executable
    foreach($stream in @('stdout','stderr')){Assert-Dd ([IO.File]::ReadAllText((Join-Path (Split-Path -Parent $Receipt) ($stream+'.log'))) -ceq $native[$stream]) 'MR_COMMON_NATIVE_STREAM'}
    @{controllerPid=$native.pid;parentRelation=$Relation;workloadParentPid=$WorkloadParentPid;launch=(Get-FileRecord $LaunchPath);arguments=@($launch.arguments);terminal=@{passed=$native.passed;exited=$native.exited;timedOut=$native.timedOut;nativeExit=$native.nativeExit;warningCount=@($native.warnings).Count}}
}
function Get-MrSharedEnvelope($Context,[ValidateSet('HOST','ANDROID')][string]$Platform,[string]$SourceDirectory,[string]$NativeControllerReceipt,[string]$Cell) {
    $source=[IO.Path]::GetFullPath($SourceDirectory);$receipt=[IO.Path]::GetFullPath($NativeControllerReceipt)
    Assert-MultiReferenceNoReparse $source;Assert-MultiReferenceNoReparse $receipt
    $records=[Collections.Generic.List[object]]::new()
    foreach($record in @((Get-FileRecord (Join-Path $Context.build 'consumer-inputs.json')),(Get-FileRecord $receipt),$Context.prepared.runtimeBinding,$Context.prepared.producerManifest,$Context.prepared.sharedSourceManifest)+@($Context.prepared.assets)+@($Context.prepared.sources)+@($Context.prepared.sourceOriginMap.origin)){$records.Add($record)}
    $hostInputs=Read-DdJson $Context.prepared.hostBinding.inputs.path
    foreach($record in @($hostInputs.sourceRecords)+@($hostInputs.outputFiles)+@($hostInputs.inputFiles)+@($hostInputs.runtimeJars)+@($hostInputs.productJar,$hostInputs.sourceManifest)){$records.Add($record)}
    foreach($record in $Context.prepared.hostBinding.psbase.Values){$records.Add($record)}
    $opaque=$null
    if($Platform -ceq 'HOST'){
        Assert-Dd ($source -ieq [IO.Path]::GetFullPath((Split-Path -Parent $Context.prepared.hostBinding.observations.path)) -and $receipt -ieq [IO.Path]::GetFullPath($Context.prepared.hostBinding.controller.path) -and $Cell -cin @('HOST','host')) 'MR_COMMON_HOST_SOURCE'
        $Cell='host';$wire=[IO.File]::ReadAllText($Context.prepared.hostBinding.observations.path).Replace("`r`n","`n")
        $rows=Assert-MrWire $wire $Context 'HOST'
        $summary=[IO.File]::ReadAllText((Join-Path $source 'summary.txt')).Replace("`r`n","`n")
        Assert-Dd ($summary -ceq "scope=HOST`nsharedCases=88`npassed=88`nplatformNotExecuted=1`ncreationCalls=70`nverificationCalls=73`npublicSignatureCalls=143`nconstructorChecks=2`nportableCaptures=29`nportableReferences=71`nreleaseQualified=false`n") 'MR_COMMON_HOST_SUMMARY'
        Assert-Dd ([IO.File]::ReadAllText((Join-Path $source 'paired-key-usage.tsv')).Replace("`r`n","`n") -ceq $Context.usage) 'MR_COMMON_USAGE'
        $entries=Get-MrSharedEntries $source;$sourceFiles=@($entries|Where-Object{!$_.PSIsContainer});$sourceDirectories=@($entries|Where-Object PSIsContainer)
        Assert-Dd ($sourceFiles.Count -eq 91 -and $sourceDirectories.Count -eq 30) 'MR_COMMON_HOST_FILE_SET'
        $top=@(Get-ChildItem -LiteralPath $source -Force)
        Assert-Dd ($top.Count -eq 5 -and @($top|Where-Object{$_.Name -cnotin @('portable','summary.txt','observations.tsv','paired-key-usage.tsv','public-fixture-declaration.tsv')}).Count -eq 0) 'MR_COMMON_HOST_FILE_SET'
        $assessmentPath=Join-Path (Split-Path -Parent $source) 'assessment.json';$assessment=Read-DdJson $assessmentPath
        Assert-Dd ($assessment.schema -ceq 'private-multireference-host-behavior-assessment-v1' -and (Test-DdTrue $assessment.passed) -and $assessment.sharedPassed -eq 88 -and $assessment.signatureCalls -eq 143 -and $assessment.constructorChecks -eq 2 -and $assessment.captureDocuments -eq 29 -and $assessment.captureReferences -eq 71 -and (@($assessment.platformNotExecuted)-join ',') -ceq 'K01') 'MR_COMMON_HOST_ASSESSMENT'
        foreach($record in @($assessment.native,$assessment.launch,$assessment.argfile,$assessment.wrapper,$assessment.inputs,$assessment.command)+@($assessment.files)){$records.Add($record)}
        Assert-Dd ([IO.Path]::GetFullPath($assessment.native.path) -ieq $receipt -and $assessment.native.sha256 -ceq (Get-Sha256 $receipt) -and $assessment.launch.sha256 -ceq $Context.prepared.hostBinding.launch.sha256 -and $assessment.argfile.sha256 -ceq $Context.prepared.hostBinding.argumentFile.sha256) 'MR_COMMON_HOST_ASSESSMENT'
        $records.Add((Get-FileRecord $assessmentPath))
        foreach($file in $sourceFiles){$records.Add((Get-FileRecord $file.FullName))}
        $portable=New-MrSharedArchive (Get-MrSharedPortableFiles (Join-Path $source 'portable') $Context)
        $null=Read-MrArchive $portable $Context 'portable'
        $native=Get-MrSharedNative $receipt $Context.prepared.hostBinding.launch.path 'NOT_RECORDED_BY_STANDALONE_HOST' $null
        $hostNative=Read-DdJson $receipt
        Assert-Dd ($hostNative.stdout -cin @("MULTIREFERENCE_HOST_SHARED88_PASS_K01_ANDROID_OPAQUE_NEX`n","MULTIREFERENCE_HOST_SHARED88_PASS_K01_ANDROID_OPAQUE_NEX`r`n")) 'MR_COMMON_NATIVE_SOURCE'
        $provider=@{identityAndOrderUnchanged=$true;evidence='BOUND_SHARED_SOURCE_AND_COMPILED_OUTPUT_POSTCONDITION_WITH_ACTUAL_NATIVE_FRAME_NOT_MARKER_ALONE'}
        $archiveOrigin='POST_NATIVE_IO_ARCHIVE_OF_ACTUAL_HOST_PUBLIC_FILES'
    }else{
        Assert-Dd ($Cell -cin @('api30-debug','api30-r8','api37-debug','api37-r8')) 'MR_COMMON_CELL'
        $admission=ConvertFrom-DdJson (& (Join-Path $Context.toolRoot 'Read-MultiReferenceCell.ps1') -PreparedInputs (Join-Path $Context.build 'consumer-inputs.json') -CellResult (Join-Path $source 'result.json') -NativeControllerReceipt $receipt|Out-String)
        Assert-Dd ((Test-DdTrue $admission.passed) -and $admission.cell -ceq $Cell) 'MR_COMMON_ANDROID_SOURCE'
        $cellResult=Read-DdJson (Join-Path $source 'result.json');Assert-MultiReferenceBoundFile $cellResult.report.result
        $readback=Read-DdJson $cellResult.report.result.path;Assert-MultiReferenceBoundFile $readback.reports
        $report=Read-DdJson $readback.reports.path;$admitted=Assert-MrAndroidReport $report $Context $Cell $admission.apk.sha256
        $rows=$admitted.rows;$portable=Copy-MrSharedValue $report.generatedArtifacts.portable;$opaque=Copy-MrSharedValue $report.generatedArtifacts.opaque
        $native=Get-MrSharedNative $receipt (Join-Path (Split-Path -Parent $receipt) 'launch.json') 'ADB_CHILDREN_LINKED_TO_OWNED_CELL_CONTROLLER' $readback.nativeParentPid
        Assert-Dd ($native.workloadParentPid -eq $native.controllerPid) 'MR_COMMON_ANDROID_SOURCE'
        $provider=@{identityAndOrderUnchanged=$report.providerReport.identityAndOrderUnchanged;evidence='ACTUAL_ANDROID_PROVIDER_REPORT_WITH_VALIDATED_APK_AND_NATIVE_CELL_LINEAGE'}
        $archiveOrigin='ACTUAL_ANDROID_NATIVE_ARCHIVES_FROM_ADMITTED_INSTRUMENTATION'
        foreach($record in @($admission.cellResult,$readback.reports,$cellResult.report.result,$readback.nativeStdout)+@($readback.generatedFiles)+@($admission.sourceBindings)){$records.Add($record)}
    }
    $private=@($rows|Where-Object id -CEQ 'F04')[0];$public=@($rows|Where-Object id -CEQ 'F11')[0]
    $main=@{scope=$public.details[0];entryOnMain=($public.details[1] -ceq 'ENTRY_MAIN=true');resumedOnMain=($public.details[2] -ceq 'RESUMED_MAIN=true');workerPrivateMetadataReads=[int]$private.details[3].Substring('PRIVATE_READS='.Length);workerPublicMetadataReads=[int]$public.details[3].Substring('PUBLIC_READS='.Length);privateExportReads=[int]$private.details[4].Substring('EXPORT_READS='.Length);payloadReadDispatched=($public.details[4] -ceq 'PAYLOAD_READ_DISPATCHED=true')}
    $binding=@{};foreach($name in @('classesJarSha256','matrixSha256','sharedSourceManifestSha256','pairedKeyManifestSha256','hostObservationsSha256','publicDeclarationSha256')){$binding[$name]=$Context.binding[$name]}
    foreach($path in @($receipt,(Join-Path (Split-Path -Parent $receipt) 'launch.json'),(Join-Path (Split-Path -Parent $receipt) 'stdout.log'),(Join-Path (Split-Path -Parent $receipt) 'stderr.log'))){$records.Add((Get-FileRecord $path))}
    $distinct=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($record in $records){Assert-MultiReferenceBoundFile $record;$path=[IO.Path]::GetFullPath($record.path);$plain=Get-FileRecord $path;if($distinct.ContainsKey($path)){Assert-Dd (Test-MrSharedEqual $distinct[$path] $plain) 'MR_COMMON_SOURCE_BINDING'}else{$distinct.Add($path,$plain)}}
    $creations=[int]($rows.creationCalls|Measure-Object -Sum).Sum;$verifications=[int]($rows.verificationCalls|Measure-Object -Sum).Sum;$constructors=[int]($rows.constructorChecks|Measure-Object -Sum).Sum
    Copy-MrSharedValue @{schema='multireference-shared-io-envelope-v1';scope='IO_DERIVED_FROM_ACTUAL_SOURCE_NOT_A_NATIVE_REPORT';source=@{platform=$Platform;directory=$source;nativeController=(Get-FileRecord $receipt);cell=$Cell};binding=$binding;state=@{completed=($Platform -ceq 'ANDROID');allPassed=($Platform -ceq 'ANDROID');sharedWorkloadCompleted=$true;releaseQualified=$false;count=89;passed=$(if($Platform -ceq 'HOST'){88}else{89});notExecuted=$(if($Platform -ceq 'HOST'){1}else{0});creationCalls=$creations;verificationCalls=$verifications;operations=($creations+$verifications);explicitConstructorChecks=$constructors;captureDocuments=$(if($Platform -ceq 'HOST'){29}else{30});captureReferences=$(if($Platform -ceq 'HOST'){71}else{73})};rows=$rows;main=$main;provider=$provider;native=$native;portable=$portable;opaque=$opaque;archiveOrigin=$archiveOrigin;sourceBindings=@($distinct.Values|Sort-Object path -CaseSensitive);releaseQualified=$false}
}
function Assert-MrSharedEnvelope($Value,$Expected,$Context) {
    Assert-DdMembers $Value @('schema','scope','source','binding','state','rows','main','provider','native','portable','opaque','archiveOrigin','sourceBindings','releaseQualified') 'MR_COMMON_MEMBERSHIP'
    Assert-Dd ($Value.schema -ceq 'multireference-shared-io-envelope-v1' -and $Value.scope -ceq 'IO_DERIVED_FROM_ACTUAL_SOURCE_NOT_A_NATIVE_REPORT' -and (Test-DdFalse $Value.releaseQualified)) 'MR_COMMON_SCOPE'
    foreach($name in @('source','binding','sourceBindings')){Assert-Dd (Test-MrSharedEqual $Value[$name] $Expected[$name]) 'MR_COMMON_SOURCE_BINDING'}
    foreach($record in $Value.sourceBindings){Assert-MultiReferenceBoundFile $record}
    Assert-Dd ($Value.archiveOrigin -ceq $Expected.archiveOrigin) 'MR_COMMON_ARCHIVE_ORIGIN'
    Assert-DdMembers $Value.state @('completed','allPassed','sharedWorkloadCompleted','releaseQualified','count','passed','notExecuted','creationCalls','verificationCalls','operations','explicitConstructorChecks','captureDocuments','captureReferences') 'MR_COMMON_STATE'
    foreach($name in @('completed','allPassed','sharedWorkloadCompleted','releaseQualified')){Assert-Dd ($Value.state[$name] -is [bool]) 'MR_COMMON_BOOLEAN_TYPE';Assert-Dd ($Value.state[$name] -eq $Expected.state[$name]) 'MR_COMMON_STATE'}
    foreach($name in @('count','passed','notExecuted','creationCalls','verificationCalls','operations','explicitConstructorChecks','captureDocuments','captureReferences')){Assert-Dd ((Test-DdInteger $Value.state[$name]) -and $Value.state[$name] -eq $Expected.state[$name]) 'MR_COMMON_TOTALS'}
    Assert-Dd ($Value.rows -is [Array] -and $Value.rows.Count -eq 89) 'MR_COMMON_ROWS_COUNT'
    $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$required=@($Expected.rows.id)
    foreach($row in $Value.rows){Assert-Dd ($row.id -is [string] -and $row.id -cin $required) 'MR_COMMON_ROW_UNKNOWN';Assert-Dd ($ids.Add($row.id)) 'MR_COMMON_ROW_DUPLICATE'}
    for($index=0;$index -lt 89;$index++){
        $row=$Value.rows[$index];$expectedRow=$Expected.rows[$index]
        Assert-DdMembers $row @('id','status','creationCalls','verificationCalls','constructorChecks','operations','details') 'MR_COMMON_ROW_MEMBERSHIP'
        Assert-Dd ($row.id -ceq $expectedRow.id) 'MR_COMMON_ROW_ORDER'
        $reason=if($row.id -ceq 'K01'){'MR_COMMON_PLATFORM_KEYSTORE_STATE'}else{'MR_COMMON_ROW_STATUS'}
        Assert-Dd ($row.status -is [string] -and $row.status -ceq $expectedRow.status) $reason
        foreach($name in @('creationCalls','verificationCalls')){Assert-Dd ((Test-DdInteger $row[$name]) -and $row[$name] -eq $expectedRow[$name]) 'MR_COMMON_CALL_COUNT'}
        foreach($name in @('constructorChecks','operations')){Assert-Dd ((Test-DdInteger $row[$name]) -and $row[$name] -eq $expectedRow[$name]) 'MR_COMMON_ROW_COUNTS'}
        Assert-Dd ($row.details -is [Array] -and @($row.details|Where-Object{$_ -isnot [string]}).Count -eq 0) 'MR_COMMON_ROW_DETAILS'
        if($row.id -ceq 'F03'){Assert-Dd (Test-MrSharedEqual $row.details $expectedRow.details) 'MR_COMMON_TYPED_OBSERVATION'}
        if($row.id -ceq 'F04'){Assert-Dd (Test-MrSharedEqual $row.details @('ENTRY_MAIN=true','PRIVATE_METADATA_WORKER=true','RESUMED_MAIN=true','PRIVATE_READS=1','EXPORT_READS=0','SAME_CANCELLATION=true')) 'MR_COMMON_PRIVATE_WORKER_WITNESS'}
        if($row.id -ceq 'F10'){Assert-Dd (Test-MrSharedEqual $row.details $expectedRow.details) 'MR_COMMON_OWNERSHIP'}
        if($row.id -cin @('F05','F06','F07','F14')){Assert-Dd (Test-MrSharedEqual $row.details $expectedRow.details) 'MR_COMMON_CANCELLATION'}
        Assert-Dd (Test-MrSharedEqual $row.details $expectedRow.details) 'MR_COMMON_ROW_DETAILS'
    }
    Assert-DdMembers $Value.main @('scope','entryOnMain','resumedOnMain','workerPrivateMetadataReads','workerPublicMetadataReads','privateExportReads','payloadReadDispatched') 'MR_COMMON_MAIN'
    Assert-Dd ((Test-DdTrue $Value.main.entryOnMain) -and (Test-DdTrue $Value.main.resumedOnMain) -and $Value.main.scope -ceq $Expected.main.scope) 'MR_COMMON_MAIN'
    Assert-Dd ((Test-DdInteger $Value.main.workerPrivateMetadataReads) -and $Value.main.workerPrivateMetadataReads -eq 1 -and $Value.main.workerPrivateMetadataReads -eq $Expected.main.workerPrivateMetadataReads -and (Test-DdInteger $Value.main.privateExportReads) -and $Value.main.privateExportReads -eq 0) 'MR_COMMON_WORKER'
    Assert-Dd ((Test-DdInteger $Value.main.workerPublicMetadataReads) -and $Value.main.workerPublicMetadataReads -gt 0 -and $Value.main.workerPublicMetadataReads -eq $Expected.main.workerPublicMetadataReads -and (Test-DdTrue $Value.main.payloadReadDispatched)) 'MR_COMMON_PUBLIC_WORKER'
    Assert-Dd (Test-MrSharedEqual $Value.main $Expected.main) 'MR_COMMON_MAIN'
    Assert-DdMembers $Value.provider @('identityAndOrderUnchanged','evidence') 'MR_COMMON_PROVIDER'
    Assert-Dd ((Test-DdTrue $Value.provider.identityAndOrderUnchanged) -and $Value.provider.evidence -ceq $Expected.provider.evidence) 'MR_COMMON_PROVIDER'
    Assert-DdMembers $Value.native @('controllerPid','parentRelation','workloadParentPid','launch','arguments','terminal') 'MR_COMMON_NATIVE_MEMBERSHIP'
    Assert-Dd ((Test-DdInteger $Value.native.controllerPid) -and $Value.native.controllerPid -eq $Expected.native.controllerPid -and $Value.native.parentRelation -ceq $Expected.native.parentRelation -and $Value.native.workloadParentPid -eq $Expected.native.workloadParentPid) 'MR_COMMON_NATIVE_PID'
    Assert-Dd (Test-MrSharedEqual $Value.native.launch $Expected.native.launch) 'MR_COMMON_NATIVE_LAUNCH'
    Assert-Dd (Test-MrSharedEqual $Value.native.arguments $Expected.native.arguments) 'MR_COMMON_NATIVE_ARGUMENTS'
    Assert-Dd (Test-MrSharedEqual $Value.native.terminal $Expected.native.terminal) 'MR_COMMON_NATIVE_TERMINAL'
    $null=Read-MrArchive $Value.portable $Context 'portable';Assert-Dd (Test-MrSharedEqual $Value.portable $Expected.portable) 'MR_COMMON_CAPTURE_SOURCE'
    Assert-Dd (Test-MrSharedEqual $Value.opaque $Expected.opaque) 'MR_COMMON_OPAQUE_SOURCE'
    if($null -ne $Value.opaque){$null=Read-MrArchive $Value.opaque $Context 'opaque'}
    $true
}
function Get-MrSharedOutputRoot($Context) {
    $packet=[IO.Path]::GetFullPath('..',$PSScriptRoot)
    $configuredRoot = [Environment]::GetEnvironmentVariable('KXS_ANDROID_SHARED_ENVELOPE_ROOT')
    if (![string]::IsNullOrWhiteSpace($configuredRoot)) {
        if (![IO.Path]::IsPathFullyQualified($configuredRoot)) { throw 'KXS_ANDROID_SHARED_ENVELOPE_ROOT_ABSOLUTE_PATH_REQUIRED' }
        $private = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($configuredRoot))
        if ($packet -ieq $private) { return Join-Path $packet 'evidence' }
    }
    $Context.build
}
