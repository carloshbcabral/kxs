# IO-derived common view of actual host/cell evidence. It is never a native report.
. "$PSScriptRoot/Detached-TransportFunctions.ps1"
function Copy-DdSharedValue($Value) { ConvertFrom-DdJson ($Value|ConvertTo-Json -Depth 90) }
function Test-DdSharedEqual($Left,$Right) { [Linq.Enumerable]::SequenceEqual[byte]((ConvertTo-DdJsonBytes $Left),(ConvertTo-DdJsonBytes $Right)) }
function New-DdSharedArchive($Files,$NameOverrides=$null) {
    $names=[string[]]@($Files.Keys);[Array]::Sort($names,[StringComparer]::Ordinal)
    $memory=[IO.MemoryStream]::new()
    $archive=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Create,$true)
    $records=@()
    try {
        foreach($name in $names){
            $bytes=[byte[]]$Files[$name]
            $actualName=if($null -ne $NameOverrides -and $NameOverrides.Contains($name)){$NameOverrides[$name]}else{$name}
            $entry=$archive.CreateEntry($actualName,[IO.Compression.CompressionLevel]::NoCompression)
            $entry.LastWriteTime=[DateTimeOffset]::new(2000,1,1,0,0,0,[TimeSpan]::Zero)
            $stream=$entry.Open();try{$stream.Write($bytes)}finally{$stream.Dispose()}
            $records+=@{name=$name;bytes=$bytes.Length;sha256=(Get-DdHash $bytes)}
        }
    } finally { $archive.Dispose() }
    try{$zip=$memory.ToArray()}finally{$memory.Dispose()}
    Copy-DdSharedValue @{count=$names.Count;bytes=$zip.Length;sha256=(Get-DdHash $zip);entries=$records;zipBase64=[Convert]::ToBase64String($zip)}
}
function Get-DdSharedPortableFiles([string]$Root) {
    Assert-DetachedNoReparse $Root
    $expected=@(foreach($number in 1..40){foreach($name in @('document.xml','public-key.x509','resource.bin','reference-uri.txt')){'DD'+$number.ToString('D3')+'/'+$name}})
    $entries=@(Get-ChildItem -LiteralPath $Root -Recurse -Force)
    foreach($entry in $entries){Assert-DetachedNoReparse $entry.FullName}
    $files=@($entries|Where-Object {!$_.PSIsContainer})
    $names=@($files|ForEach-Object {[IO.Path]::GetRelativePath($Root,$_.FullName).Replace('\','/')})
    Assert-Dd ($files.Count -eq 160 -and @($names|Where-Object {$_ -cnotin $expected}).Count -eq 0 -and @($names|Sort-Object -Unique -CaseSensitive).Count -eq 160) 'DD_COMMON_CAPTURE_SET'
    $directories=@($entries|Where-Object PSIsContainer|ForEach-Object {[IO.Path]::GetRelativePath($Root,$_.FullName).Replace('\','/')})
    Assert-Dd ($directories.Count -eq 40 -and @($directories|Where-Object {$_ -cnotmatch '^DD0(?:0[1-9]|[12][0-9]|3[0-9]|40)$'}).Count -eq 0) 'DD_COMMON_CAPTURE_SET'
    $result=[ordered]@{}
    foreach($file in $files){Assert-Dd ($file.Length -le 65536) 'DD_COMMON_CAPTURE_BOUND';$result[[IO.Path]::GetRelativePath($Root,$file.FullName).Replace('\','/')]=[IO.File]::ReadAllBytes($file.FullName)}
    $result
}
function Get-DdSharedNative($Receipt,[string]$LaunchPath,[string]$Relation,$WorkloadParentPid) {
    $native=Read-DdJson $Receipt;$launch=Read-DdJson $LaunchPath
    Assert-Dd ((Test-DdTrue $native.passed) -and (Test-DdTrue $native.exited) -and (Test-DdFalse $native.timedOut) -and $native.nativeExit -eq 0 -and $native.pid -gt 0 -and $native.pid -eq $launch.pid -and @($native.warnings).Count -eq 0) 'DD_COMMON_NATIVE_SOURCE'
    @{controllerPid=$native.pid;parentRelation=$Relation;workloadParentPid=$WorkloadParentPid;launch=(Get-FileRecord $LaunchPath);arguments=@($launch.arguments);terminal=@{passed=$native.passed;exited=$native.exited;timedOut=$native.timedOut;nativeExit=$native.nativeExit;warningCount=@($native.warnings).Count}}
}
function Get-DdSharedEnvelope($Context,[string]$Platform,[string]$SourceDirectory,[string]$NativeControllerReceipt,[string]$Cell) {
    Assert-Dd ($Platform -cin @('HOST','ANDROID')) 'DD_COMMON_PLATFORM'
    $source=[IO.Path]::GetFullPath($SourceDirectory);$receipt=[IO.Path]::GetFullPath($NativeControllerReceipt)
    Assert-DetachedNoReparse $source;Assert-DetachedNoReparse $receipt
    $records=[Collections.Generic.List[object]]::new();$records.Add((Get-FileRecord (Join-Path $Context.build 'consumer-inputs.json')))
    $records.Add((Get-FileRecord $receipt))
    if($Platform -ceq 'HOST'){
        Assert-Dd ($source -ieq [IO.Path]::GetFullPath((Split-Path -Parent $Context.prepared.hostBinding.observations.path)) -and $receipt -ieq [IO.Path]::GetFullPath($Context.prepared.hostBinding.controller.path) -and $Cell -cin @('HOST','host')) 'DD_COMMON_HOST_SOURCE'
        $Cell='host'
        $expected=Get-DdExpectedRows $Context.matrix 'HOST'
        $wire=[IO.File]::ReadAllText($Context.prepared.hostBinding.observations.path).Replace("`r`n","`n")
        $rows=Assert-DdWire $wire $expected 'HOST'
        $summary=[IO.File]::ReadAllText((Join-Path $source 'summary.txt')).Replace("`r`n","`n")
        Assert-Dd ($summary -ceq "scope=HOST`nmatrix=detached-public192-v1`ncompleted=false`nworkloadCompleted=true`nrows=192`nexecuted=191`npassed=191`nnotExecuted=1`noriginalCaptures=40`nportableFiles=160`nopaqueSupplements=0`nmain=HOST_MAIN_SURROGATE`n") 'DD_COMMON_HOST_SUMMARY'
        Assert-Dd ([IO.File]::ReadAllText((Join-Path $source 'paired-key-usage.tsv')).Replace("`r`n","`n") -ceq $Context.usage) 'DD_COMMON_USAGE'
        $sourceEntries=@(Get-ChildItem -LiteralPath $source -Recurse -Force)
        $sourceFiles=@($sourceEntries|Where-Object {!$_.PSIsContainer})
        $sourceDirectories=@($sourceEntries|Where-Object PSIsContainer)
        Assert-Dd ($sourceFiles.Count -eq 163 -and $sourceDirectories.Count -eq 41) 'DD_COMMON_HOST_FILE_SET'
        foreach($entry in $sourceEntries){Assert-DetachedNoReparse $entry.FullName}
        $top=@(Get-ChildItem -LiteralPath $source -Force)
        Assert-Dd ($top.Count -eq 4 -and @($top|Where-Object {$_.Name -cnotin @('portable','summary.txt','observations.tsv','paired-key-usage.tsv')}).Count -eq 0) 'DD_COMMON_HOST_FILE_SET'
        $files=Get-DdSharedPortableFiles (Join-Path $source 'portable')
        $portable=New-DdSharedArchive $files
        $null=Read-DdArchive $portable $Context 'portable'
        $native=Get-DdSharedNative $receipt $Context.prepared.hostBinding.launch.path 'NOT_RECORDED_BY_STANDALONE_HOST' $null
        $hostNative=Read-DdJson $receipt
        Assert-Dd ($hostNative.stdout -cin @("DETACHED_HOST_REQUIRED191_PASS_ROW192_KEYSTORE_NEX`n","DETACHED_HOST_REQUIRED191_PASS_ROW192_KEYSTORE_NEX`r`n")) 'DD_COMMON_NATIVE_SOURCE'
        $provider=@{identityAndOrderUnchanged=$true;evidence='PINNED_SHARED_SUITE_POSTCONDITION_AND_ACTUAL_HOST_SUCCESS_MARKER'}
        $archiveOrigin='POST_NATIVE_IO_ENVELOPE_OF_ACTUAL_HOST_FILES'
        foreach($file in $sourceFiles){$records.Add((Get-FileRecord $file.FullName))}
        foreach($record in @($Context.prepared.hostBinding.launch,$Context.prepared.hostBinding.argumentFile,$Context.prepared.hostBinding.inputs,$Context.prepared.hostBinding.sharedSourceManifest)){Assert-DetachedBoundFile $record;$records.Add($record)}
    }else{
        Assert-Dd ($Cell -cin @('api30-debug','api30-r8','api37-debug','api37-r8')) 'DD_COMMON_CELL'
        $admission=ConvertFrom-DdJson (& "$PSScriptRoot/Read-DetachedCell.ps1" -PreparedInputs (Join-Path $Context.build 'consumer-inputs.json') -CellResult (Join-Path $source 'result.json') -NativeControllerReceipt $receipt | Out-String)
        Assert-Dd ((Test-DdTrue $admission.passed) -and $admission.cell -ceq $Cell) 'DD_COMMON_ANDROID_SOURCE'
        $cellResult=Read-DdJson (Join-Path $source 'result.json');Assert-DetachedBoundFile $cellResult.report.result
        $readback=Read-DdJson $cellResult.report.result.path;Assert-DetachedBoundFile $readback.reports
        $report=Read-DdJson $readback.reports.path
        $admitted=Assert-DdAndroidReport $report $Context $Cell $admission.apk.sha256
        $rows=$admitted.rows;$portable=Copy-DdSharedValue $report.generatedArtifacts.portable
        $native=Get-DdSharedNative $receipt (Join-Path (Split-Path -Parent $receipt) 'launch.json') 'ADB_CHILDREN_LINKED_TO_OWNED_CELL_CONTROLLER' $readback.nativeParentPid
        Assert-Dd ($native.workloadParentPid -eq $native.controllerPid) 'DD_COMMON_ANDROID_SOURCE'
        $provider=@{identityAndOrderUnchanged=$report.providerReport.identityAndOrderUnchanged;evidence='ACTUAL_ANDROID_PROVIDER_REPORT_AND_NATIVE_CELL_LINEAGE'}
        $archiveOrigin='ACTUAL_ANDROID_NATIVE_ZIP_FROM_VALIDATED_INSTRUMENTATION_REPORT'
        foreach($record in @($admission.cellResult,$readback.reports,$cellResult.report.result,$readback.nativeStdout)+@($readback.generatedFiles)+@($admission.sourceBindings)){$records.Add($record)}
    }
    Assert-DdPrivateWorkerDetails $rows[184].details 'DD_COMMON_PRIVATE_WORKER_WITNESS'
    $privateReads=[int]$rows[184].details[3].Substring('PRIVATE_READS='.Length)
    $publicReads=[int]$rows[189].details[-1].Substring('PUBLIC_READS='.Length)
    $main=@{scope=$(if($Platform -ceq 'HOST'){'HOST_MAIN_SURROGATE'}else{'ANDROID_MAIN'});entryOnMain=$true;resumedOnMain=$true;workerPrivateMetadataReads=$privateReads;workerPublicMetadataReads=$publicReads;workerResolverCalls=1;cancelledResolverCalls=1;cancelledResolverDeliveries=0;heartbeat=1}
    $binding=@{};foreach($name in @('classesJarSha256','matrixSha256','sharedSourceManifestSha256','pairedKeyManifestSha256','hostObservationsSha256')){$binding[$name]=$Context.binding[$name]}
    $distinct=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($record in $records){Assert-DetachedBoundFile $record;$path=[IO.Path]::GetFullPath($record.path);if($distinct.ContainsKey($path)){Assert-Dd (Test-DdSharedEqual $distinct[$path] $record) 'DD_COMMON_SOURCE_BINDING'}else{$distinct.Add($path,$record)}}
    Copy-DdSharedValue @{schema='detached-shared-io-envelope-v1';scope='IO_DERIVED_FROM_ACTUAL_SOURCE_NOT_A_NATIVE_REPORT';source=@{platform=$Platform;directory=$source;nativeController=(Get-FileRecord $receipt);cell=$Cell};binding=$binding;state=@{completed=($Platform -ceq 'ANDROID');allPassed=($Platform -ceq 'ANDROID');releaseQualified=$false;count=192;passed=$(if($Platform -ceq 'HOST'){191}else{192});notExecuted=$(if($Platform -ceq 'HOST'){1}else{0});operations=$(if($Platform -ceq 'HOST'){290}else{292});resolverCalls=$(if($Platform -ceq 'HOST'){125}else{126});deliveries=$(if($Platform -ceq 'HOST'){118}else{119});explicitConstructorChecks=(Get-DetachedExplicitConstructorChecks $rows)};rows=$rows;main=$main;provider=$provider;native=$native;portable=$portable;archiveOrigin=$archiveOrigin;sourceBindings=@($distinct.Values|Sort-Object path -CaseSensitive);releaseQualified=$false}
}
function Assert-DdSharedEnvelope($Value,$Expected,$Context) {
    Assert-DdMembers $Value @('schema','scope','source','binding','state','rows','main','provider','native','portable','archiveOrigin','sourceBindings','releaseQualified') 'DD_COMMON_MEMBERSHIP'
    Assert-Dd ($Value.schema -ceq 'detached-shared-io-envelope-v1' -and $Value.scope -ceq 'IO_DERIVED_FROM_ACTUAL_SOURCE_NOT_A_NATIVE_REPORT' -and (Test-DdFalse $Value.releaseQualified)) 'DD_COMMON_SCOPE'
    Assert-Dd (Test-DdSharedEqual $Value.source $Expected.source) 'DD_COMMON_SOURCE_BINDING'
    Assert-Dd (Test-DdSharedEqual $Value.binding $Expected.binding) 'DD_COMMON_SOURCE_BINDING'
    Assert-Dd (Test-DdSharedEqual $Value.sourceBindings $Expected.sourceBindings) 'DD_COMMON_SOURCE_BINDING'
    foreach($record in $Value.sourceBindings){Assert-DetachedBoundFile $record}
    Assert-Dd ($Value.archiveOrigin -ceq $Expected.archiveOrigin) 'DD_COMMON_ARCHIVE_ORIGIN'
    Assert-DdMembers $Value.state @('completed','allPassed','releaseQualified','count','passed','notExecuted','operations','resolverCalls','deliveries','explicitConstructorChecks') 'DD_COMMON_STATE'
    foreach($name in @('completed','allPassed','releaseQualified')){Assert-Dd ($Value.state[$name] -is [bool]) 'DD_COMMON_BOOLEAN_TYPE';Assert-Dd ($Value.state[$name] -eq $Expected.state[$name]) 'DD_COMMON_STATE'}
    foreach($name in @('count','passed','notExecuted','operations','resolverCalls','deliveries','explicitConstructorChecks')){Assert-Dd ((Test-DdInteger $Value.state[$name]) -and $Value.state[$name] -eq $Expected.state[$name]) 'DD_COMMON_TOTALS'}
    Assert-Dd ($Value.rows -is [Array] -and $Value.rows.Count -eq 192) 'DD_COMMON_ROWS_COUNT'
    $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $required=@($Expected.rows.id)
    foreach($row in $Value.rows){Assert-Dd ($row.id -is [string] -and $row.id -cin $required) 'DD_COMMON_ROW_UNKNOWN';Assert-Dd ($ids.Add($row.id)) 'DD_COMMON_ROW_DUPLICATE'}
    for($index=0;$index -lt 192;$index++){
        $row=$Value.rows[$index];$expectedRow=$Expected.rows[$index]
        Assert-DdMembers $row @('id','status','observation','operations','resolverCalls','deliveries','details') 'DD_COMMON_ROW_MEMBERSHIP'
        Assert-Dd ($row.id -ceq $expectedRow.id) 'DD_COMMON_ROW_ORDER'
        $statusReason=if($row.id -ceq 'DD192'){'DD_COMMON_PLATFORM_KEYSTORE_STATE'}else{'DD_COMMON_ROW_STATUS'}
        Assert-Dd ($row.status -is [string] -and $row.status -ceq $expectedRow.status) $statusReason
        $observationReason=if($row.id -cin @('DD181','DD182','DD183','DD184','DD185','DD186','DD191')){'DD_COMMON_CANCELLATION'}else{'DD_COMMON_TYPED_OBSERVATION'}
        Assert-Dd ($row.observation -is [string] -and $row.observation -ceq $expectedRow.observation) $observationReason
        Assert-Dd ((Test-DdInteger $row.operations) -and $row.operations -eq $expectedRow.operations -and (Test-DdInteger $row.deliveries) -and $row.deliveries -eq $expectedRow.deliveries) 'DD_COMMON_ROW_COUNTS'
        Assert-Dd ((Test-DdInteger $row.resolverCalls) -and $row.resolverCalls -eq $expectedRow.resolverCalls) 'DD_COMMON_CALLBACK_COUNT'
        if($row.id -ceq 'DD185'){Assert-DdPrivateWorkerDetails $row.details 'DD_COMMON_PRIVATE_WORKER_WITNESS'}
        Assert-Dd (Test-DdSharedEqual $row.details $expectedRow.details) 'DD_COMMON_ROW_DETAILS'
    }
    Assert-DdMembers $Value.main @('scope','entryOnMain','resumedOnMain','workerPrivateMetadataReads','workerPublicMetadataReads','workerResolverCalls','cancelledResolverCalls','cancelledResolverDeliveries','heartbeat') 'DD_COMMON_MAIN'
    Assert-Dd ((Test-DdTrue $Value.main.entryOnMain) -and (Test-DdTrue $Value.main.resumedOnMain) -and $Value.main.scope -ceq $Expected.main.scope) 'DD_COMMON_MAIN'
    Assert-Dd ((Test-DdInteger $Value.main.workerPrivateMetadataReads) -and $Value.main.workerPrivateMetadataReads -eq 1 -and $Value.main.workerPrivateMetadataReads -eq $Expected.main.workerPrivateMetadataReads -and $Value.main.workerResolverCalls -eq 1) 'DD_COMMON_WORKER'
    Assert-Dd ((Test-DdInteger $Value.main.workerPublicMetadataReads) -and $Value.main.workerPublicMetadataReads -gt 0 -and $Value.main.workerPublicMetadataReads -eq $Expected.main.workerPublicMetadataReads) 'DD_COMMON_PUBLIC_WORKER'
    Assert-Dd (Test-DdSharedEqual $Value.main $Expected.main) 'DD_COMMON_MAIN'
    Assert-DdMembers $Value.provider @('identityAndOrderUnchanged','evidence') 'DD_COMMON_PROVIDER'
    Assert-Dd ((Test-DdTrue $Value.provider.identityAndOrderUnchanged) -and $Value.provider.evidence -ceq $Expected.provider.evidence) 'DD_COMMON_PROVIDER'
    Assert-DdMembers $Value.native @('controllerPid','parentRelation','workloadParentPid','launch','arguments','terminal') 'DD_COMMON_NATIVE_MEMBERSHIP'
    Assert-Dd ((Test-DdInteger $Value.native.controllerPid) -and $Value.native.controllerPid -eq $Expected.native.controllerPid -and $Value.native.parentRelation -ceq $Expected.native.parentRelation -and $Value.native.workloadParentPid -eq $Expected.native.workloadParentPid) 'DD_COMMON_NATIVE_PID'
    Assert-Dd (Test-DdSharedEqual $Value.native.launch $Expected.native.launch) 'DD_COMMON_NATIVE_LAUNCH'
    Assert-Dd (Test-DdSharedEqual $Value.native.arguments $Expected.native.arguments) 'DD_COMMON_NATIVE_ARGUMENTS'
    Assert-Dd (Test-DdSharedEqual $Value.native.terminal $Expected.native.terminal) 'DD_COMMON_NATIVE_TERMINAL'
    $null=Read-DdArchive $Value.portable $Context 'portable'
    Assert-Dd (Test-DdSharedEqual $Value.portable $Expected.portable) 'DD_COMMON_CAPTURE_SOURCE'
    $true
}
