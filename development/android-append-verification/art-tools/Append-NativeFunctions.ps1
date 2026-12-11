# Adapted existing actual ADB/owner lineage checks; IO only.
. "$PSScriptRoot/Append-ArtContext.ps1"
function Read-AppendArtJson([string]$Path){Get-Content -Raw $Path|ConvertFrom-Json -AsHashtable -DateKind String}
function ASdkContained([string]$Path,[string]$Root,[string]$Code) {
    ASdkRequire ([IO.Path]::IsPathFullyQualified($Path)) $Code
    $full=[IO.Path]::GetFullPath($Path);$prefix=[IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar
    ASdkRequire ($full.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) $Code
    ASdkNoReparse $full
    $full
}

function ASdkArguments($Actual,$Expected,[string]$Code) {
    ASdkRequire (@($Actual).Count -eq @($Expected).Count) $Code
    for($index=0;$index -lt $Expected.Count;$index++){ASdkRequire ($Actual[$index] -is [string] -and $Actual[$index] -ceq $Expected[$index]) $Code}
}

function Read-AppendAdbTerminal([string]$Directory,[string]$Executable,[string[]]$Arguments) {
    $native=Read-AppendArtJson (Join-Path $Directory 'terminal.json')
    ASdkRequire ($native.schema -ceq 'kxs-owned-process-v1' -and (ASdkTrue $native.passed) -and (ASdkFalse $native.timedOut) -and (ASdkInteger $native.nativeExit) -and $native.nativeExit -eq 0 -and (ASdkInteger $native.pid) -and $native.pid -gt 0 -and (ASdkInteger $native.processStartTicksUtc) -and $native.processStartTicksUtc -gt 0 -and @($native.warnings).Count -eq 0 -and @($native.unexpectedStderr).Count -eq 0) 'APPEND_NATIVE_TERMINAL'
    ASdkRequire ([IO.Path]::GetFullPath($native.executable) -ieq [IO.Path]::GetFullPath($Executable)) 'APPEND_NATIVE_EXECUTABLE'
    ASdkArguments $native.arguments $Arguments 'APPEND_NATIVE_ARGUMENTS'
    foreach($stream in @('stdout','stderr')){ASdkCheck $native[$stream];ASdkRequire ([IO.Path]::GetFullPath($native[$stream].path) -ieq [IO.Path]::GetFullPath((Join-Path $Directory ($stream+'.log')))) 'APPEND_NATIVE_STREAM_PATH'}
    $start=[DateTimeOffset]::Parse($native.startedUtc,[Globalization.CultureInfo]::InvariantCulture);$end=[DateTimeOffset]::Parse($native.finishedUtc,[Globalization.CultureInfo]::InvariantCulture)
    ASdkRequire ($end -ge $start -and ($end-$start).TotalSeconds -le 125) 'APPEND_NATIVE_TIME'
    @{record=(ASdkRecord (Join-Path $Directory 'terminal.json'));pid=$native.pid;startTicks=$native.processStartTicksUtc;parentPid=$native.parentPid;parentStartTicks=$native.parentStartTicksUtc;arguments=$native.arguments;stdout=[IO.File]::ReadAllText($native.stdout.path);stderr=[IO.File]::ReadAllText($native.stderr.path);stdoutRecord=$native.stdout;stderrRecord=$native.stderr}
}

function Read-AppendCellLineage([string]$Directory,$Context,[string]$Cell,[string]$ApkSha256) {
    $directory=ASdkContained $Directory (Join-Path $Context.build 'execution') 'APPEND_CELL_PATH'
    $bindings=Read-AppendArtJson (Join-Path $directory 'input-bindings.json')
    Ar-Members $bindings @('cell','owner','packaging','sdk','prepared','apk') 'APPEND_CELL_BINDINGS'
    ASdkRequire ($bindings.cell -ceq $Cell -and $bindings.prepared.sha256 -ceq (ASdkHash (Join-Path $Context.build 'consumer-inputs.json')) -and $bindings.apk.sha256 -ceq $ApkSha256) 'APPEND_CELL_BINDINGS'
    foreach($record in @($bindings.owner,$bindings.packaging,$bindings.sdk,$bindings.prepared,$bindings.apk)){ASdkCheck $record}
    $owner=Read-AppendArtJson $bindings.owner.path;$packaging=Read-AppendArtJson $bindings.packaging.path;$sdk=Read-AppendArtJson $bindings.sdk.path
    ASdkRequire ((ASdkTrue $packaging.passed) -and $packaging.profile -ceq 'Append' -and $packaging.preparedInputs.sha256 -ceq $bindings.prepared.sha256 -and (ASdkTrue $sdk.passed) -and (ASdkFalse $sdk.releaseQualified) -and $sdk.androidExecution -ceq 'NEX') 'APPEND_CELL_PREREQUISITES'
    foreach($record in @($packaging.preparedInputs,$packaging.buildReceipt,$packaging.typedInputs,$packaging.runtimeInputs,$sdk.plan,$sdk.nativeResults,$sdk.terminal,$sdk.r8Mapping)){ASdkCheck $record}
    ASdkCheck $sdk.parentController.parent.records[0]
    $sdkAttempt=Split-Path -Leaf (Split-Path -Parent $sdk.nativeResults.path)
    $null=Assert-AppendSdkNative (Split-Path -Parent $sdk.plan.path) $sdkAttempt $sdk.parentController.parent.records[0].path
    $variant=if($Cell.EndsWith('debug',[StringComparison]::Ordinal)){'debug'}else{'release'}
    $selected=@($packaging.variants | Where-Object variant -CEQ $variant);$inspected=@($sdk.variants | Where-Object variant -CEQ $variant)
    ASdkRequire ($selected.Count -eq 1 -and $inspected.Count -eq 1 -and $selected[0].apk.sha256 -ceq $ApkSha256 -and $inspected[0].apk.sha256 -ceq $ApkSha256 -and (ASdkTrue $inspected[0].signatureVerified) -and (ASdkTrue $inspected[0].tamperedSignedContentRejected) -and (ASdkTrue $inspected[0].entryPointPresent) -and $inspected[0].duplicateClasses -eq 0 -and $inspected[0].forbiddenNamedCryptoClasses -eq 0) 'APPEND_CELL_APK'
    $api=if($Cell.StartsWith('api30',[StringComparison]::Ordinal)){30}else{37}
    ASdkRequire ((ASdkInteger $owner.api) -and $owner.api -eq $api -and (ASdkInteger $owner.port) -and $owner.port -ge 5554 -and $owner.port -le 5682 -and $owner.port%2 -eq 0 -and $owner.serial -ceq ('emulator-'+$owner.port) -and $owner.avd -cmatch '^[A-Za-z0-9_.-]+$' -and (ASdkInteger $owner.launcherPid) -and $owner.launcherPid -gt 0 -and (ASdkInteger $owner.qemuPid) -and $owner.qemuPid -gt 0 -and $owner.launcherPid -ne $owner.qemuPid -and $owner.readOnly -is [bool]) 'APPEND_OWNER_IDENTITY'
    ASdkRequire (@($owner.toolFiles).Count -eq 2) 'APPEND_OWNER_TOOLS';foreach($tool in $owner.toolFiles){ASdkCheck $tool}
    ASdkRequire (@($owner.toolFiles | Where-Object { [IO.Path]::GetFullPath($_.path) -ieq [IO.Path]::GetFullPath($owner.adb) }).Count -eq 1) 'APPEND_OWNER_TOOLS'
    $launcher=Read-AppendArtJson (Join-Path (Split-Path -Parent $bindings.owner.path) 'launcher-owner.json')
    ASdkRequire ($launcher.launcherPid -eq $owner.launcherPid -and $launcher.launcherStart -ceq $owner.launcherStart -and $launcher.api -eq $owner.api -and $launcher.serial -ceq $owner.serial -and $launcher.avd -ceq $owner.avd) 'APPEND_OWNER_LAUNCH'
    $launchArgs=@('-avd',$owner.avd,'-port',[string]$owner.port,'-no-window','-no-audio','-no-boot-anim','-no-snapshot','-gpu','swiftshader_indirect','-memory','1536','-cores','2');if($owner.readOnly){$launchArgs+='-read-only'}
    ASdkArguments $owner.arguments $launchArgs 'APPEND_OWNER_LAUNCH';ASdkArguments $launcher.arguments $launchArgs 'APPEND_OWNER_LAUNCH'
    $recipes=[ordered]@{}
    foreach($prefix in @('before','after')){
        $recipes[$prefix+'-state']=@('-s',$owner.serial,'get-state')
        $recipes[$prefix+'-api']=@('-s',$owner.serial,'shell','getprop','ro.build.version.sdk')
        $recipes[$prefix+'-abi']=@('-s',$owner.serial,'shell','getprop','ro.product.cpu.abi')
        $recipes[$prefix+'-avd']=@('-s',$owner.serial,'emu','avd','name')
    }
    $recipes.install=@('-s',$owner.serial,'install','-r','-t','--no-incremental',$bindings.apk.path)
    $recipes.instrument=@('-s',$owner.serial,'shell','am','instrument','-w','-r','-e','suite','append','-e','cell',$Cell,'-e','expectedApkSha256',$ApkSha256,'-e','expectedBindingSha256',$Context.prepared.runtimeBinding.sha256,'kotlinxmlsigner.ecengineconsumer/kotlinxmlsigner.appendandroid.AppendInstrumentation')
    $terminals=@(Get-ChildItem -LiteralPath $directory -Recurse -File -Filter terminal.json)
    ASdkRequire ($terminals.Count -eq 10) 'APPEND_NATIVE_COUNT'
    $receipts=[ordered]@{};$identities=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($name in $recipes.Keys){$receipt=Read-AppendAdbTerminal (Join-Path $directory $name) $owner.adb $recipes[$name];ASdkRequire ($identities.Add([string]$receipt.pid+':'+$receipt.startTicks)) 'APPEND_NATIVE_DUPLICATE';$receipts[$name]=$receipt}
    $parentIds=@($receipts.Values.parentPid | Select-Object -Unique);$parentTicks=@($receipts.Values.parentStartTicks | Select-Object -Unique)
    ASdkRequire ($parentIds.Count -eq 1 -and (ASdkInteger $parentIds[0]) -and $parentIds[0] -gt 0 -and $parentTicks.Count -eq 1 -and (ASdkInteger $parentTicks[0]) -and $parentTicks[0] -gt 0) 'APPEND_NATIVE_PARENT'
    foreach($prefix in @('before','after')){
        ASdkRequire ($receipts[$prefix+'-state'].stdout.TrimEnd([char]13,[char]10) -ceq 'device' -and $receipts[$prefix+'-api'].stdout.TrimEnd([char]13,[char]10) -ceq [string]$api -and $receipts[$prefix+'-abi'].stdout.TrimEnd([char]13,[char]10) -ceq 'x86_64') 'APPEND_NATIVE_DEVICE'
        $avd=@($receipts[$prefix+'-avd'].stdout.TrimEnd([char]13,[char]10).Split([char]10) | ForEach-Object { $_.TrimEnd([char]13) })
        ASdkRequire ($avd.Count -eq 2 -and $avd[0] -ceq $owner.avd -and $avd[1] -ceq 'OK') 'APPEND_NATIVE_AVD'
    }
    ASdkRequire ($receipts.install.stdout -cmatch '(?m)^Success\r?$') 'APPEND_NATIVE_INSTALL'
    @{bindings=$bindings;owner=$owner;receipts=$receipts;apkSha256=$ApkSha256;directory=$directory;parentPid=$parentIds[0];parentStartTicks=$parentTicks[0];sourceBindings=@((ASdkRecord (Join-Path $directory 'input-bindings.json')),$bindings.owner,$bindings.packaging,$bindings.sdk,$bindings.prepared,$bindings.apk)+@($receipts.Values | ForEach-Object {$_.record;$_.stdoutRecord;$_.stderrRecord})}
}