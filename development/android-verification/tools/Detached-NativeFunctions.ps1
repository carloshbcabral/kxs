# Reapplies actual owned ADB and SDK receipt identity; never launches a process.
. "$PSScriptRoot/Detached-AndroidReport.ps1"
function Assert-DdContained([string]$Path,[string]$Root,[string]$Code) {
    Assert-Dd ([IO.Path]::IsPathFullyQualified($Path)) $Code
    $full=[IO.Path]::GetFullPath($Path);$prefix=[IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar
    Assert-Dd ($full.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) $Code
    Assert-DetachedNoReparse $full
    $full
}
function Assert-DdArguments($Actual,$Expected,[string]$Code) {
    Assert-Dd (@($Actual).Count -eq @($Expected).Count) $Code
    for($index=0;$index -lt $Expected.Count;$index++){Assert-Dd ($Actual[$index] -is [string] -and $Actual[$index] -ceq $Expected[$index]) $Code}
}
function Read-DdAdbTerminal([string]$Directory,[string]$Executable,[string[]]$Arguments) {
    $native=Read-DdJson (Join-Path $Directory 'terminal.json')
    Assert-Dd ($native.schema -ceq 'kxs-owned-process-v1' -and (Test-DdTrue $native.passed) -and (Test-DdFalse $native.timedOut) -and (Test-DdInteger $native.nativeExit) -and $native.nativeExit -eq 0 -and (Test-DdInteger $native.pid) -and $native.pid -gt 0 -and (Test-DdInteger $native.processStartTicksUtc) -and $native.processStartTicksUtc -gt 0 -and @($native.warnings).Count -eq 0 -and @($native.unexpectedStderr).Count -eq 0) 'DD_NATIVE_TERMINAL'
    Assert-Dd ([IO.Path]::GetFullPath($native.executable) -ieq [IO.Path]::GetFullPath($Executable)) 'DD_NATIVE_EXECUTABLE'
    Assert-DdArguments $native.arguments $Arguments 'DD_NATIVE_ARGUMENTS'
    foreach($stream in @('stdout','stderr')){Assert-DetachedBoundFile $native[$stream];Assert-Dd ([IO.Path]::GetFullPath($native[$stream].path) -ieq [IO.Path]::GetFullPath((Join-Path $Directory ($stream+'.log')))) 'DD_NATIVE_STREAM_PATH'}
    $start=[DateTimeOffset]::Parse($native.startedUtc,[Globalization.CultureInfo]::InvariantCulture);$end=[DateTimeOffset]::Parse($native.finishedUtc,[Globalization.CultureInfo]::InvariantCulture)
    Assert-Dd ($end -ge $start -and ($end-$start).TotalSeconds -le 125) 'DD_NATIVE_TIME'
    @{record=(Get-FileRecord (Join-Path $Directory 'terminal.json'));pid=$native.pid;startTicks=$native.processStartTicksUtc;parentPid=$native.parentPid;parentStartTicks=$native.parentStartTicksUtc;arguments=$native.arguments;stdout=[IO.File]::ReadAllText($native.stdout.path);stderr=[IO.File]::ReadAllText($native.stderr.path);stdoutRecord=$native.stdout;stderrRecord=$native.stderr}
}
function Read-DdCellLineage([string]$Directory,$Context,[string]$Cell,[string]$ApkSha256) {
    $directory=Assert-DdContained $Directory (Join-Path $Context.build 'execution') 'DD_CELL_PATH'
    $bindings=Read-DdJson (Join-Path $directory 'input-bindings.json')
    Assert-DdMembers $bindings @('cell','owner','packaging','sdk','prepared','apk') 'DD_CELL_BINDINGS'
    Assert-Dd ($bindings.cell -ceq $Cell -and $bindings.prepared.sha256 -ceq (Get-Sha256 (Join-Path $Context.build 'consumer-inputs.json')) -and $bindings.apk.sha256 -ceq $ApkSha256) 'DD_CELL_BINDINGS'
    foreach($record in @($bindings.owner,$bindings.packaging,$bindings.sdk,$bindings.prepared,$bindings.apk)){Assert-DetachedBoundFile $record}
    $owner=Read-DdJson $bindings.owner.path;$packaging=Read-DdJson $bindings.packaging.path;$sdk=Read-DdJson $bindings.sdk.path
    Assert-Dd ((Test-DdTrue $packaging.passed) -and $packaging.profile -ceq 'Detached' -and $packaging.preparedInputs.sha256 -ceq $bindings.prepared.sha256 -and (Test-DdTrue $sdk.passed) -and (Test-DdFalse $sdk.releaseQualified) -and $sdk.androidExecution -ceq 'NEX') 'DD_CELL_PREREQUISITES'
    foreach($record in @($packaging.preparedInputs,$packaging.buildTerminal,$packaging.typedInputs,$packaging.runtimeInputs,$sdk.plan,$sdk.nativeResults,$sdk.terminal,$sdk.r8Mapping)){Assert-DetachedBoundFile $record}
    Assert-DetachedBoundFile $sdk.parentController
    $sdkAttempt=Split-Path -Leaf (Split-Path -Parent $sdk.nativeResults.path)
    $null=Assert-DdSdkNative (Split-Path -Parent $sdk.plan.path) $sdkAttempt $sdk.parentController.path
    $variant=if($Cell.EndsWith('debug',[StringComparison]::Ordinal)){'debug'}else{'release'}
    $selected=@($packaging.variants | Where-Object variant -CEQ $variant);$inspected=@($sdk.variants | Where-Object variant -CEQ $variant)
    Assert-Dd ($selected.Count -eq 1 -and $inspected.Count -eq 1 -and $selected[0].apk.sha256 -ceq $ApkSha256 -and $inspected[0].apk.sha256 -ceq $ApkSha256 -and (Test-DdTrue $inspected[0].signatureVerified) -and (Test-DdTrue $inspected[0].tamperedSignedContentRejected) -and (Test-DdTrue $inspected[0].entryPointPresent) -and $inspected[0].duplicateClasses -eq 0 -and $inspected[0].forbiddenNamedCryptoClasses -eq 0) 'DD_CELL_APK'
    $api=if($Cell.StartsWith('api30',[StringComparison]::Ordinal)){30}else{37}
    Assert-Dd ((Test-DdInteger $owner.api) -and $owner.api -eq $api -and (Test-DdInteger $owner.port) -and $owner.port -ge 5554 -and $owner.port -le 5682 -and $owner.port%2 -eq 0 -and $owner.serial -ceq ('emulator-'+$owner.port) -and $owner.avd -cmatch '^[A-Za-z0-9_.-]+$' -and (Test-DdInteger $owner.launcherPid) -and $owner.launcherPid -gt 0 -and (Test-DdInteger $owner.qemuPid) -and $owner.qemuPid -gt 0 -and $owner.launcherPid -ne $owner.qemuPid -and $owner.readOnly -is [bool]) 'DD_OWNER_IDENTITY'
    Assert-Dd (@($owner.toolFiles).Count -eq 2) 'DD_OWNER_TOOLS';foreach($tool in $owner.toolFiles){Assert-DetachedBoundFile $tool}
    Assert-Dd (@($owner.toolFiles | Where-Object { [IO.Path]::GetFullPath($_.path) -ieq [IO.Path]::GetFullPath($owner.adb) }).Count -eq 1) 'DD_OWNER_TOOLS'
    $launcher=Read-DdJson (Join-Path (Split-Path -Parent $bindings.owner.path) 'launcher-owner.json')
    Assert-Dd ($launcher.launcherPid -eq $owner.launcherPid -and $launcher.launcherStart -ceq $owner.launcherStart -and $launcher.api -eq $owner.api -and $launcher.serial -ceq $owner.serial -and $launcher.avd -ceq $owner.avd) 'DD_OWNER_LAUNCH'
    $launchArgs=@('-avd',$owner.avd,'-port',[string]$owner.port,'-no-window','-no-audio','-no-boot-anim','-no-snapshot','-gpu','swiftshader_indirect','-memory','1536','-cores','2');if($owner.readOnly){$launchArgs+='-read-only'}
    Assert-DdArguments $owner.arguments $launchArgs 'DD_OWNER_LAUNCH';Assert-DdArguments $launcher.arguments $launchArgs 'DD_OWNER_LAUNCH'
    $recipes=[ordered]@{}
    foreach($prefix in @('before','after')){
        $recipes[$prefix+'-state']=@('-s',$owner.serial,'get-state')
        $recipes[$prefix+'-api']=@('-s',$owner.serial,'shell','getprop','ro.build.version.sdk')
        $recipes[$prefix+'-abi']=@('-s',$owner.serial,'shell','getprop','ro.product.cpu.abi')
        $recipes[$prefix+'-avd']=@('-s',$owner.serial,'emu','avd','name')
    }
    $recipes.install=@('-s',$owner.serial,'install','-r','-t','--no-incremental',$bindings.apk.path)
    $recipes.instrument=@('-s',$owner.serial,'shell','am','instrument','-w','-r','-e','suite','detached','-e','cell',$Cell,'-e','expectedApkSha256',$ApkSha256,'-e','expectedBindingSha256',$Context.prepared.runtimeBinding.sha256,'kotlinxmlsigner.ecengineconsumer/kotlinxmlsigner.detachedandroid.DetachedInstrumentation')
    $terminals=@(Get-ChildItem -LiteralPath $directory -Recurse -File -Filter terminal.json)
    Assert-Dd ($terminals.Count -eq 10) 'DD_NATIVE_COUNT'
    $receipts=[ordered]@{};$identities=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($name in $recipes.Keys){$receipt=Read-DdAdbTerminal (Join-Path $directory $name) $owner.adb $recipes[$name];Assert-Dd ($identities.Add([string]$receipt.pid+':'+$receipt.startTicks)) 'DD_NATIVE_DUPLICATE';$receipts[$name]=$receipt}
    $parentIds=@($receipts.Values.parentPid | Select-Object -Unique);$parentTicks=@($receipts.Values.parentStartTicks | Select-Object -Unique)
    Assert-Dd ($parentIds.Count -eq 1 -and (Test-DdInteger $parentIds[0]) -and $parentIds[0] -gt 0 -and $parentTicks.Count -eq 1 -and (Test-DdInteger $parentTicks[0]) -and $parentTicks[0] -gt 0) 'DD_NATIVE_PARENT'
    foreach($prefix in @('before','after')){
        Assert-Dd ($receipts[$prefix+'-state'].stdout.TrimEnd([char]13,[char]10) -ceq 'device' -and $receipts[$prefix+'-api'].stdout.TrimEnd([char]13,[char]10) -ceq [string]$api -and $receipts[$prefix+'-abi'].stdout.TrimEnd([char]13,[char]10) -ceq 'x86_64') 'DD_NATIVE_DEVICE'
        $avd=@($receipts[$prefix+'-avd'].stdout.TrimEnd([char]13,[char]10).Split([char]10) | ForEach-Object { $_.TrimEnd([char]13) })
        Assert-Dd ($avd.Count -eq 2 -and $avd[0] -ceq $owner.avd -and $avd[1] -ceq 'OK') 'DD_NATIVE_AVD'
    }
    Assert-Dd ($receipts.install.stdout -cmatch '(?m)^Success\r?$') 'DD_NATIVE_INSTALL'
    @{bindings=$bindings;owner=$owner;receipts=$receipts;apkSha256=$ApkSha256;directory=$directory;parentPid=$parentIds[0];parentStartTicks=$parentTicks[0];sourceBindings=@((Get-FileRecord (Join-Path $directory 'input-bindings.json')),$bindings.owner,$bindings.packaging,$bindings.sdk,$bindings.prepared,$bindings.apk)+@($receipts.Values | ForEach-Object {$_.record;$_.stdoutRecord;$_.stderrRecord})}
}

function Read-DdNativeBundle([string]$Text) {
    Assert-Dd ([regex]::Matches($Text,'(?m)^INSTRUMENTATION_CODE: .*\r?$').Count -eq 1 -and $Text -cmatch '(?m)^INSTRUMENTATION_CODE: -1\r?$' -and $Text -cnotmatch '(?m)^INSTRUMENTATION_FAILED:') 'DD_INSTRUMENT_TERMINAL'
    $names=@('detachedReport','mainReport','deviceReport','providerReport','pairedKeyUsage','generatedArtifacts')
    foreach($match in [regex]::Matches($Text,'(?m)^INSTRUMENTATION_RESULT: ([A-Za-z][A-Za-z0-9]*)=(.*)\r?$')){Assert-Dd ($match.Groups[1].Value -cin $names -or ($match.Groups[1].Value -ceq 'stream' -and $match.Groups[2].Value.TrimEnd([char]13).Length -eq 0)) 'DD_NATIVE_REPORT_FIELD'}
    $report=[ordered]@{}
    foreach($name in $names){$matches=[regex]::Matches($Text,'(?m)^INSTRUMENTATION_RESULT: '+[regex]::Escape($name)+'=(.*)\r?$');Assert-Dd ($matches.Count -eq 1) 'DD_NATIVE_REPORT_FIELD';$report[$name]=ConvertFrom-DdJson $matches[0].Groups[1].Value.TrimEnd([char]13)}
    $report
}
