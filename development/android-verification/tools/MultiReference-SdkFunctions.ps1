# SDK preparation and child/parent receipt admission only; no SDK executable is invoked.
. "$PSScriptRoot/MultiReference-NativeFunctions.ps1"
function Read-MrParentController([string]$Receipt,[string[]]$ExpectedArguments) {
    $parent=Read-DdJson $Receipt;$root=Split-Path -Parent ([IO.Path]::GetFullPath($Receipt));$launch=Read-DdJson (Join-Path $root 'launch.json')
    Assert-Dd ((Test-DdTrue $parent.passed) -and (Test-DdTrue $parent.exited) -and (Test-DdFalse $parent.timedOut) -and (Test-DdInteger $parent.nativeExit) -and $parent.nativeExit -eq 0 -and (Test-DdInteger $parent.pid) -and $parent.pid -gt 0 -and $parent.pid -eq $launch.pid -and @($parent.warnings).Count -eq 0) 'DD_PARENT_TERMINAL'
    Assert-MultiReferenceBoundFile $launch.executable
    Assert-Dd (@($launch.arguments).Count -eq $ExpectedArguments.Count) 'DD_PARENT_ARGUMENTS'
    for($index=0;$index -lt $ExpectedArguments.Count;$index++){
        if([IO.Path]::IsPathFullyQualified($ExpectedArguments[$index])){Assert-Dd ([IO.Path]::IsPathFullyQualified($launch.arguments[$index]) -and [IO.Path]::GetFullPath($launch.arguments[$index]) -ieq [IO.Path]::GetFullPath($ExpectedArguments[$index])) 'DD_PARENT_ARGUMENTS'}else{Assert-Dd ($launch.arguments[$index] -ceq $ExpectedArguments[$index]) 'DD_PARENT_ARGUMENTS'}
    }
    foreach($stream in @('stdout','stderr')){Assert-Dd ($parent[$stream] -is [string] -and [IO.File]::ReadAllText((Join-Path $root ($stream+'.log'))) -ceq $parent[$stream]) 'DD_PARENT_STREAMS'}
    @{pid=$parent.pid;stdout=$parent.stdout;stderr=$parent.stderr;records=@((Get-FileRecord $Receipt),(Get-FileRecord (Join-Path $root 'launch.json')),(Get-FileRecord (Join-Path $root 'stdout.log')),(Get-FileRecord (Join-Path $root 'stderr.log')),$launch.executable)}
}
function Assert-MrSdkPreparation([string]$Directory) {
    $root=[IO.Path]::GetFullPath($Directory);Assert-MultiReferenceNoReparse $root
    $plan=Read-DdJson (Join-Path $root 'inspection-plan.json');Assert-Dd ($plan.profile -ceq 'MultiReference') 'DD_SDK_PROFILE'
    Assert-MultiReferenceBoundFile $plan.packagingReadback;$packaging=Read-DdJson $plan.packagingReadback.path
    $context=Get-MrContext $packaging.preparedInputs.path;$null=Assert-MrContained $root $context.build 'DD_SDK_ROOT'
    Assert-Dd ((Test-DdTrue $packaging.passed) -and $packaging.profile -ceq 'MultiReference' -and @($plan.variants).Count -eq 2 -and (@($plan.variants.variant|Sort-Object)-join ',') -ceq 'debug,release' -and $plan.androidExecution -ceq 'NEX') 'DD_SDK_PROFILE'
    $freeze=Read-DdJson (Join-Path $root 'preexecution-freeze.json');Assert-Dd ((Test-DdFalse $freeze.nativeExecuted)) 'DD_SDK_FREEZE'
    foreach($record in $freeze.files){Assert-MultiReferenceBoundFile $record}
    foreach($tool in $plan.toolFiles){Assert-MultiReferenceBoundFile $tool}
    $expectedJobs=[Collections.Generic.List[object]]::new();$jvm=@('-Xmx256m','-XX:ActiveProcessorCount=1','-Xss1m')
    foreach($variant in $plan.variants){$apk=@($packaging.variants | Where-Object variant -CEQ $variant.variant);Assert-Dd ($apk.Count -eq 1 -and $apk[0].apk.sha256 -ceq $variant.apkSha256 -and [IO.Path]::GetFullPath($apk[0].apk.path) -ieq [IO.Path]::GetFullPath($variant.apk)) 'DD_SDK_APK';Assert-MultiReferenceBoundFile $apk[0].apk;$expectedJobs.Add(@{name=$variant.variant+'-signature';exe=$plan.java;args=$jvm+@('--enable-native-access=ALL-UNNAMED','-jar',$plan.apksigner,'verify','-Werr','--verbose','--print-certs',$variant.apk);exit=0})}
    Assert-Dd (@($plan.negativeControls).Count -eq 2) 'DD_SDK_NEGATIVE'
    foreach($path in $plan.negativeControls){
        $null=Assert-MrContained $path $root 'DD_SDK_NEGATIVE_PATH';$negative=Read-DdJson $path;$original=@($packaging.variants|Where-Object variant -CEQ $negative.variant)
        Assert-MultiReferenceBoundFile $negative.original
        Assert-Dd ($original.Count -eq 1 -and [IO.Path]::GetFullPath($negative.original.path) -ieq [IO.Path]::GetFullPath($original[0].apk.path) -and $negative.original.sha256 -ceq $original[0].apk.sha256 -and (Test-DdInteger $negative.bytesChanged) -and $negative.bytesChanged -eq 1 -and (Test-DdTrue $negative.lengthUnchanged) -and (Test-DdFalse $negative.originalRepacked)) 'DD_SDK_NEGATIVE'
        $null=Assert-MrContained $negative.mutated $root 'DD_SDK_NEGATIVE_PATH'
        Assert-Dd ($negative.original.bytes -le 33554432 -and (Get-Item -LiteralPath $negative.mutated).Length -le 33554432) 'DD_SDK_NEGATIVE_BOUND'
        $expected=[IO.File]::ReadAllBytes($negative.original.path);$actual=[IO.File]::ReadAllBytes($negative.mutated)
        Assert-Dd ($expected.Length -le 33554432 -and $actual.Length -eq $expected.Length -and (Test-DdInteger $negative.changedOffset) -and $negative.changedOffset -ge 0 -and $negative.changedOffset -lt $expected.Length) 'DD_SDK_NEGATIVE'
        $expected[$negative.changedOffset]=$expected[$negative.changedOffset] -bxor 1
        Assert-Dd ([Linq.Enumerable]::SequenceEqual[byte]($expected,$actual) -and (Get-DdHash $actual) -ceq $negative.mutatedSha256) 'DD_SDK_NEGATIVE_BYTES'
        $expectedJobs.Add(@{name=$negative.variant+'-damaged-signature';exe=$plan.java;args=$jvm+@('--enable-native-access=ALL-UNNAMED','-jar',$plan.apksigner,'verify','-Werr','--verbose','--print-certs',$negative.mutated);exit=1})
    }
    foreach($variant in $plan.variants){$expectedJobs.Add(@{name=$variant.variant+'-manifest';exe=$plan.java;args=$jvm+@("-Dcom.android.sdklib.toolsdir=$($plan.commandToolsRoot)",'-classpath',$plan.analyzer,'com.android.tools.apk.analyzer.ApkAnalyzerCli','manifest','print',$variant.apk);exit=0});foreach($dex in $variant.dex){Assert-MultiReferenceBoundFile $dex;$expectedJobs.Add(@{name=$variant.variant+'-'+$dex.name;exe=$plan.dexdump;args=@('-l','plain',$dex.path);exit=0})}}
    Assert-Dd ($plan.nativeProcessesExpected -eq $expectedJobs.Count) 'DD_SDK_JOB_COUNT'
    @{plan=$plan;context=$context;root=$root;expectedJobs=$expectedJobs.ToArray();freeze=(Get-FileRecord (Join-Path $root 'preexecution-freeze.json'))}
}
function Assert-MrSdkNative([string]$Directory,[string]$Attempt,[string]$ParentControllerReceipt) {
    $prepared=Assert-MrSdkPreparation $Directory;$root=$prepared.root;$attemptRoot=Join-Path $root ('attempts/'+$Attempt);$null=Assert-MrContained $attemptRoot $root 'DD_SDK_ATTEMPT'
    $terminal=Read-DdJson (Join-Path $attemptRoot 'terminal.json');$native=@(Read-DdJson (Join-Path $attemptRoot 'native-results.json'))
    Assert-Dd ((Test-DdTrue $terminal.completed) -and (Test-DdFalse $terminal.qualityReadiness) -and (Test-DdFalse $terminal.releaseQualified) -and $terminal.ART -ceq 'NEX' -and (Test-DdInteger $terminal.nativeProcesses) -and $terminal.nativeProcesses -eq $prepared.expectedJobs.Count -and $native.Count -eq $prepared.expectedJobs.Count) 'DD_SDK_NATIVE_COUNT'
    $sdkParentArguments=@('-NoLogo','-NoProfile','-File',(Join-Path $prepared.context.toolRoot 'Run-SdkInspection.ps1'),'-PreparationDirectory',$root,'-Attempt',$Attempt,'-ExpectedPreparationSha256',$prepared.freeze.sha256,'-Execute')
    $parent=Read-MrParentController $ParentControllerReceipt $sdkParentArguments
    Assert-Dd ((Test-DdInteger $terminal.parentPid) -and $terminal.parentPid -eq $parent.pid) 'DD_SDK_PARENT'
    $pids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$trace=[Collections.Generic.List[string]]::new()
    for($index=0;$index -lt $native.Count;$index++){
        $row=$native[$index];$job=$prepared.expectedJobs[$index]
        Assert-Dd ($row.name -ceq $job.name -and (Test-DdInteger $row.pid) -and $row.pid -gt 0 -and $pids.Add([string]$row.pid+':'+$row.processStartTicksUtc) -and (Test-DdInteger $row.parentPid) -and $row.parentPid -eq $parent.pid -and (Test-DdInteger $row.processStartTicksUtc) -and $row.processStartTicksUtc -gt 0 -and (Test-DdFalse $row.timedOut) -and (Test-DdInteger $row.nativeExit) -and $row.nativeExit -eq $job.exit -and @($row.warnings).Count -eq 0 -and @($row.unexpectedStderr).Count -eq 0 -and (Test-DdTrue $row.negativeDiagnosticPassed)) 'DD_SDK_NATIVE_IDENTITY'
        Assert-Dd ([IO.Path]::GetFullPath($row.exe) -ieq [IO.Path]::GetFullPath($job.exe)) 'DD_SDK_NATIVE_ARGUMENTS';Assert-MrArguments $row.args $job.args 'DD_SDK_NATIVE_ARGUMENTS'
        Assert-Dd ((Get-Sha256 (Join-Path $attemptRoot ($job.name+'.stdout.txt'))) -ceq $row.stdoutSha256 -and (Get-Sha256 (Join-Path $attemptRoot ($job.name+'.stderr.txt'))) -ceq $row.stderrSha256) 'DD_SDK_NATIVE_STREAMS'
        $trace.Add('START '+$job.name+' PID '+$row.pid);$trace.Add('END '+$job.name+' native '+$job.exit+' warnings 0 stderr 0')
    }
    Assert-Dd ($parent.stdout.Replace("`r`n","`n") -ceq (($trace -join "`n")+"`n")) 'DD_SDK_PARENT_STREAMS'
    @{parent=$parent;native=$native;prepared=$prepared}
}
