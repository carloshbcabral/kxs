Set-StrictMode -Version Latest
function ASdkRequire([bool]$Condition,[string]$Code){if(!$Condition){throw $Code}}
function ASdkTrue($Value){$Value -is [bool] -and $Value}
function ASdkFalse($Value){$Value -is [bool] -and !$Value}
function ASdkInteger($Value){$Value -is [int] -or $Value -is [long]}
function ASdkRead([string]$Path){Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json -AsHashtable -DateKind String}
function ASdkHash([string]$Path){(Get-FileHash -LiteralPath $Path).Hash.ToLowerInvariant()}
function ASdkRecord([string]$Path){$f=Get-Item -LiteralPath $Path;ASdkRequire (!$f.PSIsContainer -and !($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'APPEND_SDK_REGULAR_FILE';@{path=$f.FullName;bytes=$f.Length;sha256=(ASdkHash $f.FullName)}}
function ASdkCheck($Record){$a=ASdkRecord $Record.path;ASdkRequire ($a.sha256 -ceq $Record.sha256 -and $a.bytes -eq $Record.bytes) 'APPEND_SDK_BOUND_BYTES'}
function ASdkNoReparse([string]$Path){$p=[IO.DirectoryInfo]::new([IO.Path]::GetFullPath($Path));while($null -ne $p){ASdkRequire (!$p.Exists -or !($p.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'APPEND_SDK_REDIRECT';$p=$p.Parent}}
function ASdkContained([string]$Path,[string]$Root,[string]$Code){$full=[IO.Path]::GetFullPath($Path);$prefix=[IO.Path]::GetFullPath($Root).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar;ASdkRequire ($full.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) $Code;ASdkNoReparse $full;$full}
function ASdkArguments([object[]]$Actual,[object[]]$Expected,[string]$Code){ASdkRequire ($Actual.Count -eq $Expected.Count) $Code;for($i=0;$i -lt $Expected.Count;$i++){if([IO.Path]::IsPathFullyQualified($Expected[$i])){ASdkRequire ([IO.Path]::IsPathFullyQualified($Actual[$i]) -and [IO.Path]::GetFullPath($Actual[$i]) -ieq [IO.Path]::GetFullPath($Expected[$i])) $Code}else{ASdkRequire ($Actual[$i] -is [string] -and $Actual[$i] -ceq $Expected[$i]) $Code}}}
function ASdkContext([string]$InputsPath){$inputs=ASdkRead $InputsPath;ASdkRequire ($inputs.schema -ceq 'append-android-consumer-inputs-v1' -and $inputs.profile -ceq 'Append' -and $inputs.sourceCount -eq 25 -and $inputs.assets.Count -eq 40 -and $inputs.productClassCount -gt 0 -and $inputs.productClassFiles.Count -eq $inputs.productClassCount -and (ASdkFalse $inputs.friendCoreAllowed)) 'APPEND_SDK_CONTEXT';ASdkNoReparse $inputs.buildRoot;@{build=$inputs.buildRoot;toolRoot=$PSScriptRoot;prepared=$inputs}}

function ASdkClosureCheck($Record){
    ASdkRequire ($Record -is [Collections.IDictionary] -and $Record.Contains('path') -and $Record.Contains('bytes') -and $Record.Contains('sha256') -and $Record.path -is [string] -and [IO.Path]::IsPathFullyQualified($Record.path) -and (ASdkInteger $Record.bytes) -and $Record.bytes -ge 0 -and $Record.sha256 -is [string] -and $Record.sha256 -cmatch '^[a-f0-9]{64}$') 'APPEND_SDK_CLOSURE_RECORD'
    ASdkNoReparse (Split-Path -Parent $Record.path)
    ASdkCheck $Record
}
function Assert-AppendSdkProducerClosure($PackagingRecord){
    ASdkClosureCheck $PackagingRecord
    $packaging=ASdkRead $PackagingRecord.path
    ASdkRequire ($packaging.schema -ceq 'append-android-packaging-v1' -and $packaging.profile -ceq 'Append' -and (ASdkTrue $packaging.passed)) 'APPEND_SDK_CLOSURE_PACKAGING'
    ASdkClosureCheck $packaging.preparedReceipt;ASdkClosureCheck $packaging.preparedInputs
    $prepared=ASdkRead $packaging.preparedReceipt.path
    ASdkRequire ($prepared.schema -ceq 'append-android-consumer-preparation-v1' -and $prepared.sourceCount -eq 25 -and $prepared.Contains('staticFiles') -and $prepared.staticFiles -is [array] -and $prepared.staticFiles.Count -gt 0) 'APPEND_SDK_CLOSURE_PREPARATION'
    ASdkClosureCheck $prepared.inputs
    ASdkRequire ([IO.Path]::GetFullPath($prepared.inputs.path) -ieq [IO.Path]::GetFullPath($packaging.preparedInputs.path) -and $prepared.inputs.bytes -eq $packaging.preparedInputs.bytes -and $prepared.inputs.sha256 -ceq $packaging.preparedInputs.sha256) 'APPEND_SDK_CLOSURE_INPUT_LINK'
    $inputs=ASdkRead $prepared.inputs.path
    ASdkRequire ($inputs.schema -ceq 'append-android-consumer-inputs-v1' -and $inputs.profile -ceq 'Append' -and $inputs.sourceCount -eq $prepared.sourceCount -and $inputs.Contains('producerSources') -and $inputs.producerSources -is [array] -and $inputs.producerSources.Count -gt 0) 'APPEND_SDK_CLOSURE_INPUTS'
    foreach($population in @($prepared.staticFiles,$inputs.producerSources)){
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach($record in $population){ASdkClosureCheck $record;ASdkRequire ($seen.Add([IO.Path]::GetFullPath($record.path))) 'APPEND_SDK_CLOSURE_DUPLICATE'}
    }
    @{packagingRecord=$PackagingRecord;packaging=$packaging;preparationRecord=$packaging.preparedReceipt;prepared=$prepared;inputsRecord=$prepared.inputs;inputs=$inputs;records=@($PackagingRecord,$packaging.preparedReceipt,$prepared.inputs)+@($prepared.staticFiles)+@($inputs.producerSources)}
}

# SDK preparation and child/parent receipt admission only; no SDK executable is invoked.
function Read-AppendSdkParentController([string]$Receipt,[string[]]$ExpectedArguments) {
    $parent=ASdkRead $Receipt;$root=Split-Path -Parent ([IO.Path]::GetFullPath($Receipt));$launch=ASdkRead (Join-Path $root 'launch.json')
    ASdkRequire ((ASdkTrue $parent.passed) -and (ASdkTrue $parent.exited) -and (ASdkFalse $parent.timedOut) -and (ASdkInteger $parent.nativeExit) -and $parent.nativeExit -eq 0 -and (ASdkInteger $parent.pid) -and $parent.pid -gt 0 -and $parent.pid -eq $launch.pid -and @($parent.warnings).Count -eq 0) 'APPEND_PARENT_TERMINAL'
    ASdkCheck $launch.executable
    ASdkRequire (@($launch.arguments).Count -eq $ExpectedArguments.Count) 'APPEND_PARENT_ARGUMENTS'
    for($index=0;$index -lt $ExpectedArguments.Count;$index++){
        if([IO.Path]::IsPathFullyQualified($ExpectedArguments[$index])){ASdkRequire ([IO.Path]::IsPathFullyQualified($launch.arguments[$index]) -and [IO.Path]::GetFullPath($launch.arguments[$index]) -ieq [IO.Path]::GetFullPath($ExpectedArguments[$index])) 'APPEND_PARENT_ARGUMENTS'}else{ASdkRequire ($launch.arguments[$index] -ceq $ExpectedArguments[$index]) 'APPEND_PARENT_ARGUMENTS'}
    }
    foreach($stream in @('stdout','stderr')){ASdkRequire ($parent[$stream] -is [string] -and [IO.File]::ReadAllText((Join-Path $root ($stream+'.log'))) -ceq $parent[$stream]) 'APPEND_PARENT_STREAMS'}
    @{pid=$parent.pid;stdout=$parent.stdout;stderr=$parent.stderr;records=@((ASdkRecord $Receipt),(ASdkRecord (Join-Path $root 'launch.json')),(ASdkRecord (Join-Path $root 'stdout.log')),(ASdkRecord (Join-Path $root 'stderr.log')),$launch.executable)}
}
function Assert-AppendSdkPreparation([string]$Directory) {
    $root=[IO.Path]::GetFullPath($Directory);ASdkNoReparse $root
    $plan=ASdkRead (Join-Path $root 'inspection-plan.json');ASdkRequire ($plan.profile -ceq 'Append') 'APPEND_SDK_PROFILE'
    ASdkCheck $plan.packagingReadback;$packaging=ASdkRead $plan.packagingReadback.path
    $null=Assert-AppendSdkProducerClosure $plan.packagingReadback
    $context=ASdkContext $packaging.preparedInputs.path;$null=ASdkContained $root $context.build 'APPEND_SDK_ROOT'
    ASdkRequire ((ASdkTrue $packaging.passed) -and $packaging.profile -ceq 'Append' -and @($plan.variants).Count -eq 2 -and (@($plan.variants.variant|Sort-Object)-join ',') -ceq 'debug,release' -and $plan.androidExecution -ceq 'NEX') 'APPEND_SDK_PROFILE'
    $freeze=ASdkRead (Join-Path $root 'preexecution-freeze.json');ASdkRequire ((ASdkFalse $freeze.nativeExecuted)) 'APPEND_SDK_FREEZE'
    foreach($record in $freeze.files){ASdkCheck $record}
    foreach($tool in $plan.toolFiles){ASdkCheck $tool}
    $expectedJobs=[Collections.Generic.List[object]]::new();$jvm=@('-Xmx256m','-XX:ActiveProcessorCount=1','-Xss1m')
    foreach($variant in $plan.variants){$apk=@($packaging.variants | Where-Object variant -CEQ $variant.variant);ASdkRequire ($apk.Count -eq 1 -and $apk[0].apk.sha256 -ceq $variant.apkSha256 -and [IO.Path]::GetFullPath($apk[0].apk.path) -ieq [IO.Path]::GetFullPath($variant.apk)) 'APPEND_SDK_APK';ASdkCheck $apk[0].apk;$expectedJobs.Add(@{name=$variant.variant+'-signature';exe=$plan.java;args=$jvm+@('--enable-native-access=ALL-UNNAMED','-jar',$plan.apksigner,'verify','-Werr','--verbose','--print-certs',$variant.apk);exit=0})}
    ASdkRequire (@($plan.negativeControls).Count -eq 2) 'APPEND_SDK_NEGATIVE'
    foreach($path in $plan.negativeControls){
        $null=ASdkContained $path $root 'APPEND_SDK_NEGATIVE_PATH';$negative=ASdkRead $path;$original=@($packaging.variants|Where-Object variant -CEQ $negative.variant)
        ASdkCheck $negative.original
        ASdkRequire ($original.Count -eq 1 -and [IO.Path]::GetFullPath($negative.original.path) -ieq [IO.Path]::GetFullPath($original[0].apk.path) -and $negative.original.sha256 -ceq $original[0].apk.sha256 -and (ASdkInteger $negative.bytesChanged) -and $negative.bytesChanged -eq 1 -and (ASdkTrue $negative.lengthUnchanged) -and (ASdkFalse $negative.originalRepacked)) 'APPEND_SDK_NEGATIVE'
        $null=ASdkContained $negative.mutated $root 'APPEND_SDK_NEGATIVE_PATH'
        ASdkRequire ($negative.original.bytes -le 33554432 -and (Get-Item -LiteralPath $negative.mutated).Length -le 33554432) 'APPEND_SDK_NEGATIVE_BOUND'
        $expected=[IO.File]::ReadAllBytes($negative.original.path);$actual=[IO.File]::ReadAllBytes($negative.mutated)
        ASdkRequire ($expected.Length -le 33554432 -and $actual.Length -eq $expected.Length -and (ASdkInteger $negative.changedOffset) -and $negative.changedOffset -ge 0 -and $negative.changedOffset -lt $expected.Length) 'APPEND_SDK_NEGATIVE'
        $expected[$negative.changedOffset]=$expected[$negative.changedOffset] -bxor 1
        ASdkRequire ([Linq.Enumerable]::SequenceEqual[byte]($expected,$actual) -and ([Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($actual))) -ceq $negative.mutatedSha256) 'APPEND_SDK_NEGATIVE_BYTES'
        $expectedJobs.Add(@{name=$negative.variant+'-damaged-signature';exe=$plan.java;args=$jvm+@('--enable-native-access=ALL-UNNAMED','-jar',$plan.apksigner,'verify','-Werr','--verbose','--print-certs',$negative.mutated);exit=1})
    }
    foreach($variant in $plan.variants){$expectedJobs.Add(@{name=$variant.variant+'-manifest';exe=$plan.java;args=$jvm+@("-Dcom.android.sdklib.toolsdir=$($plan.commandToolsRoot)",'-classpath',$plan.analyzer,'com.android.tools.apk.analyzer.ApkAnalyzerCli','manifest','print',$variant.apk);exit=0});foreach($dex in $variant.dex){ASdkCheck $dex;$expectedJobs.Add(@{name=$variant.variant+'-'+$dex.name;exe=$plan.dexdump;args=@('-l','plain',$dex.path);exit=0})}}
    ASdkRequire ($plan.nativeProcessesExpected -eq $expectedJobs.Count) 'APPEND_SDK_JOB_COUNT'
    @{plan=$plan;context=$context;root=$root;expectedJobs=$expectedJobs.ToArray();freeze=(ASdkRecord (Join-Path $root 'preexecution-freeze.json'))}
}
function Assert-AppendSdkNative([string]$Directory,[string]$Attempt,[string]$ParentControllerReceipt) {
    $prepared=Assert-AppendSdkPreparation $Directory;$root=$prepared.root;$attemptRoot=Join-Path $root ('attempts/'+$Attempt);$null=ASdkContained $attemptRoot $root 'APPEND_SDK_ATTEMPT'
    $terminal=ASdkRead (Join-Path $attemptRoot 'terminal.json');$native=@(ASdkRead (Join-Path $attemptRoot 'native-results.json'))
    ASdkRequire ((ASdkTrue $terminal.completed) -and (ASdkFalse $terminal.qualityReadiness) -and (ASdkFalse $terminal.releaseQualified) -and $terminal.ART -ceq 'NEX' -and (ASdkInteger $terminal.nativeProcesses) -and $terminal.nativeProcesses -eq $prepared.expectedJobs.Count -and $native.Count -eq $prepared.expectedJobs.Count) 'APPEND_SDK_NATIVE_COUNT'
    $sdkParentArguments=@('-NoLogo','-NoProfile','-File',(Join-Path $prepared.context.toolRoot 'Run-SdkInspection.ps1'),'-PreparationDirectory',$root,'-Attempt',$Attempt,'-ExpectedPreparationSha256',$prepared.freeze.sha256,'-Execute')
    $parent=Read-AppendSdkParentController $ParentControllerReceipt $sdkParentArguments
    ASdkRequire ((ASdkInteger $terminal.parentPid) -and $terminal.parentPid -eq $parent.pid) 'APPEND_SDK_PARENT'
    $pids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$trace=[Collections.Generic.List[string]]::new()
    for($index=0;$index -lt $native.Count;$index++){
        $row=$native[$index];$job=$prepared.expectedJobs[$index]
        ASdkRequire ((ASdkInteger $terminal.parentStartTicksUtc) -and $terminal.parentStartTicksUtc -gt 0 -and (ASdkInteger $row.parentStartTicksUtc) -and $row.parentStartTicksUtc -eq $terminal.parentStartTicksUtc) 'APPEND_SDK_PARENT_START_IDENTITY'
        ASdkRequire ($row.name -ceq $job.name -and (ASdkInteger $row.pid) -and $row.pid -gt 0 -and $pids.Add([string]$row.pid+':'+$row.processStartTicksUtc) -and (ASdkInteger $row.parentPid) -and $row.parentPid -eq $parent.pid -and (ASdkInteger $row.processStartTicksUtc) -and $row.processStartTicksUtc -gt 0 -and (ASdkFalse $row.timedOut) -and (ASdkInteger $row.nativeExit) -and $row.nativeExit -eq $job.exit -and @($row.warnings).Count -eq 0 -and @($row.unexpectedStderr).Count -eq 0 -and (ASdkTrue $row.negativeDiagnosticPassed)) 'APPEND_SDK_NATIVE_IDENTITY'
        ASdkRequire ([IO.Path]::GetFullPath($row.exe) -ieq [IO.Path]::GetFullPath($job.exe)) 'APPEND_SDK_NATIVE_ARGUMENTS';ASdkArguments $row.args $job.args 'APPEND_SDK_NATIVE_ARGUMENTS'
        ASdkRequire ((ASdkHash (Join-Path $attemptRoot ($job.name+'.stdout.txt'))) -ceq $row.stdoutSha256 -and (ASdkHash (Join-Path $attemptRoot ($job.name+'.stderr.txt'))) -ceq $row.stderrSha256) 'APPEND_SDK_NATIVE_STREAMS'
        $trace.Add('START '+$job.name+' PID '+$row.pid);$trace.Add('END '+$job.name+' native '+$job.exit+' warnings 0 stderr 0')
    }
    ASdkRequire ($parent.stdout.Replace("`r`n","`n") -ceq (($trace -join "`n")+"`n")) 'APPEND_SDK_PARENT_STREAMS'
    @{parent=$parent;native=$native;prepared=$prepared}
}
