param([Parameter(Mandatory)][string]$PreparationDirectory,[ValidatePattern('^[a-z0-9-]+$')][string]$Attempt='inspection-001',[Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedPreparationSha256,[switch]$Execute)
. "$PSScriptRoot/Append-SdkFunctions.ps1"
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$WarningPreference='Stop'
$root=[IO.Path]::GetFullPath($PreparationDirectory)
$plan=Get-Content -Raw "$root/inspection-plan.json"|ConvertFrom-Json -AsHashtable -DateKind String
if((Get-FileHash -LiteralPath "$root/preexecution-freeze.json").Hash.ToLowerInvariant() -cne $ExpectedPreparationSha256){throw 'SDK preparation identity differs.'}
$freeze=Get-Content -LiteralPath "$root/preexecution-freeze.json" -Raw|ConvertFrom-Json
foreach($file in $freeze.files){if((Get-Item -LiteralPath $file.path).Length -ne $file.bytes -or (Get-FileHash -LiteralPath $file.path).Hash.ToLowerInvariant() -cne $file.sha256){throw 'Exact current SDK input changed.'}}
if($plan.profile -cne 'Append'){throw 'APPEND_SDK_PROFILE'}
$null=Assert-AppendSdkPreparation $root
if(!$Execute){[ordered]@{scope='IO_PREFLIGHT_ONLY';files=$freeze.files.Count;SDK='NEX';JVM='NEX'}|ConvertTo-Json;return}
if(@(Get-Process|Where-Object {$_.ProcessName -ceq 'emulator' -or $_.ProcessName.StartsWith('qemu-system',[StringComparison]::OrdinalIgnoreCase)}).Count){throw 'APPEND_NO_SDK_JVM_WHILE_AVD'}
if(@(Get-Process -Name java,javaw,javap,apksigner,dexdump -ErrorAction SilentlyContinue).Count -ne 0){throw 'Exclusive SDK process window is occupied.'}
$out=Join-Path $root "attempts/$Attempt"
if(Test-Path -LiteralPath $out){throw 'Attempt exists'}
New-Item -ItemType Directory -Path $out|Out-Null
$bindings=@($plan.toolFiles)+@($plan.variants|ForEach-Object{[pscustomobject]@{path=$_.apk;sha256=$_.apkSha256};$_.dex})
foreach($b in $bindings){if((Get-FileHash -LiteralPath $b.path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $b.sha256){throw "Input hash mismatch: $($b.path)"}}
[ordered]@{planSha256=(Get-FileHash "$root/inspection-plan.json").Hash.ToLowerInvariant();runnerSha256=(Get-FileHash $PSCommandPath).Hash.ToLowerInvariant();inputCount=$bindings.Count;checkedUtc=[DateTime]::UtcNow.ToString('o')}|ConvertTo-Json|Set-Content "$out/preflight.json" -Encoding utf8
$records=[Collections.Generic.List[object]]::new()
function Invoke-Inspection([string]$name,[string]$exe,[string[]]$arguments,[int]$expectedNative=0){
 $null=Assert-AppendSdkProducerClosure $plan.packagingReadback
 $pi=[Diagnostics.ProcessStartInfo]::new($exe)
 $pi.UseShellExecute=$false;$pi.CreateNoWindow=$true;$pi.RedirectStandardOutput=$true;$pi.RedirectStandardError=$true
 $pi.WorkingDirectory=Split-Path -Parent $exe
 foreach($a in $arguments){$pi.ArgumentList.Add($a)}
 foreach($v in @('JAVA_TOOL_OPTIONS','JAVA_OPTS','GRADLE_OPTS','JDK_JAVA_OPTIONS','_JAVA_OPTIONS','APKANALYZER_OPTS')){[void]$pi.Environment.Remove($v)}
 $pi.Environment['JAVA_HOME']=$plan.javaHome
 $pi.Environment['ANDROID_HOME']=$plan.sdkRoot;$pi.Environment['ANDROID_SDK_ROOT']=$plan.sdkRoot

 $process=[Diagnostics.Process]::new();$process.StartInfo=$pi
 $start=[DateTime]::UtcNow.ToString('o');[void]$process.Start();$owned=$process.Id;$ownedStartTicks=$process.StartTime.ToUniversalTime().Ticks
 Write-Output "START $name PID $owned"
 $stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
 $terminal=$process.WaitForExit(120000)
 if(-not $terminal){$process.Kill($true);$process.WaitForExit()}
 $so=$stdout.GetAwaiter().GetResult();$se=$stderr.GetAwaiter().GetResult()
 [IO.File]::WriteAllText("$out/$name.stdout.txt",$so);[IO.File]::WriteAllText("$out/$name.stderr.txt",$se)
 $unexpected=@($se -split '\r?\n'|Where-Object{$_ -ne ''})
 $warnings=@(($so+"
"+$se) -split '\r?\n'|Where-Object{$_ -match '(?i)^\s*(WARNING:|warning:|w:|\[WARN\])'})
 $negativeDiagnosticPassed=$true
 if($expectedNative -eq 1){$unexpected=@($unexpected|Where-Object{$_ -notmatch '^DOES NOT VERIFY$|^ERROR: APK Signature Scheme v2 signer #1: APK integrity check failed\. CHUNKED_SHA256 digest mismatch\..*'});if(($so+$se) -notmatch 'DOES NOT VERIFY' -or ($so+$se) -notmatch 'digest mismatch'){ $negativeDiagnosticPassed=$false }}
 $record=[ordered]@{name=$name;exe=$exe;args=$arguments;pid=$owned;startedUtc=$start;finishedUtc=[DateTime]::UtcNow.ToString('o');nativeExit=$process.ExitCode;timedOut=(-not $terminal);unexpectedStderr=$unexpected;warnings=$warnings;negativeDiagnosticPassed=$negativeDiagnosticPassed;stdoutSha256=(Get-FileHash "$out/$name.stdout.txt").Hash.ToLowerInvariant();stderrSha256=(Get-FileHash "$out/$name.stderr.txt").Hash.ToLowerInvariant()}
 if ($plan.profile -ceq 'Append') { $record.parentPid=$PID;$record.processStartTicksUtc=$ownedStartTicks;$record.parentStartTicksUtc=(Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks }
 $records.Add($record);$records.ToArray()|ConvertTo-Json -Depth 10|Set-Content "$out/native-results.json" -Encoding utf8
 Write-Output "END $name native $($process.ExitCode) warnings $($warnings.Count) stderr $($unexpected.Count)"
 $ok=$terminal -and $process.ExitCode -eq $expectedNative -and $unexpected.Count -eq 0 -and $warnings.Count -eq 0
 $process.Dispose()
 if(-not $ok){throw "Native inspection failed: $name"}
}
$jvm=@('-Xmx256m','-XX:ActiveProcessorCount=1','-Xss1m')
foreach($variant in $plan.variants){
 $v=$variant.variant
 Invoke-Inspection "$v-signature" $plan.java ($jvm+@('--enable-native-access=ALL-UNNAMED','-jar',$plan.apksigner,'verify','-Werr','--verbose','--print-certs',$variant.apk))
}
foreach($negativePath in $plan.negativeControls){
 $negative=Get-Content -Raw $negativePath|ConvertFrom-Json
 if((Get-FileHash $negative.mutated).Hash.ToLowerInvariant() -cne $negative.mutatedSha256){throw 'Negative input changed'}
 Invoke-Inspection "$($negative.variant)-damaged-signature" $plan.java ($jvm+@('--enable-native-access=ALL-UNNAMED','-jar',$plan.apksigner,'verify','-Werr','--verbose','--print-certs',$negative.mutated)) 1
}
foreach($variant in $plan.variants){
 $v=$variant.variant
 Invoke-Inspection "$v-manifest" $plan.java ($jvm+@("-Dcom.android.sdklib.toolsdir=$($plan.commandToolsRoot)",'-classpath',$plan.analyzer,'com.android.tools.apk.analyzer.ApkAnalyzerCli','manifest','print',$variant.apk))
 foreach($dex in $variant.dex){Invoke-Inspection "$v-$($dex.name)" $plan.dexdump @('-l','plain',$dex.path)}
}
$completion=[ordered]@{completed=$true;nativeProcesses=$records.Count;qualityReadiness=$false;releaseQualified=$false;ART='NEX';closedUtc=[DateTime]::UtcNow.ToString('o')}
if ($plan.profile -ceq 'Append') { $completion.parentPid=$PID;$completion.parentStartTicksUtc=(Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks }
$completion|ConvertTo-Json|Set-Content "$out/terminal.json" -Encoding utf8
