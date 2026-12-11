param([Parameter(Mandatory)][string]$PreparedInputs,[Parameter(Mandatory)][string]$StdoutPath,[Parameter(Mandatory)][ValidateSet('api30-debug','api30-r8','api37-debug','api37-r8')][string]$Cell,[Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedApkSha256,[Parameter(Mandatory)][string]$DestinationDirectory)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/Append-NativeFunctions.ps1"
$context=Get-AppendArtContext $PreparedInputs
$out=Assert-NewOutput $DestinationDirectory (Join-Path $context.build 'execution')
$stdout=ASdkContained $StdoutPath (Join-Path $context.build 'execution') 'APPEND_NATIVE_STDOUT_PATH'
Ar-Require ((Get-Item $stdout).Length -le 2097152) 'APPEND_NATIVE_STDOUT_LIMIT'
$directory=Split-Path -Parent (Split-Path -Parent $stdout)
Ar-Require ([IO.Path]::GetFullPath($stdout) -ieq [IO.Path]::GetFullPath((Join-Path $directory 'instrument/stdout.log'))) 'APPEND_NATIVE_STDOUT_PATH'
$lineage=Read-AppendCellLineage $directory $context $Cell $ExpectedApkSha256
Ar-Require ($lineage.parentPid -eq $PID -and $lineage.parentStartTicks -eq (Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks) 'APPEND_REPORT_NATIVE_PARENT'
$report=Read-AppendNativeBundle $lineage.receipts.instrument.stdout
$admitted=Assert-AppendAndroidReportData $report $context $Cell $ExpectedApkSha256
[IO.Directory]::CreateDirectory($out)|Out-Null
Save-AppendArt "$out/reports.json" $report
[IO.File]::WriteAllText("$out/observations.tsv",$admitted.wire,[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText("$out/paired-key-usage.tsv",$admitted.usage,[Text.UTF8Encoding]::new($false))
$files=@()
foreach($kind in @('portable','opaque')){
    $archiveBytes=[Convert]::FromBase64String($report.generatedArtifacts[$kind].zipBase64)
    [IO.File]::WriteAllBytes("$out/$kind-public.zip",$archiveBytes)
    foreach($entry in $admitted[$kind].GetEnumerator()){
        $destination=ASdkContained (Join-Path (Join-Path $out $kind) $entry.Key) (Join-Path $out $kind) 'APPEND_CAPTURE_ESCAPE'
        [IO.Directory]::CreateDirectory((Split-Path -Parent $destination))|Out-Null
        $stream=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$stream.Write([byte[]]$entry.Value)}finally{$stream.Dispose()}
        $files+=ASdkRecord $destination
    }
}
Ar-Require ($files.Count -eq 72) 'APPEND_REPORT_PUBLIC_FILE_POPULATION'
$result=@{schema='append-android-native-report-v1';passed=$true;cell=$Cell;nativeParentPid=$lineage.parentPid;nativeParentStartTicksUtc=$lineage.parentStartTicks;nativeLineage=$lineage.sourceBindings;nativeStdout=ASdkRecord $stdout;reports=ASdkRecord "$out/reports.json";observations=ASdkRecord "$out/observations.tsv";keyUsage=ASdkRecord "$out/paired-key-usage.tsv";portableArchive=ASdkRecord "$out/portable-public.zip";opaqueArchive=ASdkRecord "$out/opaque-public.zip";generatedFiles=$files;rows=43;creationCalls=35;verificationCalls=53;publicCalls=88;portableDocuments=17;opaqueDocuments=1;signatures=36;references=70;independentCrypto='PENDING';trust='NOT_ASSESSED';releaseQualified=$false}
Save-AppendArt "$out/result.json" $result
@{passed=$true;cell=$Cell;result=ASdkRecord "$out/result.json";portableFiles=68;opaqueFiles=4;releaseQualified=$false}|ConvertTo-Json -Depth 8
