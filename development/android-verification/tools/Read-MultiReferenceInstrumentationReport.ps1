param(
    [Parameter(Mandatory)][string]$PreparedInputs,
    [Parameter(Mandatory)][string]$StdoutPath,
    [Parameter(Mandatory)][ValidateSet('api30-debug','api30-r8','api37-debug','api37-r8')][string]$Cell,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedApkSha256,
    [Parameter(Mandatory)][string]$DestinationDirectory
)
. "$PSScriptRoot/MultiReference-SdkFunctions.ps1"
$context=Get-MrContext $PreparedInputs
$out=Assert-NewOutput $DestinationDirectory (Join-Path $context.build 'execution')
$stdout=Assert-MrContained $StdoutPath (Join-Path $context.build 'execution') 'DD_NATIVE_STREAM_PATH'
Assert-Dd ((Get-Item -LiteralPath $stdout).Length -le 2097152) 'DD_NATIVE_STREAM_BOUND'
$directory=Split-Path -Parent (Split-Path -Parent $stdout)
Assert-Dd ([IO.Path]::GetFullPath($stdout) -ieq [IO.Path]::GetFullPath((Join-Path $directory 'instrument/stdout.log'))) 'DD_NATIVE_STREAM_PATH'
$lineage=Read-MrCellLineage $directory $context $Cell $ExpectedApkSha256
Assert-Dd ($lineage.parentPid -eq $PID -and $lineage.parentStartTicks -eq (Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks) 'DD_NATIVE_PARENT'
$report=Read-MrNativeBundle $lineage.receipts.instrument.stdout
$admitted=Assert-MrAndroidReport $report $context $Cell $ExpectedApkSha256
[void][IO.Directory]::CreateDirectory($out)
Write-NewJson (Join-Path $out 'reports.json') $report
[IO.File]::WriteAllText((Join-Path $out 'observations.tsv'),$admitted.wire,[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText((Join-Path $out 'paired-key-usage.tsv'),$admitted.usage,[Text.UTF8Encoding]::new($false))
$files=@()
foreach($kind in @('portable','opaque')){
    [IO.File]::WriteAllBytes((Join-Path $out ($kind+'-public.zip')),$admitted[$kind].zipBytes)
    foreach($name in $admitted[$kind].files.Keys){
        $destination=[IO.Path]::GetFullPath((Join-Path (Join-Path $out $kind) $name))
        Assert-Dd ($destination.StartsWith([IO.Path]::GetFullPath((Join-Path $out $kind))+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'DD_CAPTURE_ESCAPE'
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $destination));$stream=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$value=[byte[]]$admitted[$kind].files[$name];$stream.Write($value)}finally{$stream.Dispose()}
        $files+=Get-FileRecord $destination
    }
}
$result=$admitted.assessment
$result.nativeLineage=$lineage.sourceBindings
$result.nativeParentPid=$lineage.parentPid;$result.nativeParentStartTicksUtc=$lineage.parentStartTicks
$result.nativeStdout=Get-FileRecord $stdout;$result.reports=Get-FileRecord (Join-Path $out 'reports.json')
$result.observations=Get-FileRecord (Join-Path $out 'observations.tsv');$result.keyUsage=Get-FileRecord (Join-Path $out 'paired-key-usage.tsv')
$result.portableArchive=Get-FileRecord (Join-Path $out 'portable-public.zip');$result.opaqueArchive=Get-FileRecord (Join-Path $out 'opaque-public.zip');$result.generatedFiles=$files
Write-NewJson (Join-Path $out 'result.json') $result
@{passed=$true;cell=$Cell;result=(Get-FileRecord (Join-Path $out 'result.json'));portableFiles=87;opaqueFiles=3;releaseQualified=$false}|ConvertTo-Json -Depth 10
