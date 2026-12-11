param(
    [Parameter(Mandatory)][string]$PreparedInputs,
    [Parameter(Mandatory)][string]$StdoutPath,
    [Parameter(Mandatory)][ValidateSet('api30-debug','api30-r8','api37-debug','api37-r8')][string]$Cell,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedApkSha256,
    [Parameter(Mandatory)][string]$DestinationDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
$output=[IO.Path]::GetFullPath($DestinationDirectory)
$prepared=Get-Content -LiteralPath $PreparedInputs -Raw|ConvertFrom-Json -AsHashtable
$build=Split-Path -Parent ([IO.Path]::GetFullPath($PreparedInputs))
if ($prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Detached') {
    & "$PSScriptRoot/Read-DetachedInstrumentationReport.ps1" @PSBoundParameters
    return
}
$allowed=[IO.Path]::GetFullPath("$build/execution/")
if(!$output.StartsWith($allowed,[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $output)){throw 'Use a new owned execution readback directory.'}
$ancestor=[IO.DirectoryInfo]::new($output).Parent
while($null -ne $ancestor){if($ancestor.Exists -and ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Output reparse ancestor.'};$ancestor=$ancestor.Parent}
if((Get-Item -LiteralPath $StdoutPath).Length -gt 2097152){throw 'Native transport exceeds bound.'}
$text=[IO.File]::ReadAllText($StdoutPath)
if([regex]::Matches($text,'(?m)^INSTRUMENTATION_CODE: .*\r?$').Count -ne 1){throw 'Missing or ambiguous native terminal.'}
if($text -cnotmatch '(?m)^INSTRUMENTATION_CODE: -1\r?$'){throw 'No successful native Instrumentation terminal.'}
$names=@('sharedEngineReport','engineReport','codecReport','keystoreReport','deviceReport','providerReport','generatedArtifacts')
if ($prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Enveloping') { $names=@('envelopingReport','mainReport','deviceReport','providerReport','generatedArtifacts') }
$transport=[regex]::Matches($text,'(?m)^INSTRUMENTATION_RESULT: ([A-Za-z][A-Za-z0-9]*)=(.*)\r?$')
foreach($item in $transport){
    $key=$item.Groups[1].Value
    if($key -cnotin $names -and !($key -ceq 'stream' -and $item.Groups[2].Value.TrimEnd([char]13).Length -eq 0)){
        throw 'Unknown or failed native transport field.'
    }
}
$report=[ordered]@{}
foreach($name in $names){
    $matches=[regex]::Matches($text,'(?m)^INSTRUMENTATION_RESULT: '+[regex]::Escape($name)+'=(.*)\r?$')
    if($matches.Count -ne 1){throw ('Missing or duplicate native report: '+$name)}
    $report[$name]=$matches[0].Groups[1].Value.TrimEnd([char]13)|ConvertFrom-Json -AsHashtable
}
if($text -cmatch '(?m)^INSTRUMENTATION_RESULT: (operationalFailure|shortMsg)='){throw 'Native operational failure.'}
[void][IO.Directory]::CreateDirectory($output)
$reportPath=Join-Path $output 'reports.json'
[IO.File]::WriteAllText($reportPath,($report|ConvertTo-Json -Depth 80)+"`n",[Text.UTF8Encoding]::new($false))
$assessment=(& "$root/Validate-Report.ps1" -PreparedInputs $PreparedInputs -ReportPath $reportPath -Cell $Cell -ExpectedApkSha256 $ExpectedApkSha256|Out-String)|ConvertFrom-Json -AsHashtable
if(!$assessment.passed){throw 'Report validation did not pass.'}
$zip=[Convert]::FromBase64String($report.generatedArtifacts.zipBase64)
[IO.File]::WriteAllBytes((Join-Path $output 'generated-public.zip'),$zip)
$memory=[IO.MemoryStream]::new($zip,$false)
$archive=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Read)
try{
    foreach($entry in $archive.Entries){
        $destination=[IO.Path]::GetFullPath((Join-Path "$output/generated" $entry.FullName))
        if(!$destination.StartsWith([IO.Path]::GetFullPath("$output/generated/"),[StringComparison]::OrdinalIgnoreCase)){throw 'Archive containment failed.'}
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination))
        $source=$entry.Open();$target=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$source.CopyTo($target)}finally{$source.Dispose();$target.Dispose()}
    }
}finally{$archive.Dispose();$memory.Dispose()}
$assessment['nativeStdoutSha256']=(Get-FileHash -LiteralPath $StdoutPath -Algorithm SHA256).Hash.ToLowerInvariant()
$assessment['reportsSha256']=(Get-FileHash -LiteralPath $reportPath -Algorithm SHA256).Hash.ToLowerInvariant()
$assessment['generatedZipSha256']=(Get-FileHash -LiteralPath "$output/generated-public.zip" -Algorithm SHA256).Hash.ToLowerInvariant()
$result=Join-Path $output 'result.json'
[IO.File]::WriteAllText($result,($assessment|ConvertTo-Json -Depth 20)+"`n",[Text.UTF8Encoding]::new($false))
$assessment|ConvertTo-Json -Depth 20
