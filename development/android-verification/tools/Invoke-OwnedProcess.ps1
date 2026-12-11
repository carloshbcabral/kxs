param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Arguments,
    [Parameter(Mandatory)][string]$WorkingDirectory,
    [Parameter(Mandatory)][string]$DestinationDirectory,
    [int]$ExpectedExit = 0,
    [ValidateRange(1,120)][int]$TimeoutSeconds = 120,
    [string]$ExpectedStderrPattern = '\A\z',
    [string]$QualificationRoot
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/Assert-DetachedQualificationRoot.ps1"
. "$PSScriptRoot/Assert-MultiReferenceQualificationRoot.ps1"
$ownedRoot = "$PSScriptRoot/../build"
if (![string]::IsNullOrEmpty($QualificationRoot)) {
    if (![IO.Path]::IsPathFullyQualified($QualificationRoot)) { throw 'An explicit prepared qualification root is required.' }
    $qualifiedRoot = [IO.Path]::GetFullPath($QualificationRoot)
    $preparedPath = Join-Path $qualifiedRoot 'consumer-inputs.json'
    $preparedFile = Get-Item -LiteralPath $preparedPath
    if ($preparedFile.PSIsContainer -or ($preparedFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'A regular prepared-input file is required.' }
    $prepared = Get-Content -LiteralPath $preparedPath -Raw | ConvertFrom-Json -AsHashtable
    if ($prepared.schema -cne 'kxs-android-consumer-inputs-v1' -or $prepared.profile -cnotin @('Enveloping','Detached','MultiReference') -or
        ![IO.Path]::IsPathFullyQualified($prepared.qualificationRoot) -or
        ![string]::Equals([IO.Path]::GetFullPath($prepared.qualificationRoot), $qualifiedRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The prepared public inputs must bind the explicit qualification root.'
    }
    if ($prepared.profile -ceq 'Detached') { $null = Assert-DetachedQualificationRoot $qualifiedRoot }
    if ($prepared.profile -ceq 'MultiReference') { $null = Assert-MultiReferenceQualificationRoot $qualifiedRoot }
    $ownedRoot = Join-Path $qualifiedRoot 'execution'
}
$out = Assert-NewOutput $DestinationDirectory $ownedRoot
[void][IO.Directory]::CreateDirectory($out)
$info = [Diagnostics.ProcessStartInfo]::new($Executable)
$info.UseShellExecute = $false; $info.CreateNoWindow = $true
$info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
$info.WorkingDirectory = [IO.Path]::GetFullPath($WorkingDirectory)
foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
foreach ($variable in @('JAVA_OPTS','GRADLE_OPTS','JDK_JAVA_OPTIONS','_JAVA_OPTIONS','JAVA_TOOL_OPTIONS','APKANALYZER_OPTS')) { [void]$info.Environment.Remove($variable) }
$process = [Diagnostics.Process]::new(); $process.StartInfo = $info
$started = [DateTime]::UtcNow.ToString('o')
try {
    if (!$process.Start()) { throw 'Owned process did not start.' }
    $pidOwned = $process.Id
    $startTicks = $process.StartTime.ToUniversalTime().Ticks
    $stdout = $process.StandardOutput.ReadToEndAsync(); $stderr = $process.StandardError.ReadToEndAsync()
    $finished = $process.WaitForExit($TimeoutSeconds * 1000)
    if (!$finished) {
        if (!$process.HasExited -and $process.StartTime.ToUniversalTime().Ticks -eq $startTicks) { $process.Kill($true) }
        $process.WaitForExit()
    }
    $so = $stdout.GetAwaiter().GetResult(); $se = $stderr.GetAwaiter().GetResult()
    [IO.File]::WriteAllText("$out/stdout.log", $so); [IO.File]::WriteAllText("$out/stderr.log", $se)
    $warnings = @(($so + "`n" + $se) -split '\r?\n' | Where-Object { $_ -match '(?i)^\s*(WARNING:|warning:|w:|\[WARN\])' })
    $unexpected = @($se -split '\r?\n' | Where-Object { $_.Length -gt 0 -and $_ -cnotmatch $ExpectedStderrPattern })
    $receipt = @{
        schema = 'kxs-owned-process-v1'; executable = $Executable; arguments = $Arguments
        pid = $pidOwned; processStartTicksUtc = $startTicks; startedUtc = $started; finishedUtc = [DateTime]::UtcNow.ToString('o')
        nativeExit = $process.ExitCode; timedOut = !$finished; warnings = $warnings; unexpectedStderr = $unexpected
        stdout = (Get-FileRecord "$out/stdout.log"); stderr = (Get-FileRecord "$out/stderr.log")
        passed = ($finished -and $process.ExitCode -eq $ExpectedExit -and $warnings.Count -eq 0 -and $unexpected.Count -eq 0)
    }
    if (![string]::IsNullOrEmpty($QualificationRoot) -and $prepared.profile -cin @('Detached','MultiReference')) {
        $receipt.parentPid=$PID
        $receipt.parentStartTicksUtc=(Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks
    }
    Write-NewJson "$out/terminal.json" $receipt
    if (!$receipt.passed) { throw "Owned process failed its exact outcome; preserved terminal: $out/terminal.json" }
    $receipt | ConvertTo-Json -Depth 12
} finally { $process.Dispose() }
