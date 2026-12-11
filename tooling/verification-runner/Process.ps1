function Invoke-OwnedJava {
    param([string[]]$Arguments, [string]$Directory)
    if (Test-Path -LiteralPath $Directory) { throw 'Preserve the existing child attempt.' }
    [void][IO.Directory]::CreateDirectory($Directory)
    $start = [Diagnostics.ProcessStartInfo]::new($runnerInputs.java.path)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.WorkingDirectory = $runnerInputs.repositoryRoot
    $start.Environment['JAVA_TOOL_OPTIONS'] = '-Djdk.net.unixdomain.tmpdir=' + $runnerInputs.socketDirectory
    $start.Environment.Remove('JDK_JAVA_OPTIONS') | Out-Null
    $start.Environment.Remove('_JAVA_OPTIONS') | Out-Null
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $started = $false
    try {
        if (-not $process.Start()) { throw 'The owned Java child could not start.' }
        $started = $true
        $ownedPid = $process.Id
        @{ pid = $ownedPid; startedUtc = [DateTime]::UtcNow.ToString('o'); arguments = $Arguments; deadlineSeconds = $runnerInputs.deadlineSeconds } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$Directory/launch.json" -Encoding utf8NoBOM
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $timedOut = $false
        while (-not $process.WaitForExit(1000)) {
            if ($clock.ElapsedMilliseconds -ge ($runnerInputs.deadlineSeconds * 1000L)) { $timedOut = $true; break }
        }
        if ($timedOut) {
            # Only the child represented by this successfully started Process handle is stopped.
            $process.Kill()
            if (-not $process.WaitForExit(30000)) { throw 'Owned child still alive after its deadline.' }
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        [IO.File]::WriteAllText("$Directory/stdout.log", $stdout)
        [IO.File]::WriteAllText("$Directory/stderr.log", $stderr)
        $warningPattern = [IO.File]::ReadAllText($runnerInputs.warningsPolicy.path).TrimEnd()
        $warnings = @([regex]::Matches($stdout + "`n" + $stderr, $warningPattern, [Text.RegularExpressions.RegexOptions]::Multiline) | ForEach-Object { $_.Value })
        $result = [ordered]@{ pid = $ownedPid; nativeExit = $process.ExitCode; timedOut = $timedOut; elapsedMilliseconds = $clock.ElapsedMilliseconds; warnings = $warnings; arguments = $Arguments; exited = $process.HasExited; stdout = $stdout; stderr = $stderr }
        $result | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath "$Directory/result.json" -Encoding utf8NoBOM
        return $result
    } finally {
        if ($started -and !$process.HasExited) {
            $process.Kill()
            if (!$process.WaitForExit(30000)) { throw 'Owned child still alive after collection failed.' }
        }
        $process.Dispose()
    }
}
