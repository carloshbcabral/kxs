Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:VerificationProject = [IO.Path]::GetFullPath('../..', $PSScriptRoot)
. "$PSScriptRoot/../detekt-source/Warning-Policy.ps1"
function Get-BuildRecord([string]$Path) {
    $file = Get-Item -LiteralPath $Path
    if ($file.PSIsContainer -or $file.Length -eq 0) { throw 'Expected a nonempty build input.' }
    return @{ path = $file.FullName; bytes = $file.Length; sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
}
function Write-BuildJson([string]$Path, $Value) {
    if (Test-Path -LiteralPath $Path) { throw 'Preserve the previous build receipt.' }
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Path))
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 35) + "`n", [Text.UTF8Encoding]::new($false))
}
function Get-BuildAnalysisConfiguration([string]$Name = 'harness.yml') {
    $policyPath = "$PSScriptRoot/analysis-policy.json"
    $policy = Get-Content -Raw -LiteralPath $policyPath | ConvertFrom-Json -AsHashtable
    $manifestPath = "$script:VerificationProject/.tools/detekt-source-v2/config/manifest.json"
    $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json -AsHashtable
    if ($policy.schema -cne 'verification-analysis-policy-v1' -or $manifest.schema -cne 'derived-detekt-config-adapter-v1' -or !$policy.configurations.ContainsKey($Name) -or $manifest.files.Count -ne 2) { throw 'Current explicit analysis policy/configuration manifest required.' }
    if ((Get-BuildRecord "$PSScriptRoot/../detekt-source/canonical-rule-group-mapping.json").sha256 -cne $policy.mappingSha256 -or $manifest.mappingSha256 -cne $policy.mappingSha256) { throw 'Canonical analysis rule mapping changed.' }
    $expected = $policy.configurations[$Name]
    $rows = @($manifest.files | Where-Object source -CEQ $expected.source)
    if ($rows.Count -ne 1) { throw 'Analysis configuration identity is missing or ambiguous.' }
    $row = $rows[0]
    $source = Get-BuildRecord "$script:VerificationProject/$($expected.source)"
    $derived = Get-BuildRecord "$script:VerificationProject/.tools/detekt-source-v2/config/$Name"
    if ($source.sha256 -cne $expected.sourceSha256 -or $row.sourceSha256 -cne $source.sha256 -or $derived.sha256 -cne $expected.derivedSha256 -or $row.derivedSha256 -cne $derived.sha256 -or $row.derived -cne "config/$Name" -or !$row.validationAndWarningsUnchanged -or $row.logicalRuleValuesChanged -or !$row.onlyDefaultProcessorStanzaRemoved -or $row.ruleBlocksRetainedVerbatim -ne 33) { throw 'Analysis rule configuration differs from its explicit policy and derived mapping.' }
    return @{ source = $source; derived = $derived; manifest = Get-BuildRecord $manifestPath; policy = Get-BuildRecord $policyPath }
}
function Invoke-VerificationChild([string]$Executable, [string[]]$Arguments, [string]$Directory, [int]$DeadlineSeconds = 600) {
    if (Test-Path -LiteralPath $Directory) { throw 'Preserve the previous owned child attempt.' }
    [void][IO.Directory]::CreateDirectory($Directory)
    $start = [Diagnostics.ProcessStartInfo]::new($Executable)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.WorkingDirectory = $script:VerificationProject
    if ($env:JAVA_TOOL_OPTIONS -notmatch '^-Djdk.net.unixdomain.tmpdir=\S+$') { throw 'Select the existing short socket directory explicitly.' }
    $start.Environment.Remove('JDK_JAVA_OPTIONS') | Out-Null
    $start.Environment.Remove('_JAVA_OPTIONS') | Out-Null
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $started = $false
    try {
        if (!$process.Start()) { throw 'Owned build child did not start.' }
        $started = $true
        Write-BuildJson "$Directory/launch.json" @{ executable = Get-BuildRecord $Executable; arguments = $Arguments; pid = $process.Id; deadlineSeconds = $DeadlineSeconds }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $timedOut = $false
        while (!$process.WaitForExit(1000)) {
            if ($clock.Elapsed.TotalSeconds -ge $DeadlineSeconds) { $timedOut = $true; break }
        }
        if ($timedOut) {
            $process.Kill($true)
            if (!$process.WaitForExit(30000)) { throw 'Owned build child did not terminate.' }
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        [IO.File]::WriteAllText("$Directory/stdout.log", $stdout)
        [IO.File]::WriteAllText("$Directory/stderr.log", $stderr)
        $warnings = @(Get-EnabledToolWarnings ($stdout + "`n" + $stderr))
        if (($stdout + $stderr) -match '(?i)pom metadata warnings') { $warnings += 'Unsuppressed Maven metadata warning.' }
        $result = @{ nativeExit = $process.ExitCode; pid = $process.Id; exited = $process.HasExited; timedOut = $timedOut; warnings = $warnings; elapsedMilliseconds = $clock.ElapsedMilliseconds; stdout = $stdout; stderr = $stderr; passed = (!$timedOut -and $process.ExitCode -eq 0 -and $warnings.Count -eq 0) }
        Write-BuildJson "$Directory/result.json" $result
        return $result
    } finally {
        try {
            if ($started -and !$process.HasExited) {
                $process.Kill($true)
                if (!$process.WaitForExit(30000)) { throw 'Owned build child remains active after interrupted receipt handling.' }
            }
        } finally { $process.Dispose() }
    }
}
