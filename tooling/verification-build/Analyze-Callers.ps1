param(
    [Parameter(Mandatory)][string]$CallerManifest,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateRange(180, 900)][int]$PoolDeadlineSeconds = 180
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/../verification-runner/ArgumentFile.ps1"
. "$PSScriptRoot/../verification-runner/Checks.ps1"
function Assert-CallerProducerManifest($Value) {
    $as4Pools = (Get-CallerAs4Selection $Value).pools
    $names = @(Get-ClosedCallerPoolNames $as4Pools)
    if ($Value.schema -cne 'kxs-packaged-caller-inputs-v1' -or ($Value.pools.name -join '|') -cne ($names -join '|')) {
        throw 'Current exact caller pool inputs required.'
    }
    Assert-ClosedCallerProfiles $Value.runtimeProfiles $as4Pools
    $as4Bridge = @($Value.pools | Where-Object name -CEQ 'as4-bridge')
    if ($as4Pools -and ($as4Bridge.Count -ne 1 -or $as4Bridge[0].kind -cne 'JAR' -or
        (Get-BuildRecord $as4Bridge[0].path).sha256 -cne $as4Bridge[0].sha256)) { throw 'The AS4 bridge archive differs.' }
    if ($Value.runtimeJars.Count -ne 7 -or $Value.analysisClasspath.Count -eq 0) { throw 'Current real runtime and legacy analysis classpaths required.' }
    foreach ($pool in $Value.pools) {
        $friend = $pool.name -cnotin @('public','enveloping','detached','multireference','multisignature','as4-transport')
        if ($pool.friend -isnot [bool] -or $pool.friend -ne $friend) { throw 'Caller friendship differs from its explicit pool policy.' }
        $expectedClasspath = if ($pool.name -ceq 'as4-transport') { @($Value.productJar) + @($Value.runtimeJars) + @($as4Bridge[0]) }
        elseif ($pool.name -cin @('enveloping','detached','multireference','multisignature','as4-bridge')) { @($Value.productJar) + @($Value.runtimeJars) }
        else { @($Value.analysisClasspath) }
        if ($pool.analysisClasspath.Count -ne $expectedClasspath.Count) { throw 'Caller analysis classpath population differs.' }
        $expectedPaths = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $expectedClasspath) {
            $path = [IO.Path]::GetFullPath($entry.path)
            if (!$expectedPaths.TryAdd($path, $entry)) { throw 'Duplicate expected analysis classpath input.' }
        }
        foreach ($entry in $pool.analysisClasspath) {
            $path = [IO.Path]::GetFullPath($entry.path)
            if (!$expectedPaths.ContainsKey($path)) { throw 'Unexpected caller analysis classpath input.' }
            $expected = $expectedPaths[$path]
            if ($entry.sha256 -cne $expected.sha256 -or $entry.bytes -ne $expected.bytes) { throw 'Caller analysis classpath identity differs.' }
            [void]$expectedPaths.Remove($path)
        }
        if ($expectedPaths.Count -ne 0) { throw 'Missing caller analysis classpath input.' }
    }
}
& "$PSScriptRoot/../detekt-source/Verify.ps1" | Write-Host
$manifest = Get-Content -Raw -LiteralPath $CallerManifest | ConvertFrom-Json -AsHashtable
Assert-CallerProducerManifest $manifest
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Preserve the previous caller analysis attempt.' }
[void][IO.Directory]::CreateDirectory($output)
$configuration = Get-BuildAnalysisConfiguration
$installation = Get-Content -Raw -LiteralPath "$script:VerificationProject/.tools/detekt-source-v2/install/record.json" | ConvertFrom-Json -AsHashtable
$runtime = @($installation.runtime | ForEach-Object { Join-Path "$script:VerificationProject/.tools/detekt-source-v2/install" $_.file })
if ($runtime.Count -ne 68) { throw 'Maintained analyzer runtime scope differs.' }
$config = $configuration.derived.path
$reports = @(foreach ($pool in $manifest.pools) {
    foreach ($source in $pool.sourceInputs) {
        $actual = Get-BuildRecord $source.path
        if ($actual.sha256 -cne $source.sha256 -or $source.path.Contains([IO.Path]::PathSeparator)) { throw 'Caller source identity or input transport differs.' }
    }
    $classpath = @(foreach ($entry in $pool.analysisClasspath) {
        $actual = Get-BuildRecord $entry.path
        if ($actual.sha256 -cne $entry.sha256) { throw 'Analysis implementation classpath changed.' }
        $entry.path
    })
    $report = "$output/$($pool.name).xml"
    $arguments = @('-Xmx512m', '-XX:ActiveProcessorCount=1', '-cp', ($runtime -join [IO.Path]::PathSeparator), 'dev.detekt.cli.Main', '--input', ($pool.sourceInputs.path -join [IO.Path]::PathSeparator), '--config', $config, '--analysis-mode', 'full', '--language-version', '2.4', '--api-version', '2.4', '--jvm-target', '17', '--classpath', ($classpath -join [IO.Path]::PathSeparator), '--jdk-home', $env:JAVA_HOME, '--fail-on-severity', 'Info', '--report', "checkstyle:$report", '--', '-Xexplicit-api=strict')
    if ($pool.friend) { $arguments += '-Xfriend-paths=' + $manifest.productJar.path }
    $argumentFile = "$output/$($pool.name).args"
    $transport = Write-JdkArgumentFile $arguments $argumentFile
    $native = Invoke-VerificationChild "$env:JAVA_HOME/bin/java.exe" @('@' + $argumentFile) "$output/$($pool.name)-native" $PoolDeadlineSeconds
    $findings = -1
    if (Test-Path -LiteralPath $report) {
        $settings = [Xml.XmlReaderSettings]::new()
        $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $reader = [Xml.XmlReader]::Create($report, $settings)
        try { $document = [Xml.XmlDocument]::new(); $document.Load($reader) } finally { $reader.Dispose() }
        if ($document.DocumentElement.LocalName -cne 'checkstyle') { throw 'Unexpected caller analysis report root.' }
        $findings = $document.GetElementsByTagName('error').Count
    }
    $resolution = ($native.stdout + $native.stderr).Contains('compiler errors found during analysis', [StringComparison]::Ordinal)
    $null = Get-BuildAnalysisConfiguration
    $passed = $native.passed -and $findings -eq 0 -and !$resolution
    $receiptPath = "$output/$($pool.name).json"
    $receipt = @{ schema = 'maintained-caller-analysis-receipt-v1'; pool = $pool.name; passed = $passed; nativeExit = $native.nativeExit; pipelineExit = $(if ($passed) { 0 } else { 1 }); ownFindings = $findings; resolutionDiagnostics = $(if ($resolution) { 1 } else { 0 }); warnings = $native.warnings; nativeProcess = Get-BuildRecord "$output/$($pool.name)-native/result.json"; sourceInputs = $pool.sourceInputs; productJar = $manifest.productJar; friend = $pool.friend; analysisClasspath = $pool.analysisClasspath; explicitApiStrict = $true; argumentTransport = $transport; callerManifest = Get-BuildRecord $CallerManifest; configuration = $configuration; analyzerInstallation = Get-BuildRecord "$script:VerificationProject/.tools/detekt-source-v2/install/record.json" }
    if (Test-Path -LiteralPath $report) { $receipt.report = Get-BuildRecord $report }
    Write-BuildJson $receiptPath $receipt
    if (!$passed) { throw "Caller analysis failed: $($pool.name). Preserve its native report." }
    Get-BuildRecord $receiptPath
})
Write-BuildJson "$output/summary.json" @{ schema = 'maintained-caller-analysis-summary-v1'; passed = $true; pools = $reports.Count; receipts = $reports; behaviorExecuted = $false }
@{ passed = $true; receipts = $reports } | ConvertTo-Json -Depth 6
