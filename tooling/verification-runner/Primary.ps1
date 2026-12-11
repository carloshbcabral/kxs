function Same-PrimaryPath([string]$Left, [string]$Right) {
    $comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    return [string]::Equals([IO.Path]::GetFullPath($Left), [IO.Path]::GetFullPath($Right), $comparison)
}

function Assert-PrimaryReport($Record) {
    Assert-FileRecord $Record
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    try {
        $reader = [Xml.XmlReader]::Create($Record.path, $settings)
        try { $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null; $document.Load($reader) } finally { $reader.Dispose() }
    } catch { throw 'Primary analysis report is unsafe or malformed.' }
    Require ($document.DocumentElement.LocalName -ceq 'checkstyle') 'Primary analysis report root differs.'
    Require ($document.GetElementsByTagName('error', '*').Count -eq 0) 'Primary analysis report contains findings.'
}

function Assert-PrimaryConfiguration($Configuration) {
    $expectedPaths = @{
        source = 'config/detekt/harness.yml'
        derived = '.tools/detekt-source-v2/config/harness.yml'
        manifest = '.tools/detekt-source-v2/config/manifest.json'
        policy = 'tooling/verification-build/analysis-policy.json'
    }
    foreach ($key in @('source', 'derived', 'manifest', 'policy')) {
        Require (Same-PrimaryPath $Configuration.$key.path (Join-Path $runnerInputs.repositoryRoot $expectedPaths[$key])) 'Primary configuration binding differs.'
        Assert-FileRecord $Configuration.$key
    }
    $policy = Json $Configuration.policy.path
    $mapping = Json $Configuration.manifest.path
    Require ($policy.schema -ceq 'verification-analysis-policy-v1' -and $mapping.schema -ceq 'derived-detekt-config-adapter-v1' -and $mapping.files.Count -eq 2) 'Primary configuration policy/manifest differs.'
    $ruleMap = Join-Path $runnerInputs.repositoryRoot 'tooling/detekt-source/canonical-rule-group-mapping.json'
    Require ((Hash $ruleMap) -ceq $policy.mappingSha256 -and $mapping.mappingSha256 -ceq $policy.mappingSha256) 'Primary canonical rule mapping differs.'
    $expected = $policy.configurations.'harness.yml'
    $rows = @($mapping.files | Where-Object source -CEQ $expected.source)
    Require ($rows.Count -eq 1) 'Primary configuration mapping is missing or duplicated.'
    $row = $rows[0]
    Require ($expected.source -ceq 'config/detekt/harness.yml' -and $expected.sourceSha256 -ceq $Configuration.source.sha256 -and $expected.derivedSha256 -ceq $Configuration.derived.sha256 -and $row.sourceSha256 -ceq $Configuration.source.sha256 -and $row.derivedSha256 -ceq $Configuration.derived.sha256 -and $row.derived -ceq 'config/harness.yml' -and $row.validationAndWarningsUnchanged -eq $true -and $row.logicalRuleValuesChanged -eq $false -and $row.onlyDefaultProcessorStanzaRemoved -eq $true -and $row.ruleBlocksRetainedVerbatim -eq 33) 'Primary configuration rule values differ.'
}

function Assert-PrimaryInvocation($Receipt, $Native, $Installation) {
    $transport = $Receipt.argumentTransport
    Require ((Hash $transport.path) -ceq $transport.sha256) 'Primary argument transport changed.'
    $arguments = @($transport.logicalArguments)
    Require ($arguments.Count -eq $(if ($Receipt.friend) { 28 } else { 27 }) -and $transport.argumentCount -eq $arguments.Count) 'Primary invocation binding differs.'
    $fixed = @{ 0 = '-Xmx512m'; 1 = '-XX:ActiveProcessorCount=1'; 2 = '-cp'; 4 = 'dev.detekt.cli.Main'; 5 = '--input'; 7 = '--config'; 9 = '--analysis-mode'; 10 = 'full'; 11 = '--language-version'; 12 = '2.4'; 13 = '--api-version'; 14 = '2.4'; 15 = '--jvm-target'; 16 = '17'; 17 = '--classpath'; 19 = '--jdk-home'; 21 = '--fail-on-severity'; 22 = 'Info'; 23 = '--report'; 25 = '--'; 26 = '-Xexplicit-api=strict' }
    foreach ($key in $fixed.Keys) { Require ($arguments[$key] -ceq $fixed[$key]) 'Primary invocation binding differs.' }
    $encoded = @($arguments | ForEach-Object { '"' + $_.Replace('\', '\\').Replace('"', '\"') + '"' })
    Require ([IO.File]::ReadAllText($transport.path) -ceq (($encoded -join "`n") + "`n")) 'Primary argument transport content differs.'
    $launch = Json (Join-Path (Split-Path -Parent $Receipt.nativeProcess.path) 'launch.json')
    Assert-FileRecord $launch.executable
    Require ($launch.pid -eq $Native.pid -and $Native.pid -gt 0 -and $launch.executable.sha256 -ceq $runnerInputs.java.sha256 -and (Same-PrimaryPath $launch.executable.path $runnerInputs.java.path) -and $launch.arguments.Count -eq 1 -and $launch.arguments[0].StartsWith('@', [StringComparison]::Ordinal) -and (Same-PrimaryPath $launch.arguments[0].Substring(1) $transport.path)) 'Primary native launch differs.'
    $installRoot = Split-Path -Parent $Receipt.analyzerInstallation.path
    $runtime = @($Installation.runtime | ForEach-Object { Join-Path $installRoot $_.file })
    $actualRuntime = @($arguments[3].Split([IO.Path]::PathSeparator))
    Require ($runtime.Count -eq 68 -and $actualRuntime.Count -eq 68) 'Primary analyzer runtime differs.'
    for ($index = 0; $index -lt 68; $index++) { Require (Same-PrimaryPath $actualRuntime[$index] $runtime[$index]) 'Primary analyzer runtime differs.' }
    $inputs = @($arguments[6].Split([IO.Path]::PathSeparator))
    Require ($inputs.Count -eq $Receipt.sourceInputs.Count) 'Primary invocation source scope differs.'
    for ($index = 0; $index -lt $inputs.Count; $index++) { Require (Same-PrimaryPath $inputs[$index] $Receipt.sourceInputs[$index].path) 'Primary invocation source scope differs.' }
    Require (Same-PrimaryPath $arguments[8] $Receipt.configuration.derived.path) 'Primary invocation configuration differs.'
    Require ($arguments[24].StartsWith('checkstyle:', [StringComparison]::Ordinal) -and (Same-PrimaryPath $arguments[24].Substring('checkstyle:'.Length) $Receipt.report.path)) 'Primary invocation report differs.'
    $jdk = Split-Path -Parent (Split-Path -Parent $runnerInputs.java.path)
    Require (Same-PrimaryPath $arguments[20] $jdk) 'Primary invocation JDK differs.'
    if ($Receipt.friend) { Require ($arguments[27].StartsWith('-Xfriend-paths=', [StringComparison]::Ordinal) -and (Same-PrimaryPath $arguments[27].Substring('-Xfriend-paths='.Length) $runnerInputs.productJar.path)) 'Primary invocation friend differs.' }
    Assert-FileRecord $Receipt.callerManifest
    $caller = Json $Receipt.callerManifest.path
    Require ($caller.schema -ceq 'kxs-packaged-caller-inputs-v1' -and $caller.productJar.sha256 -ceq $runnerInputs.productJar.sha256) 'Primary caller manifest differs.'
    $classpath = @($arguments[18].Split([IO.Path]::PathSeparator))
    $selectedPool = @($caller.pools | Where-Object name -CEQ $Receipt.pool)
    Require ($selectedPool.Count -eq 1) 'Primary caller pool differs.'
    $expectedClasspath = @($selectedPool[0].analysisClasspath)
    Require ($classpath.Count -eq $expectedClasspath.Count) 'Primary analysis classpath differs.'
    $isolated = $Receipt.pool -cin @('enveloping', 'detached', 'multireference', 'multisignature', 'as4-bridge', 'as4-transport')
    if ($isolated) {
        Require ($Receipt.friend -eq ($Receipt.pool -ceq 'as4-bridge')) 'Isolated primary friend access differs.'
        $expectedFiles = @($runnerInputs.productJar) + @($runnerInputs.runtimeJars)
        if ($Receipt.pool -ceq 'as4-transport') {
            $bridge = @($runnerInputs.callerPools | Where-Object name -CEQ 'as4-bridge')
            Require ($bridge.Count -eq 1 -and $bridge[0].kind -ceq 'JAR' -and $bridge[0].friend -eq $true) 'AS4 primary bridge archive differs.'
            $expectedFiles += $bridge[0]
        }
    } else { $expectedFiles = @($caller.analysisClasspath) }
    Require ($expectedClasspath.Count -eq $expectedFiles.Count) 'Primary closed analysis classpath differs.'
    $classpathNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    for ($index = 0; $index -lt $classpath.Count; $index++) {
        Assert-FileRecord $expectedClasspath[$index]
        $expectedFile = if ($isolated) { @($expectedFiles | Where-Object { Same-PrimaryPath $_.path $expectedClasspath[$index].path }) } else { @($expectedFiles[$index]) }
        Require ($expectedFile.Count -eq 1 -and $classpathNames.Add([IO.Path]::GetFullPath($expectedClasspath[$index].path)) -and (Same-PrimaryPath $classpath[$index] $expectedClasspath[$index].path) -and (Same-PrimaryPath $expectedClasspath[$index].path $expectedFile[0].path) -and $expectedClasspath[$index].sha256 -ceq $expectedFile[0].sha256 -and $expectedClasspath[$index].bytes -eq $expectedFile[0].bytes) 'Primary analysis classpath differs.'
    }
}

function Assert-PrimaryReceiptSet {
    $scope = Get-RunnerCoverageScope $runnerInputs
    Require ($runnerInputs.primaryReceipts.Count -eq $scope.pools -and $runnerInputs.compileReceipts.Count -eq $scope.pools) 'Primary pool membership differs.'
    $compiled = @($runnerInputs.compileReceipts | ForEach-Object { Assert-FileRecord $_; Json $_.path })
    $analyses = @($runnerInputs.primaryReceipts | ForEach-Object { Assert-FileRecord $_; Json $_.path })
    $pools = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($receipt in $analyses) { Require ($pools.Add($receipt.pool)) 'Primary pool membership differs.' }
    SameIds @($analyses | ForEach-Object pool) @(Get-ClosedCallerPoolNames $scope.as4Pools) $false
    SameIds @($analyses | ForEach-Object pool) @($compiled | ForEach-Object pool) $false
    foreach ($receipt in $analyses) {
        Require ($receipt.schema -ceq 'maintained-caller-analysis-receipt-v1' -and $receipt.passed -eq $true -and $receipt.nativeExit -eq 0 -and $receipt.pipelineExit -eq 0 -and $receipt.ownFindings -eq 0 -and !$receipt.resolutionDiagnostics -and $receipt.warnings.Count -eq 0 -and $receipt.explicitApiStrict -eq $true) 'Current maintained primary analysis did not pass.'
        $compilation = @($compiled | Where-Object pool -CEQ $receipt.pool)
        Require ($compilation.Count -eq 1 -and $receipt.friend -is [bool] -and $receipt.friend -eq $compilation[0].friend) 'Primary friend access differs.'
        Require ($receipt.productJar.sha256 -ceq $runnerInputs.productJar.sha256 -and $receipt.productJar.sha256 -ceq $compilation[0].productJar.sha256) 'Primary product input differs.'
        Assert-FileRecord $receipt.productJar
        Require ($receipt.sourceInputs.Count -eq $compilation[0].sourceInputs.Count) 'Primary source inputs differ from compiler.'
        $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($source in $receipt.sourceInputs) {
            Require ($names.Add([IO.Path]::GetFullPath($source.path))) 'Primary source inputs differ from compiler.'
            $expected = @($compilation[0].sourceInputs | Where-Object { Same-PrimaryPath $_.path $source.path })
            Require ($expected.Count -eq 1 -and $source.sha256 -ceq $expected[0].sha256 -and $source.bytes -eq $expected[0].bytes) 'Primary source inputs differ from compiler.'
            Assert-FileRecord $source
        }
        $installPath = Join-Path $runnerInputs.repositoryRoot '.tools/detekt-source-v2/install/record.json'
        Require (Same-PrimaryPath $receipt.analyzerInstallation.path $installPath) 'Primary analyzer installation differs.'
        Assert-FileRecord $receipt.analyzerInstallation
        $installation = Json $receipt.analyzerInstallation.path
        Require ($installation.schema -ceq 'constructed-detekt-runtime-v2' -and $installation.runtime.Count -eq 68) 'Primary analyzer installation differs.'
        Assert-PrimaryConfiguration $receipt.configuration
        Assert-FileRecord $receipt.nativeProcess
        $native = Json $receipt.nativeProcess.path
        Require ($native.passed -eq $true -and $native.exited -eq $true -and $native.timedOut -eq $false -and $native.nativeExit -eq 0 -and $native.warnings.Count -eq 0) 'Primary native analysis did not pass.'
        $text = $native.stdout + "`n" + $native.stderr
        $warningPattern = [IO.File]::ReadAllText((Join-Path $runnerInputs.repositoryRoot 'tooling/detekt-source/warnings-regex.txt')).TrimEnd()
        Require (![regex]::IsMatch($text, $warningPattern, [Text.RegularExpressions.RegexOptions]::Multiline) -and $text.IndexOf('compiler errors found during analysis', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'Primary native diagnostics remain blocking.'
        Assert-PrimaryReport $receipt.report
        Assert-PrimaryInvocation $receipt $native $installation
    }
}
