param([Parameter(Mandatory)][string]$TypedInputs, [Parameter(Mandatory)][string]$PreparedInputs, [Parameter(Mandatory)][string]$OutputDirectory)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/../verification-runner/ArgumentFile.ps1"
& "$PSScriptRoot/../detekt-source/Verify.ps1" | Write-Host
. "$script:VerificationProject/development/android-verification/tools/MultiReference-AndroidFunctions.ps1"
$context=Get-MrContext $PreparedInputs
$null=Assert-NewOutput $OutputDirectory $context.build
$typed = Get-Content -LiteralPath $TypedInputs -Raw | ConvertFrom-Json -AsHashtable
if ($typed.schema -cne 'ecdsa-actual-aar-android-compiler-inputs-v1' -or $typed.sources.Count -ne 34 -or $typed.exactSourceOriginMap.Count -ne 34) { throw 'Actual normal Android source and compiler inputs required.' }
Assert-Dd ($typed.profile -ceq 'MultiReference' -and (Test-DdTrue $typed.compileNoFriend) -and (Test-DdFalse $typed.incrementalCompilation) -and [IO.Path]::GetFullPath($typed.normalAndroidSourceRoot) -ieq [IO.Path]::GetFullPath($context.prepared.sourceStageRoot)) 'MR_PRIMARY_PROFILE'
Assert-Dd ((@($typed.sources|Sort-Object)-join '|') -ceq (@($context.prepared.sources.path|Sort-Object)-join '|')) 'MR_PRIMARY_SOURCE_SET'
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Preserve the previous Android analysis attempt.' }
[void][IO.Directory]::CreateDirectory($output)
foreach ($mapping in $typed.exactSourceOriginMap) {
    if ((Get-BuildRecord $mapping.origin.path).sha256 -cne $mapping.origin.sha256 -or (Get-BuildRecord $mapping.staged.path).sha256 -cne $mapping.staged.sha256 -or $mapping.origin.sha256 -cne $mapping.staged.sha256) { throw 'Android staged source differs from its actual origin.' }
}
if ((Get-BuildRecord $typed.friendClassesJar).sha256 -cne $typed.friendClassesJarSha256) { throw 'Android friend differs from its actual product AAR.' }
$configuration = Get-BuildAnalysisConfiguration
$installation = Get-Content -Raw -LiteralPath "$script:VerificationProject/.tools/detekt-source-v2/install/record.json" | ConvertFrom-Json -AsHashtable
$runtime = @($installation.runtime | ForEach-Object { Join-Path "$script:VerificationProject/.tools/detekt-source-v2/install" $_.file })
if ($runtime.Count -ne 68) { throw 'Maintained analyzer runtime differs.' }
$receipts = @(foreach ($variant in @('debug', 'release')) {
    $compiler = $typed.variants[$variant]
    if (!$compiler.warningsAsErrors -or $compiler.jvmTarget -cne '17' -or $compiler.libraries.Count -ne 9 -or '-Xexplicit-api=strict' -cnotin $compiler.freeCompilerArgs) { throw 'Android compiler contract differs.' }
    Assert-Dd ((Test-DdTrue $compiler.warningsAsErrors) -and (@($compiler.freeCompilerArgs | Sort-Object)-join '|') -ceq (@('-Xexplicit-api=strict','-Xjsr305=strict')-join '|')) 'MR_PRIMARY_COMPILER'
    $libraries = @($compiler.libraries | ForEach-Object { Get-BuildRecord $_ })
    $report = "$output/$variant.xml"
    $arguments = @('-Xmx512m', '-XX:ActiveProcessorCount=1', '-cp', ($runtime -join [IO.Path]::PathSeparator), 'dev.detekt.cli.Main', '--input', ($typed.sources -join [IO.Path]::PathSeparator), '--config', "$script:VerificationProject/.tools/detekt-source-v2/config/harness.yml", '--base-path', $context.build, '--analysis-mode', 'full', '--language-version', '2.4', '--api-version', '2.4', '--jvm-target', '17', '--classpath', ($compiler.libraries -join [IO.Path]::PathSeparator), '--jdk-home', $env:JAVA_HOME, '--fail-on-severity', 'Info', '--report', "checkstyle:$report", '--', '-Xexplicit-api=strict')
    $argumentFile = "$output/$variant.args"
    $transport = Write-JdkArgumentFile $arguments $argumentFile
    $native = Invoke-VerificationChild "$env:JAVA_HOME/bin/java.exe" @('@' + $argumentFile) "$output/$variant-native" 180
    $findings = -1
    if (Test-Path -LiteralPath $report) {
        $settings = [Xml.XmlReaderSettings]::new()
        $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $reader = [Xml.XmlReader]::Create($report, $settings)
        try { $document = [Xml.XmlDocument]::new(); $document.Load($reader) } finally { $reader.Dispose() }
        if ($document.DocumentElement.LocalName -cne 'checkstyle') { throw 'Unexpected Android analyzer report.' }
        $findings = $document.GetElementsByTagName('error').Count
    }
    $resolution = ($native.stdout + $native.stderr).Contains('compiler errors found during analysis', [StringComparison]::Ordinal)
    $null = Get-BuildAnalysisConfiguration
    $passed = $native.passed -and $findings -eq 0 -and !$resolution
    $path = "$output/$variant.json"
    Write-BuildJson $path @{ schema = 'maintained-android-caller-analysis-v1'; variant = $variant; passed = $passed; ownFindings = $findings; resolutionDiagnostics = $(if ($resolution) { 1 } else { 0 }); warnings = $native.warnings; nativeExit = $native.nativeExit; sourceInputs = $typed.exactSourceOriginMap; compilerLibraries = $libraries; typedInputs = Get-BuildRecord $TypedInputs; argumentTransport = $transport; nativeProcess = Get-BuildRecord "$output/$variant-native/result.json"; configuration = $configuration; analyzerInstallation = Get-BuildRecord "$script:VerificationProject/.tools/detekt-source-v2/install/record.json" }
    if (!$passed) { throw "Android analysis failed: $variant. Preserve its report." }
    Get-BuildRecord $path
})
Write-BuildJson "$output/summary.json" @{ schema = 'maintained-android-caller-analysis-summary-v1'; passed = $true; variants = 2; sources = 34; receipts = $receipts; behaviorExecuted = $false }
@{ passed = $true; receipts = $receipts } | ConvertTo-Json -Depth 6
