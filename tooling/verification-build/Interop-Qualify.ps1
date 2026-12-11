param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$FormatterExecutable,
    [switch]$UpdateLocks
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/../verification-runner/ArgumentFile.ps1"
$interop = "$script:VerificationProject/development/interop-verification"
. "$interop/tools/Common.ps1"
$packageBefore = Assert-Package
$packageDefinition = Read-Json $packageBefore.path
$out = New-Output $OutputDirectory
Write-BuildJson "$out/package-before.json" $packageDefinition
Write-BuildJson "$out/preexecution.json" @{ schema = 'kxs-independent-interop-quality-preexecution-v1'; package = $packageBefore; script = Get-BuildRecord $PSCommandPath; updateLocks = [bool]$UpdateLocks; signingPerformed = $false; oracleExecuted = $false }
$arguments = @('-p', $interop, 'exportInteropInputs', '--offline', '--no-daemon', '--no-build-cache', '--rerun-tasks', '--max-workers=1', '--console=plain', '--warning-mode=fail', '--dependency-verification=strict')
if ($UpdateLocks) { $arguments += '--write-locks' }
Write-BuildJson "$out/gradle-arguments.json" $arguments
$native = Invoke-VerificationChild (Get-Process -Id $PID).Path @('-NoLogo','-NoProfile','-File',"$PSScriptRoot/Gradle-Child.ps1",'-ArgumentsFile',"$out/gradle-arguments.json") "$out/compiler-native"
if (!$native.passed) { throw 'Independent oracle compilation failed or warned; preserve native output.' }
$task = @($native.stdout -split '\r?\n' | Where-Object { $_ -cmatch '^> Task :compileKotlin(?: |$)' })
if ($task.Count -ne 1 -or $task[0] -cne '> Task :compileKotlin') { throw 'Expected actual noncached execution of the independent compiler task.' }
$typedPath = "$interop/build/reports/interop-compiler-inputs.json"
$typed = Read-Json $typedPath
if ($typed.schema -cne 'kxs-independent-interop-compiler-inputs-v1' -or $typed.sources.Count -ne 17 -or $typed.resources.Count -ne 57 -or $typed.dependencies.Count -ne 2 -or !$typed.warningsAsErrors -or !$typed.explicitApiStrict -or $typed.productDependency -or $typed.friendFlags.Count -ne 0 -or $typed.jvmTarget -cne '17' -or $typed.languageVersion -cne '2.4' -or $typed.apiVersion -cne '2.4') { throw 'Actual independent compiler input/export contract differs.' }
foreach ($file in @($typed.sources) + @($typed.resources) + @($typed.dependencies)) { $null = Resolve-Bound $file $interop }
$provenance = Read-Json "$interop/source-provenance.json"
foreach ($source in $typed.sources) {
    $declared = @($provenance.sources | Where-Object path -CEQ $source.relativePath)
    if ($declared.Count -ne 1 -or $declared[0].originalSourceSha256 -cne $source.sha256) { throw 'Independent source no longer matches its declared provenance.' }
}
function Fingerprint($Rows) {
    [string[]]$lines = @($Rows | ForEach-Object { $_.path + "`t" + $_.sha256 + "`n" })
    [Array]::Sort($lines, [StringComparer]::Ordinal)
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($lines -join '')))).ToLowerInvariant()
}
$sources = @($typed.sources | ForEach-Object { @{ path = $_.relativePath; bytes = $_.bytes; sha256 = $_.sha256 } })
$resources = @($typed.resources | ForEach-Object { @{ path = $_.relativePath; bytes = $_.bytes; sha256 = $_.sha256 } })
$sourceFingerprint = Fingerprint $sources
$classesFingerprint = Fingerprint $resources
function Write-Gate([string]$Name, $Native, [int]$Findings, $Evidence) {
    $passed = $Native.passed -and $Native.nativeExit -eq 0 -and $Native.warnings.Count -eq 0 -and $Findings -eq 0
    Write-BuildJson "$out/$Name.json" @{ schema = 'kxs-independent-interop-quality-v1'; gate = $Name; passed = $passed; nativeExit = $Native.nativeExit; enabledWarnings = $Native.warnings; findings = $Findings; sourceFingerprint = $sourceFingerprint; classesFingerprint = $classesFingerprint; evidence = $Evidence; compilerInputs = Get-BuildRecord $typedPath; productDependency = $false; friendFlags = @() }
    if (!$passed) { throw "Independent oracle quality gate failed: $Name" }
}
Write-Gate 'compile' $native 0 @((Get-BuildRecord "$out/compiler-native/result.json"),(Get-BuildRecord "$out/compiler-native/stdout.log"),(Get-BuildRecord "$out/compiler-native/stderr.log"),(Get-BuildRecord "$out/gradle-arguments.json"))

# Primary analysis uses the currently admitted maintained analyzer, not a cached receipt.
& "$PSScriptRoot/../detekt-source/Verify.ps1" | Write-Host
$configuration = Get-BuildAnalysisConfiguration
$installationPath = "$script:VerificationProject/.tools/detekt-source-v2/install/record.json"
$installation = Read-Json $installationPath
$analyzerJars = @($installation.runtime | ForEach-Object { Join-Path "$script:VerificationProject/.tools/detekt-source-v2/install" $_.file })
if ($analyzerJars.Count -ne 68) { throw 'Maintained analyzer runtime membership differs.' }
$report = "$out/primary.xml"
$analysisClasspath = @($typed.classesDirectory) + @($typed.dependencies.path)
$analysisArgs = @('-Xmx512m','-XX:ActiveProcessorCount=1','-cp',($analyzerJars -join [IO.Path]::PathSeparator),'dev.detekt.cli.Main','--input',($typed.sources.path -join [IO.Path]::PathSeparator),'--config',$configuration.derived.path,'--analysis-mode','full','--language-version','2.4','--api-version','2.4','--jvm-target','17','--classpath',($analysisClasspath -join [IO.Path]::PathSeparator),'--jdk-home',$env:JAVA_HOME,'--fail-on-severity','Info','--report',"checkstyle:$report",'--','-Xexplicit-api=strict','-Xjsr305=strict','-Werror')
$transport = Write-JdkArgumentFile $analysisArgs "$out/primary.args"
$primary = Invoke-VerificationChild "$env:JAVA_HOME/bin/java.exe" @('@'+"$out/primary.args") "$out/primary-native" 180
$findings = -1
if (Test-Path -LiteralPath $report) {
    $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create($report,$settings)
    try { $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null; $document.Load($reader) } finally { $reader.Dispose() }
    if ($document.DocumentElement.LocalName -cne 'checkstyle') { throw 'Unexpected independent primary report.' }
    $findings = $document.GetElementsByTagName('error').Count
}
$resolution = ($primary.stdout + $primary.stderr) -match '(?i)compiler errors found during analysis|unresolved reference|could not resolve|cannot access class'
Write-BuildJson "$out/primary-analysis.json" @{ passed = ($primary.passed -and $findings -eq 0 -and !$resolution); ownFindings = $findings; resolutionDiagnostics = $resolution; configuration = $configuration; analyzerInstallation = Get-BuildRecord $installationPath; argumentTransport = $transport; native = Get-BuildRecord "$out/primary-native/result.json" }
if ($resolution) { throw 'Independent primary has resolution diagnostics.' }
Write-Gate 'primary' $primary $findings @((Get-BuildRecord "$out/primary-native/result.json"),(Get-BuildRecord "$out/primary-analysis.json"),(Get-BuildRecord $report),(Get-BuildRecord "$out/primary.args"))

$formatterManifest = Read-Json "$script:VerificationProject/tooling/formatter/manifest.json"
if ((Get-BuildRecord $FormatterExecutable).sha256 -cne $formatterManifest.executableSha256) { throw 'Formatter executable differs from the pinned native tool.' }
$formatArgs = @('--dry-run','--set-exit-if-changed','--kotlinlang-style') + @($typed.sources.path) + @("$interop/build.gradle.kts","$interop/settings.gradle.kts")
$format = Invoke-VerificationChild $FormatterExecutable $formatArgs "$out/format-native" 120
Write-Gate 'format' $format 0 @((Get-BuildRecord "$out/format-native/result.json"),(Get-BuildRecord "$script:VerificationProject/tooling/formatter/manifest.json"),(Get-BuildRecord $FormatterExecutable))

# Gradle may create/update exactly these two explicitly requested locks.
$lockNames = @('gradle.lockfile','settings-gradle.lockfile')
$lockPolicy = Read-Json "$interop/lock-policy.json"
if ($lockPolicy.schema -cne 'kxs-independent-interop-lock-policy-v1' -or $lockPolicy.files.Count -ne 2 -or $lockPolicy.wildcardLockAdmission) { throw 'Exact two-file lock policy required.' }
foreach ($file in $packageDefinition.files | Where-Object { $_.path -cnotin $lockNames }) { $null = Resolve-Bound $file $interop }
$actualPayloads = @(Get-ChildItem -LiteralPath $interop -Recurse -File | ForEach-Object { [IO.Path]::GetRelativePath($interop,$_.FullName).Replace('\','/') } | Where-Object { !($_.StartsWith('build/') -or $_.StartsWith('.gradle/') -or $_.StartsWith('.kotlin/')) -and $_ -cne 'package-files.json' })
$expectedPayloads = @($packageDefinition.files.path)
foreach ($name in $lockNames) { if ($name -cnotin $expectedPayloads) { $expectedPayloads += $name } }
if (@(Compare-Object $actualPayloads $expectedPayloads -CaseSensitive).Count -ne 0) { throw 'Unexpected source package mutation during the quality run.' }
$locks = @(foreach ($name in $lockNames) {
    if (!(Test-Path -LiteralPath "$interop/$name") -or !$lockPolicy.files.ContainsKey($name)) { throw 'Actual named Gradle lock generation/admission is required.' }
    $lines = @([IO.File]::ReadAllLines("$interop/$name") | Where-Object { $_ -cne '' -and !$_.StartsWith('#',[StringComparison]::Ordinal) })
    if (($lines -join "`n") -cne ($lockPolicy.files[$name] -join "`n")) { throw 'Generated lock coordinates/configurations differ from the exact pinned policy.' }
    $record = Get-BuildRecord "$interop/$name"
    $oldLock = @($packageDefinition.files | Where-Object path -CEQ $name)
    if (!$UpdateLocks -and ($oldLock.Count -ne 1 -or $oldLock[0].sha256 -cne $record.sha256)) { throw 'An unrequested lock mutation occurred.' }
    @{ path = $name; bytes = $record.bytes; sha256 = $record.sha256 }
})
if ($UpdateLocks) {
    $packageDefinition.files = @($packageDefinition.files | Where-Object { $_.path -cnotin $lockNames }) + $locks
    [IO.File]::WriteAllText("$interop/package-files.json",($packageDefinition | ConvertTo-Json -Depth 8)+"`n",[Text.UTF8Encoding]::new($false))
}
foreach ($file in @($typed.sources) + @($typed.resources) + @($typed.dependencies)) { $null = Resolve-Bound $file $interop }
$null = Get-BuildAnalysisConfiguration
$packageAfter = Assert-Package
$runtime = @{ schema = 'kxs-independent-interop-runtime-v1'; entryClass = 'kotlinxmlsigner.laboratory.ecdsainterop.CreationReceipts'; java = Get-BuildRecord "$env:JAVA_HOME/bin/java.exe"; classesDirectory = $typed.classesDirectory; resources = $resources; sources = $sources; sourceFingerprint = $sourceFingerprint; classesFingerprint = $classesFingerprint; dependencies = $typed.dependencies; quality = @{ compile = Get-BuildRecord "$out/compile.json"; primary = Get-BuildRecord "$out/primary.json"; format = Get-BuildRecord "$out/format.json" }; productDependency = $false; friendFlags = @(); sourcePackage = $packageAfter; originalSourcePackage = $packageBefore; locks = $locks; buildHelper = Get-BuildRecord $PSCommandPath }
Write-BuildJson "$out/runtime.json" $runtime
$null = Assert-Runtime "$out/runtime.json"
Write-BuildJson "$out/result.json" @{ schema = 'kxs-independent-interop-quality-summary-v1'; passed = $true; runtime = Get-BuildRecord "$out/runtime.json"; sources = 17; compiledResources = 57; dependencies = 2; compilerWarnings = 0; primaryFindings = 0; formatterWarnings = 0; oracleExecuted = $false; productDependency = $false; friendFlags = @(); lockUpdateRequested = [bool]$UpdateLocks }
@{ passed = $true; runtime = Get-BuildRecord "$out/runtime.json"; result = Get-BuildRecord "$out/result.json" } | ConvertTo-Json -Depth 6
