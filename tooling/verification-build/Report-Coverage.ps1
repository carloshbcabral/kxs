param(
    [Parameter(Mandatory)][string]$Inputs,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedInputSha256,
    [Parameter(Mandatory)][string]$CollectionDirectory,
    [Parameter(Mandatory)][string]$Assessment,
    [Parameter(Mandatory)][string]$CoverageTools,
    [Parameter(Mandatory)][string]$ExistingJacocoRoot,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateSet('Preflight', 'Execute')][string]$Mode = 'Preflight',
    [ValidateSet('IO', 'Normal')][string]$CollectionMode = 'Normal',
    [string]$SourceArchive,
    [string]$ExpectedSourceArchiveSha256,
    [string]$GradleInitScript,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedGradleInitSha256
)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Report-CoverageInputs.ps1')
$reportGradleInit = $null
if ($GradleInitScript -or $ExpectedGradleInitSha256) {
    Require-Report ($GradleInitScript -and $ExpectedGradleInitSha256 -and [IO.Path]::IsPathFullyQualified($GradleInitScript)) 'An explicit absolute Gradle init script and SHA256 are required together.'
    $reportGradleInit = Report-Record $GradleInitScript
    Require-Report ($reportGradleInit.sha256 -ceq $ExpectedGradleInitSha256) 'The explicit reporting Gradle init script hash differs.'
}
$runnerInputPath = [IO.Path]::GetFullPath($Inputs)
$expectedRunnerInputHash = $ExpectedInputSha256
Require-Report ((Report-Record $runnerInputPath).sha256 -ceq $expectedRunnerInputHash) 'Expected frozen workload input manifest differs.'
$runnerInputs = Read-ReportJson $runnerInputPath
$runnerRoot = Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner'
if ($CollectionMode -ceq 'Normal' -and (![string]::IsNullOrEmpty($SourceArchive) -or ![string]::IsNullOrEmpty($ExpectedSourceArchiveSha256))) { throw 'Normal reporting has no source-archive fallback.' }
. (Join-Path $PSScriptRoot 'Collection-SourceArchive.ps1')
Initialize-CollectionSourceArchive $SourceArchive $ExpectedSourceArchiveSha256
. (Resolve-CollectionToolPath (Join-Path $runnerRoot 'Bootstrap.ps1'))
. (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $runnerInputs.repositoryRoot -ReferenceAuditReport $runnerInputs.currentR70Report.path -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
. (Resolve-CollectionToolPath (Join-Path $runnerRoot 'Checks.ps1'))
if ($CollectionMode -ceq 'Normal') { Initialize-RunnerCoverageRegistry $runnerInputs $verificationRegistry }
. (Resolve-CollectionToolPath (Join-Path $runnerRoot 'Primary.ps1'))
. (Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')
. (Join-Path $PSScriptRoot 'Collection-Parent.ps1')
Install-CollectionArchiveReaders
Assert-BootstrapFiles
$collectionRoot = [IO.Path]::GetFullPath($CollectionDirectory)
$jacocoRoot = [IO.Path]::GetFullPath($ExistingJacocoRoot)
$output = [IO.Path]::GetFullPath($OutputDirectory)
Require-Report (!(Test-Path -LiteralPath $output)) 'Preserve the previous reporter attempt.'
Require-Report (!$output.StartsWith($collectionRoot.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -and !(Same-PrimaryPath $output $collectionRoot)) 'Reporter output cannot modify the collection directory.'
$assessmentRecord = Report-Record $Assessment
$collectionAssessment = Read-ReportJson $Assessment
$toolsRecord = Report-Record $CoverageTools
$tools = Read-ReportJson $CoverageTools
Require-Report ($tools.schema -ceq 'kxs-native-coverage-tools-v1' -and $tools.intellijVersion -ceq '1.0.777' -and $tools.jacocoVersion -ceq '0.8.16' -and $tools.intellijLibraries.Count -eq 3 -and $tools.nativeChecksResources.Count -eq 2) 'Selected native reporter tool scope differs.'
$reportingBoundFiles = @($toolsRecord, $tools.nativeChecksSource, $tools.reportingPackage) + @($tools.intellijLibraries) + @($tools.jacocoLibraries) + @($tools.nativeChecksResources)
if ($null -ne $reportGradleInit) { $reportingBoundFiles += $reportGradleInit }
$reportingRoot = Join-Path $runnerInputs.repositoryRoot 'tooling/coverage-reporting'
$package = Read-ReportJson $tools.reportingPackage.path
foreach ($file in @($package.files) + @($package.dependencies)) { $path = Join-Path $reportingRoot $file.path; $record = Report-Record $path; Require-Report ($record.sha256 -ceq $file.sha256 -and $record.bytes -eq $file.bytes) 'Reporting source package changed.'; $reportingBoundFiles += $record }
$qaNames = [string[]]@($tools.nativeChecksResources | ForEach-Object resource)
[Array]::Sort($qaNames, [StringComparer]::Ordinal)
Require-Report (($qaNames -join ',') -ceq 'kxscoverageqa/NativeChecks$Operation.class,kxscoverageqa/NativeChecks.class') 'Native integrity class closure differs.'
Require-Report (@(Get-ChildItem -LiteralPath $tools.nativeChecksDirectory -Recurse -File).Count -eq 2) 'Extra native integrity class output.'
foreach ($file in $tools.nativeChecksResources) { Require-Report (Same-PrimaryPath $file.path (Join-Path $tools.nativeChecksDirectory $file.resource)) 'Native integrity resource origin differs.' }
foreach ($name in @('jacoco-arguments.json', 'jacoco-controller/launch.json', 'jacoco-controller/result.json', 'jacoco-controller/stdout.log', 'jacoco-controller/stderr.log', 'JACOCO/core.xml', 'JACOCO/vendor.xml')) { $reportingBoundFiles += Report-Record (Join-Path $jacocoRoot $name) }
foreach ($name in @('Report-Coverage.ps1', 'Report-CoverageInputs.ps1', 'Common.ps1', 'Gradle-Child.ps1', 'Read-CollectionIdentity.ps1', 'Collection-SourceArchive.ps1', 'Collection-Parent.ps1')) { $reportingBoundFiles += Report-Record (Join-Path $PSScriptRoot $name) }
Assert-ReportCollection
$jacoco = Admit-JacocoController $reportGradleInit
[void][IO.Directory]::CreateDirectory($output)
$ownershipBinding = Join-Path $output 'ownership-inputs.json'
$vendorFields = Properties $runnerInputs.identities.vendor.path
$vendorSourceKeys = @($vendorFields.Keys | Where-Object { $_.StartsWith('source.', [StringComparison]::Ordinal) })
Require-Report ($vendorSourceKeys.Count -eq 1) 'Expected one exact maintained parser source.'
& (Join-Path $reportingRoot 'Export-OwnershipInputs.ps1') -CurrentSource (Join-Path $vendorFields.sourceRoot $vendorSourceKeys[0].Substring(7)) -PatchApplication $vendorFields.patchMap -OutputPath $ownershipBinding
$reportingBoundFiles += Report-Record $ownershipBinding
$freeze = @{ schema = 'matched-native-reporting-freeze-v1'; mode = $Mode; collectionMode = $CollectionMode; sourceArchive = $script:CollectionArchiveRecord; inputs = Report-Record $runnerInputPath; assessment = $assessmentRecord; tools = $toolsRecord; bindings = $reportingBoundFiles; collectionControllerExit = $collectionAssessment.originalControllerExit; collectionControllerExitRewritten = $false; workloadReplay = $false; jacocoController = $jacoco.controller; jacocoReportsReplayed = $false }
if ($null -ne $reportGradleInit) { $freeze.externalGradleInit = $reportGradleInit }
Write-BuildJson (Join-Path $output 'preexecution.json') $freeze
if ($Mode -ceq 'Preflight') {
    Write-BuildJson (Join-Path $output 'result.json') @{ schema = 'matched-native-reporting-preflight-v1'; passed = $true; inputBindingsValid = $true; collectionFilesVerified = $collectionAssessment.files.Count; sourceModules = 2; engineLabels = 2; originalControllerExit = $collectionAssessment.originalControllerExit; newProcessesStarted = 0; reportersReplayed = $false; sourceArchive = $script:CollectionArchiveRecord }
    $scope = Get-ReportCoverageScope
    Write-Output "MATCHED_REPORTING_PREFLIGHT_IO_PASS_COLLECTION$(2 * $scope.groups)_RECEIPTS$(4 * $scope.groups)_JACOCO_REUSED_NO_NATIVE_STARTED"
    return
}
. (Join-Path $runnerRoot 'ArgumentFile.ps1')
$jdk = Split-Path -Parent (Split-Path -Parent $runnerInputs.java.path)
$env:JAVA_HOME = $jdk
$env:JAVA_TOOL_OPTIONS = '-Djdk.net.unixdomain.tmpdir=' + $runnerInputs.socketDirectory
$runtimeClasspath = @(Get-CallerRuntimePools 'legacy' | ForEach-Object path) + @($runnerInputs.productJar.path) + @($runnerInputs.runtimeJars | ForEach-Object path)
$intellijClasspath = ($runtimeClasspath + @($tools.intellijLibraries | ForEach-Object path)) -join [IO.Path]::PathSeparator
$nativeClasspath = (@($tools.nativeChecksDirectory) + $runtimeClasspath + @($tools.intellijLibraries | ForEach-Object path) + @($tools.jacocoLibraries | ForEach-Object path)) -join [IO.Path]::PathSeparator
$classifications = [Collections.Generic.List[object]]::new()
$nativeControls = [Collections.Generic.List[object]]::new()
$processes = [Collections.Generic.List[object]]::new()
foreach ($kind in @('core', 'vendor')) {
    Assert-ReportCollection
    $directory = Join-Path $output ('INTELLIJ/' + $kind)
    [void][IO.Directory]::CreateDirectory($directory)
    $xml = Join-Path $directory 'native.xml'
    $summary = Join-Path $directory 'native.properties'
    $receipts = @($verificationRegistry.groups | ForEach-Object { Join-Path $collectionRoot ('receipts/INTELLIJ/' + $kind + '-' + $_.group + '.properties') })
    $arguments = @('-Xmx256m', '-XX:ActiveProcessorCount=1', '-cp', $intellijClasspath, 'kotlinxmlsigner.verification.coverage.CoverageReportMain', $runnerInputs.identities.$kind.path, $xml, $summary) + $receipts
    $transport = Write-JdkArgumentFile $arguments (Join-Path $directory 'report.args')
    $native = Invoke-VerificationChild $runnerInputs.java.path @('@' + $transport.path) (Join-Path $directory 'java') 300
    Require-Report ($native.exited -and !$native.timedOut -and $native.warnings.Count -eq 0 -and $native.nativeExit -cin @(0, 1)) 'IntelliJ reporter process failed unexpectedly.'
    $log = Join-Path $directory 'diagnostic.log'
    [IO.File]::WriteAllText($log, $native.stdout + $native.stderr, [Text.UTF8Encoding]::new($false))
    & (Join-Path $reportingRoot 'ReporterGuard.ps1') -Engine INTELLIJ -Kind $kind -IdentityDirectory (Split-Path -Parent $runnerInputs.identities.core.path) -OwnershipInputs $ownershipBinding -XmlPath $xml -SummaryPath $summary -LogPath $log -SocketDirectory $runnerInputs.socketDirectory -NativeExit $native.nativeExit
    $classificationPath = [IO.Path]::ChangeExtension($xml, 'reporter-classification.json')
    $classifications.Add(@{ engine = 'INTELLIJ'; kind = $kind; value = Read-ReportJson $classificationPath; classification = Report-Record $classificationPath; xml = Report-Record $xml; process = Report-Record (Join-Path $directory 'java/result.json') })
    $processes.Add((Report-Record (Join-Path $directory 'java/result.json')))
    Assert-ReportCollection
}
foreach ($kind in @('core', 'vendor')) {
    $xml = Join-Path $jacocoRoot ('JACOCO/' + $kind + '.xml')
    $log = Join-Path $output ('jacoco-' + $kind + '-diagnostic.log')
    [IO.File]::WriteAllText($log, $jacoco.native.stdout + $jacoco.native.stderr, [Text.UTF8Encoding]::new($false))
    $jacocoResults = Join-Path $output 'JACOCO'
    [void][IO.Directory]::CreateDirectory($jacocoResults)
    & (Join-Path $reportingRoot 'ReporterGuard.ps1') -Engine JACOCO -Kind $kind -IdentityDirectory (Split-Path -Parent $runnerInputs.identities.core.path) -OwnershipInputs $ownershipBinding -XmlPath $xml -LogPath $log -SocketDirectory $jacoco.socket -NativeTaskSucceeded -ResultDirectory $jacocoResults
    $classificationPath = Join-Path $jacocoResults ($kind + '.reporter-classification.json')
    $classifications.Add(@{ engine = 'JACOCO'; kind = $kind; value = Read-ReportJson $classificationPath; classification = Report-Record $classificationPath; xml = Report-Record $xml; process = $jacoco.controller })
}
foreach ($engine in @('INTELLIJ', 'JACOCO')) {
    Assert-ReportCollection
    $coreXml = @($classifications | Where-Object { $_.engine -ceq $engine -and $_.kind -ceq 'core' })[0].xml.path
    $group = $verificationRegistry.groups[0].group
    $directory = Join-Path $output ('native-controls/' + $engine)
    [void][IO.Directory]::CreateDirectory($directory)
    $arguments = @('-Xmx256m', '-XX:ActiveProcessorCount=1', '-cp', $nativeClasspath, 'kxscoverageqa.NativeChecks', $engine, $runnerInputs.identities.core.path, $runnerInputs.identities.vendor.path, (Join-Path $collectionRoot "receipts/$engine/core-$group.properties"), (Join-Path $collectionRoot "receipts/$engine/vendor-$group.properties"), $coreXml, (Join-Path $directory 'work'))
    $transport = Write-JdkArgumentFile $arguments (Join-Path $directory 'native.args')
    $native = Invoke-VerificationChild $runnerInputs.java.path @('@' + $transport.path) (Join-Path $directory 'java') 300
    Require-Report $native.passed 'Native coverage integrity controls failed.'
    $value = $native.stdout | ConvertFrom-Json
    Require-Report ($value.engine -ceq $engine -and $value.completed -eq $true -and $value.allPassed -eq $true -and $value.matrix -ceq 'coverage-native-integrity-both-v1' -and $value.count -eq 16) 'Actual native control completion differs.'
    $nativeControls.Add(@{ engine = $engine; count = 16; process = Report-Record (Join-Path $directory 'java/result.json') })
    Assert-ReportCollection
}
& (Join-Path $reportingRoot 'Test-ReporterProtocol.ps1') -IdentityDirectory (Split-Path -Parent $runnerInputs.identities.core.path) -OwnershipInputs $ownershipBinding -OutputDirectory (Join-Path $output 'io/reporter17')
& (Join-Path $reportingRoot 'Test-PatchOwnership.ps1') -IdentityDirectory (Split-Path -Parent $runnerInputs.identities.core.path) -OwnershipInputs $ownershipBinding -OutputDirectory (Join-Path $output 'io/ownership16')
& (Join-Path $reportingRoot 'Test-Diagnostics.ps1') -IdentityDirectory (Split-Path -Parent $runnerInputs.identities.core.path) -OwnershipInputs $ownershipBinding -SocketDirectory $runnerInputs.socketDirectory -OutputDirectory (Join-Path $output 'io/diagnostics16')
Assert-ReportCollection
$primary = @($classifications | Where-Object engine -CEQ 'INTELLIJ')
$primaryPass = @($primary | Where-Object { !$_.value.moduleQualified }).Count -eq 0
Write-BuildJson (Join-Path $output 'result.json') @{ schema = 'matched-native-reporting-result-v1'; completed = $true; measurementValid = $true; primaryModulesPassed = $primaryPass; classifications = $classifications.ToArray(); nativeControls = $nativeControls.ToArray(); newNativeProcesses = $processes.Count + $nativeControls.Count; newWorkloads = 0; jacocoController = $jacoco.controller; jacocoReportsReplayed = $false; collectionAssessment = $assessmentRecord; originalCollectionControllerExit = $collectionAssessment.originalControllerExit; originalCollectionControllerExitRewritten = $false; reporterProtocolCases = 17; ownershipCasesPerLabel = 8; diagnosticCasesPerLabel = 8; allLibraryCapabilitiesPassed = $false; releaseQualified = $false; aggregateGate = 'SEPARATE_ALL_OWNED_MODULES_REQUIRED' }
Require-Report $primaryPass 'Primary module numeric gates failed; preserve valid measurements and comparative failures.'
Write-Output 'MATCHED_NATIVE_REPORTS_PRIMARY_CORE_PATCH_PASS_JACOCO_OUTCOMES_RETAINED_NO_WORKLOAD_REPLAY'
