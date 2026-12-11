param(
    [Parameter(Mandatory)][string]$Collection,
    [Parameter(Mandatory)][string]$ControllerDirectory,
    [Parameter(Mandatory)][string]$Readback,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedReadbackSha256,
    [Parameter(Mandatory)][string]$CoverageTools,
    [Parameter(Mandatory)][string]$VendorIdentity,
    [Parameter(Mandatory)][string]$VendorIntellijReceipt,
    [Parameter(Mandatory)][string]$VendorJacocoReceipt,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [switch]$RequireSharedControls
)
. (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')
. (Join-Path $PSScriptRoot '../verification-runner/ArgumentFile.ps1')

if (Test-Path -LiteralPath $OutputDirectory) { throw 'Preserve earlier native controls.' }
$readbackRecord = Get-BuildRecord $Readback
if ($readbackRecord.sha256 -cne $ExpectedReadbackSha256) { throw 'Explicit evidence readback pin differs.' }
$readbackValue = Get-Content -LiteralPath $readbackRecord.path -Raw | ConvertFrom-Json -AsHashtable
$collectionRecord = Get-BuildRecord $Collection
$admitted = Get-EvidenceCollection $collectionRecord.path $ControllerDirectory
$value = $admitted.value
if ($readbackValue.schema -cne 'normal-gradle-evidence-coverage-readback-v1' -or !$readbackValue.passed -or
    $readbackValue.identity.sha256 -cne $value.identity.sha256 -or $readbackValue.identity.path -ine $value.identity.path -or
    $readbackValue.groupsPerEngine -ne $value.groupsPerEngine -or $readbackValue.casesPerEngine -ne $value.casesPerEngine) {
    throw 'Native controls require the matching successful evidence readback.'
}
$required = @($collectionRecord, $admitted.controller)
$reports = Join-Path (Split-Path -Parent $collectionRecord.path) 'reports'
$xml = [ordered]@{
    INTELLIJ = Get-BuildRecord (Join-Path $reports 'intellij/evidence.xml')
    JACOCO = Get-BuildRecord (Join-Path $reports 'jacoco/evidence.xml')
}
foreach ($pin in $required + @($xml.Values)) {
    $matches = @($readbackValue.bindings | Where-Object path -IEQ $pin.path)
    if ($matches.Count -ne 1 -or $matches[0].sha256 -cne $pin.sha256 -or $matches[0].bytes -ne $pin.bytes) {
        throw 'Native controls input is absent from the admitted evidence readback.'
    }
}

$toolRecord = Get-BuildRecord $CoverageTools
$tools = Get-Content -LiteralPath $toolRecord.path -Raw | ConvertFrom-Json -AsHashtable
if ($tools.schema -cne 'kxs-native-coverage-tools-v1' -or $tools.intellijVersion -cne '1.0.777' -or
    $tools.jacocoVersion -cne '0.8.16' -or $tools.intellijLibraries.Count -ne 3 -or $tools.nativeChecksResources.Count -ne 2) {
    throw 'Selected native coverage tool scope differs.'
}
$libraries = @($tools.intellijLibraries) + @($tools.jacocoLibraries)
foreach ($pin in $libraries + @($tools.nativeChecksSource, $tools.reportingPackage)) { Assert-EvidenceRecord $pin }
$vendor = Get-BuildRecord $VendorIdentity
$identity = Read-EvidenceProperties $vendor.path
if ($identity.kind -cne 'vendor' -or $identity.schema -cne 'coverage-identity-v1' -or
    @($identity.Keys | Where-Object { $_.StartsWith('class.', [StringComparison]::Ordinal) }).Count -ne 8) {
    throw 'Expected the maintained parser coverage identity.'
}
$vendorInputs = [ordered]@{ INTELLIJ = Get-BuildRecord $VendorIntellijReceipt; JACOCO = Get-BuildRecord $VendorJacocoReceipt }
$bindings = @($readbackRecord, $toolRecord, $vendor, $tools.nativeChecksSource, $tools.reportingPackage) +
    $required + @($xml.Values) + $libraries
foreach ($engine in $vendorInputs.Keys) {
    $pin = $vendorInputs[$engine]
    $fields = Read-EvidenceProperties $pin.path
    if ($fields.schema -cne 'coverage-receipt-v1' -or $fields.identity -cne $vendor.sha256 -or
        $fields.engine.ToUpperInvariant() -cne $engine -or $fields.nativeExit -cne '0') {
        throw 'Native control parser receipt identity or outcome differs.'
    }
    $bindings += $pin
    foreach ($key in 'data', 'log') {
        $payload = Get-BuildRecord $fields[$key]
        if ($payload.sha256 -cne $fields[$key + 'Sha256']) { throw 'Native control parser receipt payload changed.' }
        $bindings += $payload
    }
}
if ($RequireSharedControls) {
    $task = '(?m)^> Task :evidence-verification:coverageIntegrityCheck\r?$'
    $receipt = Get-BuildRecord (Join-Path $reports 'intellij/integrity-inputs.properties')
    $log = Get-BuildRecord (Join-Path $reports 'intellij/integrity-controls.log')
    $fields = Read-EvidenceProperties $receipt.path
    if ([regex]::Matches($admitted.native.stdout, $task).Count -ne 1 -or
        $fields.schema -cne 'evidence-integrity-inputs-v1' -or $fields.nativeExit -cne '0' -or
        $fields.controlCount -cne '16' -or $fields.logSha256 -cne $log.sha256 -or
        $fields.evidenceIdentitySha256 -cne $value.identity.sha256 -or $fields.vendorIdentitySha256 -cne $vendor.sha256 -or
        $fields.vendorReceiptSha256 -cne $vendorInputs.INTELLIJ.sha256) {
        throw 'Expected the shared evidence controls from this native Gradle controller.'
    }
    $bindings += @($receipt, $log)
}
$output = [IO.Path]::GetFullPath($OutputDirectory)
[void][IO.Directory]::CreateDirectory($output)
$original = [IO.File]::ReadAllText($tools.nativeChecksSource.path)
$old = 'changed(identity, "kind", "evidence")'
$replacement = 'changed(identity, "kind", "core")'
if ($original.Split($old, [StringSplitOptions]::None).Count -ne 2 -or $original.Contains($replacement, [StringComparison]::Ordinal)) {
    throw 'Native integrity module adaptation is no longer unique.'
}
$source = Join-Path $output 'NativeChecks.java'
[IO.File]::WriteAllText($source, $original.Replace($old, $replacement), [Text.UTF8Encoding]::new($false))
$classes = Join-Path $output 'classes'
[void][IO.Directory]::CreateDirectory($classes)
$classpath = (@($classes) + @($admitted.manifest.runtimeClasspath) + @($libraries.path)) -join [IO.Path]::PathSeparator
$compileArguments = @('-J-Xmx256m', '-Xlint:all', '-Werror', '--release', '27', '-cp', $classpath, '-d', $classes, $source)
$compile = Invoke-VerificationChild "$env:JAVA_HOME/bin/javac.exe" $compileArguments "$output/compile" 180
if (!$compile.passed) { throw 'Native integrity tool compilation failed or warned.' }
$compiled = @(Get-ChildItem -LiteralPath $classes -File -Recurse)
if ($compiled.Count -ne 2 -or @($compiled | Where-Object Name -CNotIn @('NativeChecks.class', 'NativeChecks$Operation.class')).Count) {
    throw 'Native integrity tool class closure differs.'
}
$cases = foreach ($engine in @('INTELLIJ', 'JACOCO')) {
    $directory = "$output/$engine"
    [void][IO.Directory]::CreateDirectory($directory)
    $first = $value[$engine.ToLowerInvariant()][0].receipt
    Assert-EvidenceRecord $first
    $args = @('-Xmx256m', '-XX:ActiveProcessorCount=1', '-cp', $classpath, 'kxscoverageqa.NativeChecks',
        $engine, $value.identity.path, $vendor.path, $first.path, $vendorInputs[$engine].path, $xml[$engine].path, "$directory/work")
    $transport = Write-JdkArgumentFile $args "$directory/native.args"
    $native = Invoke-VerificationChild "$env:JAVA_HOME/bin/java.exe" @('@' + $transport.path) "$directory/java" 300
    if (!$native.passed) { throw "Native evidence integrity controls failed for $engine." }
    $result = $native.stdout | ConvertFrom-Json -AsHashtable
    if (!$result.completed -or !$result.allPassed -or $result.engine -cne $engine -or
        $result.matrix -cne 'coverage-native-integrity-both-v1' -or $result.count -ne 16) {
        throw 'Native integrity matrix or case count differs.'
    }
    @{ engine = $engine; count = $result.count; process = Get-BuildRecord "$directory/java/result.json"; arguments = $transport }
}
foreach ($pin in $bindings) { Assert-EvidenceRecord $pin }
Write-BuildJson "$output/result.json" @{
    schema = 'normal-gradle-evidence-native-controls-v1'; passed = $true; readback = $readbackRecord
    controls = @($cases); bindings = $bindings; source = Get-BuildRecord $source; compile = Get-BuildRecord "$output/compile/result.json"
    nativeWorkloadsReplayed = 0; sharedGradleControlsVerified = [bool]$RequireSharedControls
}
Write-Output 'NORMAL_EVIDENCE_NATIVE_CONTROLS_PASS_BOTH_ENGINES'
