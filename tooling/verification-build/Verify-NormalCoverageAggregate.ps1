param(
    [Parameter(Mandatory)][string]$CoreReadback,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCoreReadbackSha256,
    [Parameter(Mandatory)][string]$EvidenceReadback,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedEvidenceReadbackSha256,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$EvidenceControls,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedEvidenceControlsSha256
)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')
. (Join-Path $PSScriptRoot 'Aggregate-NativeReadback.ps1')
. (Join-Path $PSScriptRoot 'Report-CoverageInputs.ps1')

if (Test-Path -LiteralPath $OutputDirectory) { throw 'Preserve the previous normal aggregate.' }
$coreRecord = Get-BuildRecord $CoreReadback
$evidenceRecord = Get-BuildRecord $EvidenceReadback
if ($coreRecord.sha256 -cne $ExpectedCoreReadbackSha256 -or $evidenceRecord.sha256 -cne $ExpectedEvidenceReadbackSha256) {
    throw 'Explicit coverage readback pin differs.'
}
$core = Get-Content -LiteralPath $coreRecord.path -Raw | ConvertFrom-Json
$evidence = Get-Content -LiteralPath $evidenceRecord.path -Raw | ConvertFrom-Json
if ($core.schema -cne 'normal-core-coverage-readback-v1' -or $core.passed -ne $true -or
    $core.collectionMode -cne 'Normal' -or $core.coreControllerExit -ne 0 -or
    $evidence.schema -cne 'normal-gradle-evidence-coverage-readback-v1' -or $evidence.passed -ne $true) {
    throw 'Successful normal coverage readbacks are required.'
}
$records = @($coreRecord, $evidenceRecord, (Get-BuildRecord $PSCommandPath)) + @($core.bindings) + @($evidence.bindings)
$controlsRecord = $null
if ($EvidenceControls -or $ExpectedEvidenceControlsSha256) {
    if (!$EvidenceControls -or !$ExpectedEvidenceControlsSha256) { throw 'Both evidence control inputs are required.' }
    $controlsRecord = Get-BuildRecord $EvidenceControls
    $controls = Get-Content -LiteralPath $controlsRecord.path -Raw | ConvertFrom-Json -AsHashtable
    if ($controlsRecord.sha256 -cne $ExpectedEvidenceControlsSha256 -or
        $controls.schema -cne 'normal-gradle-evidence-native-controls-v1' -or !$controls.passed -or
        $controls['sharedGradleControlsVerified'] -ne $true -or $controls.readback.sha256 -cne $evidenceRecord.sha256 -or
        $controls.readback.path -ine $evidenceRecord.path -or $controls.nativeWorkloadsReplayed -ne 0 -or
        ($controls.controls.engine -join ',') -cne 'INTELLIJ,JACOCO' -or
        @($controls.controls | Where-Object count -NE 16).Count -ne 0) { throw 'Expected both engine controls and shared native evidence controls.' }
    $records += @($controlsRecord, $controls.source, $controls.compile) + @($controls.bindings) + @($controls.controls.process)
}
$bindings = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($record in $records) {
    $path = [IO.Path]::GetFullPath($record.path)
    if ($bindings.TryAdd($path, $record)) {
        $actual = Report-Record $path
        if ($actual.sha256 -cne $record.sha256 -or $actual.bytes -ne $record.bytes) {
            throw 'A bound coverage input changed.'
        }
    } elseif ($bindings[$path].sha256 -cne $record.sha256 -or $bindings[$path].bytes -ne $record.bytes) {
        throw 'Normal coverage readbacks bind different bytes at one path.'
    }
}

$rows = @($core.modules) + @(
    @{ engine = 'INTELLIJ'; kind = 'evidence'; identity = $evidence.identity; counters = $evidence.primary; moduleQualified = $evidence.primary.moduleQualified },
    @{ engine = 'JACOCO'; kind = 'evidence'; identity = $evidence.identity; counters = $evidence.comparative; moduleQualified = ($evidence.comparative.linePass -and $evidence.comparative.branchPass) }
)
Assert-AggregateRows $rows
$classes = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$sources = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($kind in @('core', 'vendor', 'evidence')) {
    $pair = @($rows | Where-Object kind -CEQ $kind)
    $identity = $pair[0].identity
    if ($pair[1].identity.path -ine $identity.path -or $pair[1].identity.sha256 -cne $identity.sha256 -or
        !$bindings.ContainsKey($identity.path) -or $bindings[$identity.path].sha256 -cne $identity.sha256) {
        throw 'Coverage engines disagree about owned module identity.'
    }
    $fields = Read-EvidenceProperties $identity.path
    if ($fields.schema -cne 'coverage-identity-v1' -or $fields.kind -cne $kind) { throw 'Unexpected aggregate module identity.' }
    foreach ($scope in @(@{ prefix = 'class.'; seen = $classes }, @{ prefix = 'source.'; seen = $sources })) {
        $keys = @($fields.Keys | Where-Object { $_.StartsWith($scope.prefix, [StringComparison]::Ordinal) })
        if ($keys.Count -eq 0) { throw 'Aggregate ownership is empty.' }
        foreach ($key in $keys) {
            if (!$scope.seen.Add($key.Substring($scope.prefix.Length))) { throw 'Aggregate module ownership overlaps.' }
        }
    }
}
$results = foreach ($engine in @('INTELLIJ', 'JACOCO')) {
    $modules = @($rows | Where-Object engine -CEQ $engine)
    $totals = [ordered]@{ lineCovered = 0L; lineTotal = 0L; branchCovered = 0L; branchTotal = 0L }
    foreach ($row in $modules) {
        $counters = $row.counters
        $claim = [pscustomobject]@{
            lineCovered = $counters.lineCovered; lineTotal = $counters.lineTotal
            branchCovered = $counters.branchCovered; branchTotal = $counters.branchTotal
            moduleQualified = $row.moduleQualified; thresholdPass = $row.moduleQualified
        }
        Assert-AggregateCounters $claim $counters
        foreach ($key in @($totals.Keys)) { $totals[$key] = [bigint]$totals[$key] + [bigint]$counters.$key }
    }
    $linePass = $totals.lineCovered * 100 -ge $totals.lineTotal * 95
    $branchPass = $totals.branchCovered * 100 -ge $totals.branchTotal * 90
    $allModulesPass = @($modules | Where-Object moduleQualified -NE $true).Count -eq 0
    @{
        engine = $engine
        lineCovered = [string]$totals.lineCovered; lineTotal = [string]$totals.lineTotal
        branchCovered = [string]$totals.branchCovered; branchTotal = [string]$totals.branchTotal
        linePass = $linePass; branchPass = $branchPass; allModulesPass = $allModulesPass
        passed = ($linePass -and $branchPass -and $allModulesPass)
    }
}
$primary = @($results | Where-Object engine -CEQ 'INTELLIJ')[0]
Write-BuildJson (Join-Path $OutputDirectory 'result.json') @{
    schema = 'normal-three-module-coverage-aggregate-v1'
    primaryPassed = $primary.passed
    requiredLinePercent = 95
    requiredBranchPercent = 90
    distinctOwnedClasses = $classes.Count
    distinctOwnedSources = $sources.Count
    engines = $results
    coreReadback = $coreRecord
    evidenceReadback = $evidenceRecord
    evidenceControls = $controlsRecord
    nativeWorkloadsReplayed = 0
    androidExecuted = $false
    releaseQualified = $false
}
if (!$primary.passed) { throw 'Normal IntelliJ module or aggregate coverage below95%/90%.' }
Write-Output 'NORMAL_THREE_MODULE_COVERAGE_AGGREGATE_PASSED'
