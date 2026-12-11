$aggregateBindings = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
function Bind-AggregateRecord($Record) {
    $resolved = Resolve-CollectionBoundRecord $Record
    $actual = Report-Record $resolved
    if ($actual.bytes -ne $Record.bytes -or $actual.sha256 -cne $Record.sha256) { throw ('Aggregate input changed: ' + $Record.path) }
    $key = [IO.Path]::GetFullPath($Record.path) + '|' + $Record.sha256
    if (!$aggregateBindings.ContainsKey($key)) { $aggregateBindings.Add($key, $Record) }
}
function Assert-AggregateRows($Rows) {
    if ($Rows.Count -ne 6) { throw 'AGGREGATE_MODULE_SET_INVALID' }
    $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($row in $Rows) {
        if ($row.engine -cnotin @('INTELLIJ', 'JACOCO') -or $row.kind -cnotin @('core', 'vendor', 'evidence') -or !$keys.Add($row.engine + '/' + $row.kind)) { throw 'AGGREGATE_MODULE_SET_INVALID' }
    }
}
function Assert-AggregateCounters($Claim, $Actual) {
    foreach ($name in @('lineCovered', 'lineTotal', 'branchCovered', 'branchTotal')) {
        if ([string]$Claim.$name -cnotmatch '^(0|[1-9][0-9]*)$' -or [bigint]$Claim.$name -ne [bigint]$Actual.$name) { throw 'AGGREGATE_XML_COUNTER_MISMATCH' }
    }
    foreach ($prefix in @('line', 'branch')) {
        if ([bigint]$Actual.($prefix + 'Total') -le 0 -or [bigint]$Actual.($prefix + 'Covered') -gt [bigint]$Actual.($prefix + 'Total')) { throw 'AGGREGATE_COUNTER_RANGE_INVALID' }
    }
    $pass = ([bigint]$Actual.lineCovered * 100 -ge [bigint]$Actual.lineTotal * 95) -and ([bigint]$Actual.branchCovered * 100 -ge [bigint]$Actual.branchTotal * 90)
    if ($Claim.moduleQualified -isnot [bool] -or $Claim.moduleQualified -ne $pass -or $Claim.thresholdPass -isnot [bool] -or $Claim.thresholdPass -ne $pass) { throw 'AGGREGATE_MODULE_GATE_MISMATCH' }
}
function Read-AggregateNative($Record, [int[]]$AllowedExits) {
    Bind-AggregateRecord $Record
    $directory = Split-Path -Parent $Record.path
    $launchPath = Join-Path $directory 'launch.json'
    $launchRecord = Get-BuildRecord $launchPath
    Bind-AggregateRecord $launchRecord
    $launch = Get-Content -LiteralPath $launchPath -Raw | ConvertFrom-Json
    Bind-AggregateRecord $launch.executable
    $native = Get-Content -LiteralPath $Record.path -Raw | ConvertFrom-Json
    if ($native.exited -ne $true -or $native.timedOut -ne $false -or $native.nativeExit -notin $AllowedExits -or $native.warnings.Count -ne 0 -or $native.pid -le 0 -or $native.pid -ne $launch.pid -or ($native.nativeExit -eq 0 -and $native.passed -ne $true)) { throw 'Aggregate native process outcome differs.' }
    foreach ($stream in @('stdout', 'stderr')) {
        $path = Join-Path $directory ($stream + '.log')
        Bind-AggregateRecord (Report-Record $path)
        if ([IO.File]::ReadAllText($path) -cne $native.$stream) { throw 'Aggregate native process log differs.' }
    }
    if (@(Get-EnabledToolWarnings ($native.stdout + "`n" + $native.stderr)).Count -ne 0) { throw 'Aggregate native process has blocking warnings.' }
    return @{ native = $native; launch = $launch; directory = $directory }
}
function Assert-AggregateReporterArguments($NativeProcess, [string[]]$ExpectedArguments) {
    $launchArguments = $NativeProcess.launch.arguments
    if ($launchArguments.Count -ne 1 -or !$launchArguments[0].StartsWith('@', [StringComparison]::Ordinal)) { throw 'Reporter argument-file transport differs.' }
    $argfile = $launchArguments[0].Substring(1)
    $encoded = @($ExpectedArguments | ForEach-Object { '"' + $_.Replace('\', '\\').Replace('"', '\"') + '"' })
    if ([IO.File]::ReadAllText($argfile) -cne (($encoded -join "`n") + "`n")) { throw 'Actual reporter arguments differ from admitted identity, XML and trace inputs.' }
    Bind-AggregateRecord (Get-BuildRecord $argfile)
}
function Admit-AggregateClassification($Row, $Identity, $Counters, $NativeProcess, [string]$SummaryPath) {
    foreach ($record in @($Row.classification, $Row.xml, $Row.process, $Identity)) { Bind-AggregateRecord $record }
    $stored = Get-Content -LiteralPath $Row.classification.path -Raw | ConvertFrom-Json
    if (@($stored.PSObject.Properties).Count -ne @($Row.value.PSObject.Properties).Count) { throw 'Copied classification field membership differs.' }
    foreach ($property in $stored.PSObject.Properties) { if ($Row.value.($property.Name) -cne $property.Value) { throw 'Copied classification differs from the actual classification file.' } }
    if ($stored.schema -cne 'native-reporter-classification-v1' -or $stored.engine -cne $Row.engine -or $stored.kind -cne $Row.kind -or $stored.integrationAccepted -ne $true -or $stored.measurementValid -ne $true -or $stored.counterNormalization -ne $false -or $stored.identitySha256 -cne $Identity.sha256 -or $stored.xmlSha256 -cne $Row.xml.sha256) { throw 'Native classification scope/identity/XML binding differs.' }
    Assert-AggregateCounters $stored $Counters
    $pass = $stored.moduleQualified
    if ($Row.engine -ceq 'INTELLIJ') {
        if ($stored.nativeExit -ne $NativeProcess.native.nativeExit -or $stored.status -cne $(if ($pass) { 'VALID_NATIVE0_GATES_PASS' } else { 'VALID_EXPECTED_NATIVE1_GATES_FAIL' })) { throw 'IntelliJ native classification outcome differs.' }
        $summaryRecord = Get-BuildRecord $SummaryPath
        Bind-AggregateRecord $summaryRecord
        $fields = Properties $SummaryPath
        if ($fields.Count -ne 12 -or $fields.schema -cne 'coverage-summary-v1' -or $fields.kind -cne $Row.kind -or $fields.identitySha256 -cne $Identity.sha256 -or $fields.xmlSha256 -cne $Row.xml.sha256 -or $fields.requiredLinePercent -cne '95' -or $fields.requiredBranchPercent -cne '90' -or $fields.linePass -cne $Counters.linePass.ToString().ToLowerInvariant() -or $fields.branchPass -cne $Counters.branchPass.ToString().ToLowerInvariant()) { throw 'Actual native properties binding/gates differ.' }
        foreach ($name in @('lineCovered', 'lineTotal', 'branchCovered', 'branchTotal')) { if ($fields[$name] -cne [string]$Counters.$name) { throw 'Actual native properties/XML counters differ.' } }
    } elseif ($null -ne $stored.nativeExit -or $NativeProcess.native.nativeExit -ne 0 -or $stored.status -cne $(if ($pass) { 'VALID_NATIVE_TASK_GATES_PASS' } else { 'VALID_NATIVE_TASK_GATES_FAIL' })) { throw 'JaCoCo actual task success or preserved numeric outcome differs.' }
    return @{ engine = $Row.engine; kind = $Row.kind; classification = $Row.classification; identity = $Identity; xml = $Row.xml; process = $Row.process; counters = $Counters; moduleQualified = $pass; reportedNativeExit = $stored.nativeExit; actualProcessExit = $NativeProcess.native.nativeExit; status = $stored.status }
}
function Read-AggregateIntegrityControls($Rows, [bool]$WithSharedControl) {
    $expectedCount = if ($WithSharedControl) { 3 } else { 2 }
    if ($Rows.Count -ne $expectedCount) { throw 'Aggregate integrity control population differs.' }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($row in $Rows) {
        $shared = $null -ne $row.PSObject.Properties['matrix'] -and $row.matrix -ceq 'coverage-integrity-v2'
        $key = if ($shared) { 'SHARED' } else { $row.engine }
        if (!$seen.Add($key) -or $row.count -ne 16 -or (!$shared -and $row.engine -cnotin @('INTELLIJ', 'JACOCO')) -or ($shared -and (!$WithSharedControl -or $row.engine -cne 'INTELLIJ'))) { throw 'Aggregate integrity control scope differs.' }
        $process = Read-AggregateNative $row.process @(0)
        $actual = $process.native.stdout | ConvertFrom-Json
        if (!$actual.completed -or !$actual.allPassed) { throw 'Actual native integrity controls did not complete successfully.' }
        if ($shared) {
            if ($actual.matrix -cne 'coverage-integrity-v2' -or $actual.total -ne 16 -or $actual.expectedNativeDiagnostics -ne 1) { throw 'Actual shared native integrity matrix differs.' }
        } elseif ($actual.matrix -cne 'coverage-native-integrity-both-v1' -or $actual.count -ne 16 -or $actual.engine -cne $row.engine) { throw 'Actual engine native integrity matrix differs.' }
    }
}
function Assert-AggregateXmlOwnership([string]$XmlPath, $IdentityFields) {
    $file = Get-Item -LiteralPath $XmlPath
    if ($file.Length -le 0 -or $file.Length -gt 64000000) { throw 'Aggregate native XML bounds differ.' }
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Ignore
    $settings.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create($file.FullName, $settings)
    $document = [Xml.XmlDocument]::new()
    $document.XmlResolver = $null
    try { $document.Load($reader) } finally { $reader.Dispose() }
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($class in $document.SelectNodes('/report/package/class')) {
        $name = $class.GetAttribute('name')
        if ([string]::IsNullOrEmpty($name) -or !$names.Add($name) -or !$IdentityFields.Contains('class.' + $name + '.class')) { throw 'Aggregate native XML has a duplicate or foreign class.' }
    }
    if ($names.Count -eq 0) { throw 'Aggregate native XML has no owned executable class.' }
}
