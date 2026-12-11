param(
    [Parameter(Mandatory)][ValidateSet('INTELLIJ', 'JACOCO')][string]$Engine,
    [Parameter(Mandatory)][ValidateSet('core', 'vendor')][string]$Kind,
    [Parameter(Mandatory)][string]$IdentityDirectory,
    [Parameter(Mandatory)][string]$OwnershipInputs,
    [Parameter(Mandatory)][string]$XmlPath,
    [Parameter(Mandatory)][string]$LogPath,
    [string]$SummaryPath,
    [string]$SocketDirectory,
    [int]$NativeExit = -999,
    [switch]$NativeTaskSucceeded,
    [string]$ResultDirectory
)
. (Join-Path $PSScriptRoot 'Common.ps1')
$resultBase = $XmlPath
if ($ResultDirectory) {
    Require ([IO.Path]::IsPathFullyQualified($ResultDirectory) -and (Test-Path -LiteralPath $ResultDirectory -PathType Container)) 'An existing absolute reporter result directory is required.'
    $resultBase = Join-Path $ResultDirectory ([IO.Path]::GetFileName($XmlPath))
}
$classificationPath = [IO.Path]::ChangeExtension($resultBase, 'reporter-classification.json')
Require (!(Test-Path -LiteralPath $classificationPath)) 'Preserve the existing reporter classification.'
try {
    Initialize-ReportingContext $IdentityDirectory $OwnershipInputs
    Require (Test-Path -LiteralPath $XmlPath -PathType Leaf) 'Native XML absent.'
    $counters = NativeSummary $XmlPath $Kind $Engine
    Save-NewJson ([IO.Path]::ChangeExtension($resultBase, 'summary.json')) $counters
    $pass = $counters.linePass -and $counters.branchPass
    $diagnostics = Get-ReporterDiagnostics $LogPath $SocketDirectory
    if ($Engine -ceq 'INTELLIJ') {
        $fields = Properties $SummaryPath
        Require ($fields.Count -eq 12 -and $fields.schema -ceq 'coverage-summary-v1' -and $fields.kind -ceq $Kind) 'Native summary schema/scope differs.'
        Require ($fields.identitySha256 -ceq (Hash $reportingIdentities[$Kind]) -and $fields.xmlSha256 -ceq (Hash $XmlPath)) 'Native summary identity/XML binding differs.'
        foreach ($name in @('lineCovered', 'lineTotal', 'branchCovered', 'branchTotal')) { Require ($fields[$name] -cmatch '^(0|[1-9][0-9]*)$' -and [bigint]$fields[$name] -eq [bigint]$counters.$name) 'Native summary/XML counters differ.' }
        Require ($fields.requiredLinePercent -ceq '95' -and $fields.requiredBranchPercent -ceq '90' -and $fields.linePass -ceq $counters.linePass.ToString().ToLowerInvariant() -and $fields.branchPass -ceq $counters.branchPass.ToString().ToLowerInvariant()) 'Native summary threshold or gate differs.'
        $lines = $diagnostics.lines
        if ($NativeExit -eq 0) {
            Require ($pass -and $lines.Count -eq 0 -and !$diagnostics.blocking -and !$diagnostics.unexpectedSocketOption) 'IntelliJ native0 requires gates PASS and no unexpected diagnostic.'
        } elseif ($NativeExit -eq 1) {
            Require (!$pass) 'IntelliJ native1 with gates PASS is not an expected coverage miss.'
            $message = 'Exception in thread "main" java.lang.IllegalStateException: Coverage failed: lines ' + $counters.lineCovered + '/' + $counters.lineTotal + ', branches ' + $counters.branchCovered + '/' + $counters.branchTotal + '; require95%/90%.'
            Require (!$diagnostics.blocking -and !$diagnostics.unexpectedSocketOption -and $lines.Count -eq 3 -and $lines[0] -ceq $message -and $lines[1] -cmatch '^\s*at kotlinxmlsigner\.verification\.coverage\.CoverageReportMain\.report\(CoverageReportMain\.kt:[1-9][0-9]*\)$' -and $lines[2] -cmatch '^\s*at kotlinxmlsigner\.verification\.coverage\.CoverageReportMain\.main\(CoverageReportMain\.kt:[1-9][0-9]*\)$') 'IntelliJ native1 diagnostic is not exactly the expected coverage failure.'
        } else { throw 'Unexpected IntelliJ reporter native exit.' }
        $nativeValue = $NativeExit
        $status = if ($pass) { 'VALID_NATIVE0_GATES_PASS' } else { 'VALID_EXPECTED_NATIVE1_GATES_FAIL' }
    } else {
        Require ($NativeTaskSucceeded -and $NativeExit -eq -999) 'JaCoCo requires actual native task success; no threshold exit is invented.'
        Require (!$diagnostics.blocking -and !$diagnostics.unexpectedSocketOption) 'JaCoCo reporter emitted a blocking diagnostic or unselected socket option.'
        $nativeValue = $null
        $status = if ($pass) { 'VALID_NATIVE_TASK_GATES_PASS' } else { 'VALID_NATIVE_TASK_GATES_FAIL' }
    }
    Save-NewJson $classificationPath ([ordered]@{ schema = 'native-reporter-classification-v1'; integrationAccepted = $true; measurementValid = $true; engine = $Engine; kind = $Kind; status = $status; nativeExit = $nativeValue; thresholdPass = $pass; moduleQualified = $pass; identitySha256 = Hash $reportingIdentities[$Kind]; xmlSha256 = Hash $XmlPath; counterNormalization = $false; lineCovered = $counters.lineCovered; lineTotal = $counters.lineTotal; branchCovered = $counters.branchCovered; branchTotal = $counters.branchTotal })
} catch {
    Save-NewJson $classificationPath ([ordered]@{ schema = 'native-reporter-classification-v1'; integrationAccepted = $false; measurementValid = $false; engine = $Engine; kind = $Kind; nativeExit = if ($Engine -ceq 'INTELLIJ') { $NativeExit } else { $null }; status = 'REJECTED_REPORTER_INTEGRATION'; reason = $_.Exception.Message })
    throw
}
