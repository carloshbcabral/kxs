param(
    [Parameter(Mandatory)][string]$IdentityDirectory,
    [Parameter(Mandatory)][string]$OwnershipInputs,
    [Parameter(Mandatory)][string]$SocketDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. (Join-Path $PSScriptRoot 'Common.ps1')
Initialize-ReportingContext $IdentityDirectory $OwnershipInputs
$output = [IO.Path]::GetFullPath($OutputDirectory)
Require (!(Test-Path -LiteralPath $output)) 'Preserve the previous diagnostic controls.'
[void][IO.Directory]::CreateDirectory($output)
$cases = @(
    @{ id = 'DG001'; mutation = 'EMPTY'; accepted = $true },
    @{ id = 'DG002'; mutation = 'SELECTED_SOCKET'; accepted = $true },
    @{ id = 'DG003'; mutation = 'OTHER_SOCKET'; accepted = $false },
    @{ id = 'DG004'; mutation = 'ADDITIONAL_OPTION'; accepted = $false },
    @{ id = 'DG005'; mutation = 'WARNING'; accepted = $false },
    @{ id = 'DG006'; mutation = 'CLASS_DATA_MISMATCH'; accepted = $false },
    @{ id = 'DG007'; mutation = 'POM_WARNING'; accepted = $false },
    @{ id = 'DG008'; mutation = 'AMBIENT_JDK_OPTION'; accepted = $false }
)
Save-NewJson (Join-Path $output 'matrix.json') @{ schema = 'reporter-diagnostic-controls-v1'; cases = $cases; engines = @('INTELLIJ', 'JACOCO'); scope = 'SYNTHETIC_PROTOCOL_ONLY_NO_NATIVE_OR_PRODUCT_COVERAGE' }
$results = [Collections.Generic.List[object]]::new()
foreach ($engine in @('INTELLIJ', 'JACOCO')) {
    foreach ($case in $cases) {
        $directory = Join-Path $output ($engine + '-' + $case.id)
        [void][IO.Directory]::CreateDirectory($directory)
        $xml = Join-Path $directory 'native.xml'
        $log = Join-Path $directory 'native.log'
        $summary = Join-Path $directory 'native.properties'
        [IO.File]::WriteAllText($xml, '<report><counter type="LINE" missed="0" covered="100"/><counter type="BRANCH" missed="10" covered="90"/></report>', [Text.UTF8Encoding]::new($false))
        $fields = [ordered]@{ schema = 'coverage-summary-v1'; kind = 'core'; identitySha256 = Hash $reportingIdentities.core; xmlSha256 = Hash $xml; lineCovered = '100'; lineTotal = '100'; branchCovered = '90'; branchTotal = '100'; linePass = 'true'; branchPass = 'true'; requiredLinePercent = '95'; requiredBranchPercent = '90' }
        [IO.File]::WriteAllText($summary, (($fields.Keys | ForEach-Object { $_ + '=' + $fields[$_] }) -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
        $selected = 'Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=' + $SocketDirectory
        $text = switch ($case.mutation) {
            EMPTY { '' }
            SELECTED_SOCKET { $selected }
            OTHER_SOCKET { $selected + '/different' }
            ADDITIONAL_OPTION { $selected + ' -XX:+EnableDynamicAgentLoading' }
            WARNING { 'WARNING: synthetic rejected reporter diagnostic' }
            CLASS_DATA_MISMATCH { 'Some classes do not match with execution data.' }
            POM_WARNING { 'Maven publication synthetic POM metadata warnings' }
            AMBIENT_JDK_OPTION { 'NOTE: Picked up JDK_JAVA_OPTIONS: -Xmx256m' }
        }
        [IO.File]::WriteAllText($log, $text, [Text.UTF8Encoding]::new($false))
        $accepted = $true
        $reason = $null
        try { & (Join-Path $PSScriptRoot 'ReporterGuard.ps1') -Engine $engine -Kind core -IdentityDirectory $IdentityDirectory -OwnershipInputs $OwnershipInputs -SocketDirectory $SocketDirectory -XmlPath $xml -LogPath $log -SummaryPath $summary -NativeExit:$(if ($engine -ceq 'INTELLIJ') { 0 } else { -999 }) -NativeTaskSucceeded }
        catch { $accepted = $false; $reason = $_.Exception.Message }
        Require ($accepted -eq $case.accepted) ('Reporter diagnostic classification differs: ' + $engine + '/' + $case.id + ' ' + $reason)
        $results.Add(@{ engine = $engine; id = $case.id; accepted = $accepted; reason = $reason; passed = $true })
    }
}
Save-NewJson (Join-Path $output 'result.json') @{ schema = 'reporter-diagnostic-control-result-v1'; passed = $true; casesPerEngine = 8; count = 16; cases = $results.ToArray(); processStarts = 0; productCoverageCredit = 0 }
Write-Output 'REPORTER_DIAGNOSTIC8_CONTROLS_PER_ENGINE_IO_PASS_NO_NATIVE_COVERAGE'
