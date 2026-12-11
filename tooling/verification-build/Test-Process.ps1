param([Parameter(Mandatory)][string]$OutputDirectory)
. "$PSScriptRoot/Common.ps1"
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Preserve the previous process controls.' }
[void][IO.Directory]::CreateDirectory($output)
$executable = (Get-Process -Id $PID).Path
$cases = @(
    @{ id = 'positive'; source = "Write-Output 'CONTROL_OK'; exit 0"; expectedExit = 0; expectedPass = $true; expectedWarnings = 0 },
    @{ id = 'native-failure'; source = 'exit 7'; expectedExit = 7; expectedPass = $false; expectedWarnings = 0 },
    @{ id = 'warning'; source = "Write-Output 'WARNING: synthetic process warning'; exit 0"; expectedExit = 0; expectedPass = $false; expectedWarnings = 1 }
)
$results = @(foreach ($case in $cases) {
    $source = "$output/$($case.id).ps1"
    [IO.File]::WriteAllText($source, $case.source + "`n")
    $native = Invoke-VerificationChild $executable @('-NoLogo', '-NoProfile', '-File', $source) "$output/$($case.id)" 15
    if ($native.nativeExit -ne $case.expectedExit -or $native.passed -ne $case.expectedPass -or $native.warnings.Count -ne $case.expectedWarnings -or !$native.exited -or $native.timedOut) { throw "Unexpected process control: $($case.id)" }
    @{ id = $case.id; passed = $true; observedNativeExit = $native.nativeExit; observedWarnings = $native.warnings.Count; receipt = Get-BuildRecord "$output/$($case.id)/result.json" }
})
$sleepSource = "$output/receipt-failure-child.ps1"
[IO.File]::WriteAllText($sleepSource, "Start-Sleep -Seconds 10`n")
$cleanup = & {
    $script:VerificationProbePid = 0
    function Write-BuildJson([string]$Path, $Value) {
        if ([IO.Path]::GetFileName($Path) -cne 'launch.json') { throw 'Unexpected fault-injection point.' }
        $script:VerificationProbePid = [int]$Value.pid
        throw 'SYNTHETIC_LAUNCH_RECEIPT_FAILURE'
    }
    $rejected = $false
    try { $null = Invoke-VerificationChild $executable @('-NoLogo', '-NoProfile', '-File', $sleepSource) "$output/receipt-failure" 15 }
    catch { if (!$_.Exception.Message.Contains('SYNTHETIC_LAUNCH_RECEIPT_FAILURE', [StringComparison]::Ordinal)) { throw }; $rejected = $true }
    $active = @(Get-Process -Id $script:VerificationProbePid -ErrorAction SilentlyContinue)
    if (!$rejected -or $script:VerificationProbePid -le 0 -or $active.Count -ne 0) { throw 'Owned child survived the injected launch-receipt failure.' }
    @{ id = 'receipt-failure-owned-child-closed'; passed = $true; ownedPid = $script:VerificationProbePid; childStillRunning = $false; faultInjected = $true }
}
$results += $cleanup
Write-BuildJson "$output/result.json" @{ schema = 'verification-child-process-controls-v1'; passed = $true; cases = $results; jvmExecuted = $false; productBehaviorCredit = $false }
@{ passed = $true; controls = 4; result = "$output/result.json" } | ConvertTo-Json
