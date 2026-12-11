param(
    [Parameter(Mandatory)][string[]]$CellResults,
    [Parameter(Mandatory)][string[]]$ClosureResults,
    [string[]]$NativeControllerReceipts=@(),
    [string[]]$ClosureControllerReceipts=@(),
    [string[]]$SharedControlResults=@(),
    [Parameter(Mandatory)][string]$DestinationDirectory,
    [string]$PreparedInputs = "$PSScriptRoot/../build/consumer-inputs.json"
)
. "$PSScriptRoot/Common.ps1"
$root = [IO.Path]::GetFullPath('..',$PSScriptRoot)
$build = Split-Path -Parent ([IO.Path]::GetFullPath($PreparedInputs))
$out = Assert-NewOutput $DestinationDirectory $build
$prepared = Get-Content -LiteralPath $PreparedInputs -Raw | ConvertFrom-Json -AsHashtable
if ($prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Detached') {
    if ($NativeControllerReceipts.Count -ne 4 -or $ClosureControllerReceipts.Count -ne 2 -or $SharedControlResults.Count -ne 4) { throw 'DD_FOUR_PARENT_AND_SHARED_RECEIPTS_REQUIRED' }
    & "$PSScriptRoot/Read-DetachedFourCells.ps1" @PSBoundParameters
    return
}
$isEnveloping = $prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Enveloping'
$expected = @('api30-debug','api30-r8','api37-debug','api37-r8')
if ($CellResults.Count -ne 4) { throw 'Exactly four actual cell results are required.' }
$apks = @{}; $rows = @(); $owners = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($path in $CellResults) {
    $path = [IO.Path]::GetFullPath($path)
    $result = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable -DateKind String
    if (!$result.passed -or !$result.actualAndroidExecution -or !$result.ownerBeforeAndAfter -or $result.cell -cnotin $expected) { throw 'Missing actual qualified cell.' }
    if (@($rows | Where-Object cell -CEQ $result.cell).Count -ne 0) { throw 'Duplicate cell.' }
    $directory = Split-Path -Parent $path
    $bindings = Get-Content "$directory/input-bindings.json" -Raw | ConvertFrom-Json -AsHashtable -DateKind String
    if ($bindings.prepared.sha256 -cne (Get-Sha256 $PreparedInputs)) { throw 'Cells must share current prepared sources/data/product binding.' }
    [void]$owners.Add($bindings.owner.sha256)
    $variant = if ($result.cell.EndsWith('debug')) { 'debug' } else { 'release' }
    if ($apks.ContainsKey($variant) -and $apks[$variant] -cne $bindings.apk.sha256) { throw 'Both APIs must run the same two APK bytes.' }
    $apks[$variant] = $bindings.apk.sha256
    $null = & "$PSScriptRoot/Validate-Report.ps1" -PreparedInputs $PreparedInputs -ReportPath "$directory/readback/reports.json" -Cell $result.cell -ExpectedApkSha256 $bindings.apk.sha256
    if (!$result.transportControls.allRejected -or $result.transportControls.negativeCount -ne 12) { throw 'All twelve transport controls are required per cell.' }
    $terminals = @(Get-ChildItem -LiteralPath $directory -Recurse -File -Filter terminal.json)
    if ($terminals.Count -ne 10) { throw 'Expected ten bounded native ADB operations per cell.' }
    foreach ($terminal in $terminals) { $native = Get-Content $terminal.FullName -Raw | ConvertFrom-Json -AsHashtable -DateKind String; if (!$native.passed -or $native.nativeExit -ne 0 -or $native.timedOut) { throw 'A cell native receipt failed.' }; $null = Assert-Record $native.stdout $directory; $null = Assert-Record $native.stderr $directory }
    $rows += if ($isEnveloping) { @{ cell=$result.cell; result=(Get-FileRecord $path); publicFiles=40; enveloping=92; keystoreCase='EE092'; transportNegatives=12 } } else { @{ cell = $result.cell; result = (Get-FileRecord $path); publicFiles = 240; engine = 167; codec = 165; keystore = 24; transportNegatives = 12 } }
}
if ($ClosureResults.Count -ne 2 -or $owners.Count -ne 2) { throw 'Two owned emulator contexts and closures are required.' }
$closures = @(foreach ($path in $ClosureResults) {
    $closed = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable -DateKind String
    if (!$closed.completed -or !$closed.verifiedOwnedIdentity -or $closed.processesRemaining -ne 0 -or $closed.globalAdbShutdownUsed -or $closed.unrelatedProcessesStopped -or !$owners.Remove($closed.owner.sha256)) { throw 'Missing or duplicate owned emulator closure.' }
    Get-FileRecord $path
})
if ($owners.Count -ne 0) { throw 'A cell owner lacks its actual closure.' }
$summary = @{ closures = $closures; schema = 'kxs-android-four-cells-v1'; passed = $true; cells = $rows; apks = $apks; uniqueLogicalRowsPerCell = 356; generatedPublicFiles = 960; actualAndroidExecution = $true; independentFullXmlVerification = 'REQUIRES_SEPARATE_HOST_ORACLE_OVER_THESE_BYTES'; trust = 'NOT_ASSESSED'; physicalArmHardwareBiometric = 'NOT_QUALIFIED'; releaseQualified = $false }
if ($isEnveloping) { $summary.profile='Enveloping'; $summary.uniqueLogicalRowsPerCell=92; $summary.generatedPublicFiles=160 }
Write-NewJson "$out/result.json" $summary
$summary | ConvertTo-Json -Depth 20
