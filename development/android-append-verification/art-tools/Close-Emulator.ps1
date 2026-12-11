param([Parameter(Mandatory)][string]$OwnerFile,[Parameter(Mandatory)][string]$DestinationDirectory,[string]$QualificationRoot)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/Owner.ps1"
$root = [IO.Path]::GetFullPath('..',$PSScriptRoot)
$build = if ([string]::IsNullOrEmpty($QualificationRoot)) { "$root/build" } else { [IO.Path]::GetFullPath($QualificationRoot) }
if (![string]::IsNullOrEmpty($QualificationRoot) -and (![IO.Path]::IsPathFullyQualified($QualificationRoot) -or !(Test-Path -LiteralPath "$build/consumer-inputs.json"))) { throw 'An explicit prepared qualification root is required.' }
$out = Assert-NewOutput $DestinationDirectory "$build/execution"
$owner = Get-Content -LiteralPath $OwnerFile -Raw | ConvertFrom-Json -AsHashtable -DateKind String
$child = Assert-EmulatorOwner $owner
[void][IO.Directory]::CreateDirectory($out)
$avd = (& "$PSScriptRoot/Invoke-OwnedProcess.ps1" -QualificationRoot $QualificationRoot -Executable $owner.adb -Arguments @('-s',$owner.serial,'emu','avd','name') -WorkingDirectory $root -DestinationDirectory "$out/avd" | Out-String) | ConvertFrom-Json -AsHashtable -DateKind String
if ((([IO.File]::ReadAllText($avd.stdout.path) -split '\r?\n')[0]).TrimEnd([char]13) -cne $owner.avd) { throw 'Actual serial/AVD identity changed; refusing shutdown.' }
$null = & "$PSScriptRoot/Invoke-OwnedProcess.ps1" -QualificationRoot $QualificationRoot -Executable $owner.adb -Arguments @('-s',$owner.serial,'emu','kill') -WorkingDirectory $root -DestinationDirectory "$out/shutdown"
$deadline = [DateTime]::UtcNow.AddSeconds(30)
do {
    $remaining = @(Get-Process -Id $owner.launcherPid,$child.Id -ErrorAction SilentlyContinue)
    if ($remaining.Count -gt 0) { Start-Sleep -Milliseconds 500 }
} until ($remaining.Count -eq 0 -or [DateTime]::UtcNow -ge $deadline)
if ($remaining.Count -gt 0) { throw 'Owned emulator processes did not exit.' }
$inventoryDeadline = [DateTime]::UtcNow.AddSeconds(30)
$inventoryIndex = 0
do {
    $inventoryIndex++
    $inventoryName = if ($inventoryIndex -eq 1) { 'final-inventory' } else { "final-inventory-$inventoryIndex" }
    $inventoryTimeoutSeconds = [int][Math]::Max(1, [Math]::Min(5, [Math]::Ceiling(($inventoryDeadline - [DateTime]::UtcNow).TotalSeconds)))
    $inventory = (& "$PSScriptRoot/Invoke-OwnedProcess.ps1" -QualificationRoot $QualificationRoot -Executable $owner.adb -Arguments @('devices') -WorkingDirectory $root -DestinationDirectory "$out/$inventoryName" -TimeoutSeconds $inventoryTimeoutSeconds | Out-String) | ConvertFrom-Json -AsHashtable -DateKind String
    $serialPresent = [IO.File]::ReadAllText($inventory.stdout.path) -cmatch ('(?m)^'+[regex]::Escape($owner.serial)+'\s')
    if ($serialPresent -and [DateTime]::UtcNow -lt $inventoryDeadline) { Start-Sleep -Milliseconds 500 }
} until (!$serialPresent -or [DateTime]::UtcNow -ge $inventoryDeadline)
if ($serialPresent) { throw 'Owned emulator serial remains after shutdown settling deadline.' }
Write-NewJson "$out/result.json" @{ completed = $true; owner = (Get-FileRecord $OwnerFile); verifiedOwnedIdentity = $true; processesRemaining = 0; globalAdbShutdownUsed = $false; unrelatedProcessesStopped = $false }
Get-Content "$out/result.json" -Raw
