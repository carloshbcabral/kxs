param(
    [Parameter(Mandatory)][ValidateSet(30,37)][int]$Api,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_.-]+$')][string]$Avd,
    [Parameter(Mandatory)][string]$AvdHome,
    [Parameter(Mandatory)][ValidateRange(5554,5682)][int]$Port,
    [Parameter(Mandatory)][string]$DestinationDirectory,
    [ValidateRange(1024,4096)][int]$MemoryMiB = 1536,
    [switch]$ReadOnly,
    [string]$QualificationRoot
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/Owner.ps1"
if (!$IsWindows -or !$env:ANDROID_HOME) { throw 'Windows PowerShell 7 and explicit ANDROID_HOME are required.' }
if ($Port % 2 -ne 0) { throw 'Use an explicit even emulator console port.' }
$root = [IO.Path]::GetFullPath('..',$PSScriptRoot)
$build = if ([string]::IsNullOrEmpty($QualificationRoot)) { "$root/build" } else { [IO.Path]::GetFullPath($QualificationRoot) }
if (![string]::IsNullOrEmpty($QualificationRoot) -and (![IO.Path]::IsPathFullyQualified($QualificationRoot) -or !(Test-Path -LiteralPath "$build/consumer-inputs.json"))) { throw 'An explicit prepared qualification root is required.' }
$out = Assert-NewOutput $DestinationDirectory "$build/execution"
$sdk = [IO.Path]::GetFullPath($env:ANDROID_HOME); $avdRoot = [IO.Path]::GetFullPath($AvdHome)
$adb = "$sdk/platform-tools/adb.exe"; $emulator = "$sdk/emulator/emulator.exe"
if (!(Test-Path -LiteralPath "$avdRoot/$Avd.ini")) { throw 'The explicitly selected pre-existing AVD is missing. No images are created or downloaded.' }
[void][IO.Directory]::CreateDirectory($out)
$inventory = (& "$PSScriptRoot/Invoke-OwnedProcess.ps1" -QualificationRoot $QualificationRoot -Executable $adb -Arguments @('devices') -WorkingDirectory $root -DestinationDirectory "$out/inventory" | Out-String) | ConvertFrom-Json -AsHashtable -DateKind String
if ([IO.File]::ReadAllText($inventory.stdout.path) -cmatch '(?m)^emulator-[0-9]+\s') { throw 'Run one emulator at a time; an emulator is already connected.' }
$arguments = @('-avd',$Avd,'-port',[string]$Port,'-no-window','-no-audio','-no-boot-anim','-no-snapshot','-gpu','swiftshader_indirect','-memory',[string]$MemoryMiB,'-cores','2')
if ($ReadOnly) { $arguments += '-read-only' }
$process = Start-Process -FilePath $emulator -ArgumentList $arguments -PassThru -WindowStyle Hidden -Environment @{ ANDROID_AVD_HOME = $avdRoot; ANDROID_HOME = $sdk } -RedirectStandardOutput "$out/emulator.stdout.log" -RedirectStandardError "$out/emulator.stderr.log"
$owner = @{
    api = $Api; serial = "emulator-$Port"; port = $Port; avd = $Avd; avdHome = $avdRoot; adb = $adb
    launcherPid = $process.Id; launcherStart = $process.StartTime.ToUniversalTime().ToString('o')
    arguments = $arguments; readOnly = [bool]$ReadOnly
    toolFiles = @((Get-FileRecord $adb),(Get-FileRecord $emulator))
}
Write-NewJson "$out/launcher-owner.json" $owner
$deadline = [DateTime]::UtcNow.AddMinutes(4); $index = 0; $booted = $false
while (!$booted -and [DateTime]::UtcNow -lt $deadline) {
    $index++
    try {
        $receipt = (& "$PSScriptRoot/Invoke-OwnedProcess.ps1" -QualificationRoot $QualificationRoot -Executable $adb -Arguments @('-s',$owner.serial,'shell','getprop','sys.boot_completed') -WorkingDirectory $root -DestinationDirectory "$out/boot-$index" | Out-String) | ConvertFrom-Json -AsHashtable -DateKind String
        $booted = [IO.File]::ReadAllText($receipt.stdout.path).Trim() -ceq '1'
    } catch { if ($process.HasExited) { throw 'Owned emulator exited before boot; preserve its launcher owner/logs.' } }
    if (!$booted) { Start-Sleep -Milliseconds 1000 }
}
if (!$booted) { throw 'Owned emulator did not boot; launcher-owner.json permits explicit owned cleanup.' }
$child = Assert-EmulatorOwner $owner
$owner.qemuPid = $child.Id; $owner.qemuStart = $child.StartTime.ToUniversalTime().ToString('o')
foreach ($check in @(@('api',@('-s',$owner.serial,'shell','getprop','ro.build.version.sdk'),[string]$Api),@('abi',@('-s',$owner.serial,'shell','getprop','ro.product.cpu.abi'),'x86_64'),@('avd',@('-s',$owner.serial,'emu','avd','name'),$Avd))) {
    $receipt = (& "$PSScriptRoot/Invoke-OwnedProcess.ps1" -QualificationRoot $QualificationRoot -Executable $adb -Arguments $check[1] -WorkingDirectory $root -DestinationDirectory "$out/check-$($check[0])" | Out-String) | ConvertFrom-Json -AsHashtable -DateKind String
    $first = (([IO.File]::ReadAllText($receipt.stdout.path) -split '\r?\n')[0]).TrimEnd([char]13)
    if ($first -cne $check[2]) { throw 'Actual AVD/API/ABI differs from the selected cell.' }
}
Write-NewJson "$out/owner.json" $owner
@{ ownerFile = "$out/owner.json"; api = $Api; serial = $owner.serial; owned = $true } | ConvertTo-Json
