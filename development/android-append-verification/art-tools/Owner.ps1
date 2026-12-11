# Windows process identity checks; this helper never starts or terminates a process.
function Assert-EmulatorOwner($Owner) {
    if (!$IsWindows) { throw 'This ownership controller currently requires Windows and PowerShell 7.' }
    $launcher = Get-Process -Id $Owner.launcherPid
    if ($launcher.StartTime.ToUniversalTime().Ticks -ne ([DateTimeOffset]::Parse([string]$Owner.launcherStart)).UtcTicks) { throw 'Launcher PID was reused.' }
    $children = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($Owner.launcherPid)" | Where-Object { $_.Name -cmatch '^qemu-system-x86_64(?:-headless)?[.]exe$' -and $_.CommandLine.Contains($Owner.avd) -and $_.CommandLine.Contains([string]$Owner.port) })
    if ($children.Count -ne 1) { throw 'Owned QEMU child is absent or ambiguous.' }
    $child = Get-Process -Id $children[0].ProcessId
    if ($Owner.ContainsKey('qemuPid') -and ($child.Id -ne $Owner.qemuPid -or $child.StartTime.ToUniversalTime().Ticks -ne ([DateTimeOffset]::Parse([string]$Owner.qemuStart)).UtcTicks)) { throw 'QEMU process identity changed.' }
    foreach ($file in $Owner.toolFiles) { $null = Assert-Record $file ([IO.Path]::GetDirectoryName($file.path)) }
    $child
}
