# Read-only replay of owned emulator shutdown; never kills or contacts a process.
. "$PSScriptRoot/MultiReference-TransportFunctions.ps1"
function Read-MrClosure([string]$Path,[string]$Controller,$Context) {
    $path=Assert-MrContained $Path (Join-Path $Context.build 'execution') 'DD_CLOSURE_PATH';$directory=Split-Path -Parent $path;$closed=Read-DdJson $path
    Assert-Dd ((Test-DdTrue $closed.completed) -and (Test-DdTrue $closed.verifiedOwnedIdentity) -and (Test-DdInteger $closed.processesRemaining) -and $closed.processesRemaining -eq 0 -and (Test-DdFalse $closed.globalAdbShutdownUsed) -and (Test-DdFalse $closed.unrelatedProcessesStopped)) 'DD_CLOSURE_RESULT'
    Assert-MultiReferenceBoundFile $closed.owner;$owner=Read-DdJson $closed.owner.path
    $arguments=@('-NoLogo','-NoProfile','-File',(Join-Path $Context.toolRoot 'Close-Emulator.ps1'),'-OwnerFile',$closed.owner.path,'-DestinationDirectory',$directory,'-QualificationRoot',$Context.build)
    $parent=Read-MrParentController $Controller $arguments
    Assert-Dd ([Linq.Enumerable]::SequenceEqual[byte]((ConvertTo-MrJsonBytes $closed),(ConvertTo-MrJsonBytes (ConvertFrom-DdJson $parent.stdout)))) 'DD_CLOSURE_PARENT_STREAMS'
    $avd=Read-MrAdbTerminal (Join-Path $directory 'avd') $owner.adb @('-s',$owner.serial,'emu','avd','name')
    $kill=Read-MrAdbTerminal (Join-Path $directory 'shutdown') $owner.adb @('-s',$owner.serial,'emu','kill')
    Assert-Dd ($avd.parentPid -eq $parent.pid -and $kill.parentPid -eq $parent.pid -and ($avd.stdout -split '\n')[0].TrimEnd([char]13) -ceq $owner.avd) 'DD_CLOSURE_OWNER'
    $inventories=@(Get-ChildItem -LiteralPath $directory -Directory | Where-Object { $_.Name -cmatch '^final-inventory(?:-[0-9]+)?$' } | Sort-Object {if($_.Name -ceq 'final-inventory'){1}else{[int]$_.Name.Substring('final-inventory-'.Length)}})
    Assert-Dd ($inventories.Count -ge 1 -and $inventories.Count -le ([int][Math]::Ceiling(30000.0/500.0)+1)) 'DD_CLOSURE_INVENTORY'
    $records=@($avd.record,$kill.record);$last=$null
    for($index=0;$index -lt $inventories.Count;$index++){
        $expected=if($index -eq 0){'final-inventory'}else{'final-inventory-'+($index+1)}
        Assert-Dd ($inventories[$index].Name -ceq $expected) 'DD_CLOSURE_INVENTORY'
        $last=Read-MrAdbTerminal $inventories[$index].FullName $owner.adb @('devices')
        Assert-Dd ($last.parentPid -eq $parent.pid) 'DD_CLOSURE_OWNER';$records+=$last.record
        $present=$last.stdout -cmatch ('(?m)^'+[regex]::Escape($owner.serial)+'\s')
        Assert-Dd ($present -eq ($index -lt $inventories.Count-1)) 'DD_CLOSURE_SERIAL'
    }
    Assert-Dd (@(Get-ChildItem -LiteralPath $directory -Recurse -File -Filter terminal.json).Count -eq $records.Count) 'DD_CLOSURE_INVENTORY'
    @{passed=$true;result=(Get-FileRecord $path);controller=(Get-FileRecord $Controller);owner=$closed.owner;nativeRecords=$records;parentRecords=$parent.records;source='ACTUAL_OWNED_SHUTDOWN_AVD_IDENTITY_KILL_AND_BOUNDED_FINAL_INVENTORIES';globalAdbShutdownUsed=$false;unrelatedProcessesStopped=$false}
}
