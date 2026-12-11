# Read-only replay of owned emulator shutdown; never kills or contacts a process.
. "$PSScriptRoot/Append-TransportFunctions.ps1"
function Read-AppendClosure([string]$Path,[string]$Controller,$Context) {
    $path=ASdkContained $Path (Join-Path $Context.build 'execution') 'APPEND_CLOSURE_PATH';$directory=Split-Path -Parent $path;$closed=Read-AppendArtJson $path
    ASdkRequire ((ASdkTrue $closed.completed) -and (ASdkTrue $closed.verifiedOwnedIdentity) -and (ASdkInteger $closed.processesRemaining) -and $closed.processesRemaining -eq 0 -and (ASdkFalse $closed.globalAdbShutdownUsed) -and (ASdkFalse $closed.unrelatedProcessesStopped)) 'APPEND_CLOSURE_RESULT'
    ASdkCheck $closed.owner;$owner=Read-AppendArtJson $closed.owner.path
    $arguments=@('-NoLogo','-NoProfile','-File',(Join-Path $Context.toolRoot 'Close-Emulator.ps1'),'-OwnerFile',$closed.owner.path,'-DestinationDirectory',$directory,'-QualificationRoot',$Context.build)
    $parent=Read-AppendSdkParentController $Controller $arguments
    ASdkRequire ([Linq.Enumerable]::SequenceEqual[byte]((Bytes-AppendJson $closed),(Bytes-AppendJson (Convert-AppendReportJson $parent.stdout)))) 'APPEND_CLOSURE_PARENT_STREAMS'
    $avd=Read-AppendAdbTerminal (Join-Path $directory 'avd') $owner.adb @('-s',$owner.serial,'emu','avd','name')
    $kill=Read-AppendAdbTerminal (Join-Path $directory 'shutdown') $owner.adb @('-s',$owner.serial,'emu','kill')
    ASdkRequire ($avd.parentPid -eq $parent.pid -and $kill.parentPid -eq $parent.pid -and ($avd.stdout -split '\n')[0].TrimEnd([char]13) -ceq $owner.avd) 'APPEND_CLOSURE_OWNER'
    $inventories=@(Get-ChildItem -LiteralPath $directory -Directory | Where-Object { $_.Name -cmatch '^final-inventory(?:-[0-9]+)?$' } | Sort-Object {if($_.Name -ceq 'final-inventory'){1}else{[int]$_.Name.Substring('final-inventory-'.Length)}})
    ASdkRequire ($inventories.Count -ge 1 -and $inventories.Count -le ([int][Math]::Ceiling(30000.0/500.0)+1)) 'APPEND_CLOSURE_INVENTORY'
    $records=@($avd.record,$kill.record);$last=$null
    for($index=0;$index -lt $inventories.Count;$index++){
        $expected=if($index -eq 0){'final-inventory'}else{'final-inventory-'+($index+1)}
        ASdkRequire ($inventories[$index].Name -ceq $expected) 'APPEND_CLOSURE_INVENTORY'
        $last=Read-AppendAdbTerminal $inventories[$index].FullName $owner.adb @('devices')
        ASdkRequire ($last.parentPid -eq $parent.pid) 'APPEND_CLOSURE_OWNER';$records+=$last.record
        $present=$last.stdout -cmatch ('(?m)^'+[regex]::Escape($owner.serial)+'\s')
        ASdkRequire ($present -eq ($index -lt $inventories.Count-1)) 'APPEND_CLOSURE_SERIAL'
    }
    ASdkRequire (@(Get-ChildItem -LiteralPath $directory -Recurse -File -Filter terminal.json).Count -eq $records.Count) 'APPEND_CLOSURE_INVENTORY'
    @{passed=$true;result=(ASdkRecord $path);controller=(ASdkRecord $Controller);owner=$closed.owner;nativeRecords=$records;parentRecords=$parent.records;source='ACTUAL_OWNED_SHUTDOWN_AVD_IDENTITY_KILL_AND_BOUNDED_FINAL_INVENTORIES';globalAdbShutdownUsed=$false;unrelatedProcessesStopped=$false}
}
