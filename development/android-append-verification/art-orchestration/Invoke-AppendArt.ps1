#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Configuration,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedConfigurationSha256,
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,31}$')][string]$RunId='002',
    [switch]$Execute
)
. "$PSScriptRoot/AppendArt-Common.ps1"
$config=Read-AppendArtConfig $Configuration $ExpectedConfigurationSha256
$plan=Get-AppendArtPlan $config $RunId
$targets=@($plan.stageDirectory,$plan.adbDirectory,$plan.adbParentDirectory)+@(foreach($family in $plan.families){$family.ownerDirectory;$family.shellDirectory;$family.closeDirectory;$family.closeParentDirectory;foreach($cell in $family.cells){$cell.directory;$cell.parentDirectory}})
foreach($path in $targets){Require-AppendArt (!(Test-Path -LiteralPath $path)) ('APPEND_ART_PRESERVE_EXISTING '+$path)}
if(!$Execute){$plan|ConvertTo-Json -Depth 25;return}
Assert-AppendArtNoJvm
[void][IO.Directory]::CreateDirectory($plan.stageDirectory)
Save-AppendArt (Join-Path $plan.stageDirectory 'plan.json') $plan
$env:JAVA_HOME=$config.environment.javaHome;$env:ANDROID_HOME=$config.environment.androidHome;$env:ANDROID_SDK_ROOT=$env:ANDROID_HOME;$env:GRADLE_USER_HOME=$config.environment.gradleUserHome;$env:JAVA_TOOL_OPTIONS='-Djdk.net.unixdomain.tmpdir='+$config.environment.socketDirectory
. $config.common.path
$script:VerificationProject=$config.qualificationRoot
function Parent-AppendArt([string]$Script,[string[]]$ChildArguments,[string]$Directory,[int]$Deadline=900){
    $native=Invoke-VerificationChild $config.pwsh.path (@('-NoLogo','-NoProfile','-File',(Join-Path $config.toolRoot $Script))+$ChildArguments) $Directory $Deadline
    Require-AppendArt ($native.passed -is [bool] -and $native.passed) ('APPEND_ART_ACTUAL_PARENT_FAILED '+$Directory)
    Join-Path $Directory 'result.json'
}
function Shell-AppendArt($Family){
    [void][IO.Directory]::CreateDirectory($Family.shellDirectory)
    $launchPlan=@{schema='append-shell-plan-v1';configuration=(Record-AppendArt $Configuration);runId=$RunId;api=$Family.api}
    $launchPlanFile=Join-Path $Family.shellDirectory 'plan.json';Save-AppendArt $launchPlanFile $launchPlan
    $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$config.pwsh.path;$info.UseShellExecute=$true;$info.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden;$info.CreateNoWindow=$false;$info.RedirectStandardInput=$false;$info.RedirectStandardOutput=$false;$info.RedirectStandardError=$false;$info.WorkingDirectory=$config.qualificationRoot
    foreach($argument in @('-NoLogo','-NoProfile','-File',(Join-Path $PSScriptRoot 'AppendArt-ShellChild.ps1'),'-PlanFile',$launchPlanFile)){$info.ArgumentList.Add($argument)}
    $process=[Diagnostics.Process]::new();$process.StartInfo=$info;$started=$false;$ownedPid=0;$ticks=0L
    try{
        $started=$process.Start();Require-AppendArt $started 'APPEND_ART_SHELL_START'
        $ownedPid=$process.Id;$ticks=$process.StartTime.ToUniversalTime().Ticks
        Save-AppendArt (Join-Path $Family.shellDirectory 'launch.json') @{schema='append-shell-process-launch-v1';pid=$ownedPid;startTicks=$ticks;executable=$config.pwsh;arguments=@($info.ArgumentList);useShellExecute=$true;windowStyle='Hidden';redirectedStreams=$false;observedUtc=[DateTimeOffset]::UtcNow.ToString('o')}
        $clock=[Diagnostics.Stopwatch]::StartNew();$exited=$false
        while(!($exited=$process.WaitForExit(1000))){if($clock.Elapsed.TotalSeconds -ge 600){break}}
        $exit=if($exited){$process.ExitCode}else{$null};$childFile=Join-Path $Family.shellDirectory 'child-result.json'
        $returned=$exited -and $exit -eq 0 -and (Test-Path -LiteralPath $childFile) -and (Test-Path -LiteralPath $Family.ownerFile)
        if($returned){$value=Get-Content -LiteralPath $childFile -Raw|ConvertFrom-Json -AsHashtable -DateKind String;Require-AppendArt ($value.pid -eq $ownedPid -and $value.startTicks -eq $ticks -and $value.publicLaunchReturned -is [bool] -and $value.publicLaunchReturned) 'APPEND_ART_SHELL_CHILD_IDENTITY'}
        Save-AppendArt (Join-Path $Family.shellDirectory 'shell-terminal.json') @{schema='append-shell-process-terminal-v1';pid=$ownedPid;startTicks=$ticks;exited=$exited;timedOut=!$exited;nativeExit=$exit;publicLaunchReturned=$returned;observedUtc=[DateTimeOffset]::UtcNow.ToString('o');noEofWait=$true;commonReceiptSynthesized=$false;processTerminality='SEPARATE_FINALLY_QUIESCENCE_RECEIPT'}
        Require-AppendArt $returned 'APPEND_ART_ACTUAL_SHELL_LAUNCH_FAILED'
    }finally{
        $quiescence=@{schema='append-shell-quiescence-v1';started=$started;terminal=!$started;pid=$ownedPid;startTicks=$ticks;terminationRequested=$false;unrelatedProcessesStopped=$false}
        try{if($started){$quiescence=Complete-AppendArtShell $process $ownedPid $ticks}}
        catch{$quiescence.error=$_.Exception.Message;throw}
        finally{try{Save-AppendArt (Join-Path $Family.shellDirectory 'shell-quiescence.json') $quiescence}finally{$process.Dispose()}}
    }
}
$cells=[Collections.Generic.List[string]]::new();$parents=[Collections.Generic.List[string]]::new();$closures=[Collections.Generic.List[string]]::new();$closeParents=[Collections.Generic.List[string]]::new()
try{
    $adbParent=Parent-AppendArt 'Run-AdbStartServer.ps1' @('-Inputs',$config.adbPreparation.path,'-ExpectedInputsSha256',$config.adbPreparation.sha256,'-DestinationDirectory',$plan.adbDirectory) $plan.adbParentDirectory 90
    . (Join-Path $config.toolRoot 'Read-AdbStartServer.ps1')
    $adbInput=Get-Content -Raw $config.adbPreparation.path|ConvertFrom-Json -AsHashtable -DateKind String
    $adbResult=Read-AdbStartServer $plan.adbDirectory $adbInput
    $adbNative=Get-Content -Raw $adbResult.native.path|ConvertFrom-Json -AsHashtable -DateKind String
    $adbCommon=Get-Content -Raw $adbParent|ConvertFrom-Json -AsHashtable -DateKind String
    Require-AppendArt ($adbNative.parentPid -eq $adbCommon.pid) 'APPEND_ADB_START_ACTUAL_PARENT'
    Save-AppendArt (Join-Path $plan.stageDirectory 'adb-start-server.json') @{readback=$adbResult;nativeParent=Record-AppendArt $adbParent;serverProcessOwnershipClaimed=$false;androidCellCredit=0}
    foreach($family in $plan.families){
        try{
            $null=Read-AppendArtConfig $Configuration $ExpectedConfigurationSha256
            Assert-AppendArtNoJvm
            Shell-AppendArt $family
            foreach($cell in $family.cells){
                $null=Read-AppendArtConfig $Configuration $ExpectedConfigurationSha256
                Assert-AppendArtNoJvm
                $parent=Parent-AppendArt 'Run-Cell.ps1' @('-Cell',$cell.cell,'-PackagingReadback',$config.packaging.path,'-SdkAssessment',$config.sdk.path,'-OwnerFile',$family.ownerFile,'-DestinationDirectory',$cell.directory,'-PreparedInputs',$config.prepared.path) $cell.parentDirectory 900
                $cellFile=Join-Path $cell.directory 'result.json'
                $admitted=(& (Join-Path $config.toolRoot 'Read-AppendCell.ps1') -PreparedInputs $config.prepared.path -CellResult $cellFile -NativeControllerReceipt $parent|Out-String)|ConvertFrom-Json -AsHashtable -DateKind String
                Require-AppendArt ($admitted.passed -is [bool] -and $admitted.passed -and $admitted.transportNegatives -eq 14) 'APPEND_ART_CELL_ADMISSION'
                Save-AppendArt (Join-Path $cell.directory 'current-lineage-assessment.json') $admitted
                $cells.Add($cellFile);$parents.Add($parent)
            }
        }finally{
            if(Test-Path -LiteralPath $family.shellDirectory){
                $quiescence=Get-Content -LiteralPath (Join-Path $family.shellDirectory 'shell-quiescence.json') -Raw|ConvertFrom-Json -AsHashtable -DateKind String
                Require-AppendArt ($quiescence.schema -ceq 'append-shell-quiescence-v1' -and $quiescence.terminal -is [bool] -and $quiescence.terminal) 'APPEND_ART_SHELL_TERMINAL_BEFORE_OWNER_CLEANUP'
            }
            $owner=if(Test-Path -LiteralPath $family.ownerFile){$family.ownerFile}else{Join-Path $family.ownerDirectory 'launcher-owner.json'}
            if(Test-Path -LiteralPath $owner){$parent=Parent-AppendArt 'Close-Emulator.ps1' @('-OwnerFile',$owner,'-DestinationDirectory',$family.closeDirectory,'-QualificationRoot',$config.qualificationRoot) $family.closeParentDirectory 180;$closures.Add((Join-Path $family.closeDirectory 'result.json'));$closeParents.Add($parent)}
            else{Require-AppendArt (@(Get-Process|Where-Object {$_.ProcessName -ceq 'emulator' -or $_.ProcessName.StartsWith('qemu-system',[StringComparison]::OrdinalIgnoreCase)}).Count -eq 0) 'APPEND_ART_MISSING_OWNER_CLEANUP_UNPROVEN'}
        }
    }
    $null=Read-AppendArtConfig $Configuration $ExpectedConfigurationSha256
    & (Join-Path $config.toolRoot 'Read-AppendFourCells.ps1') -PreparedInputs $config.prepared.path -CellResults $cells.ToArray() -NativeControllerReceipts $parents.ToArray() -ClosureResults $closures.ToArray() -ClosureControllerReceipts $closeParents.ToArray() -DestinationDirectory (Join-Path $plan.stageDirectory 'four-cells')
    Save-AppendArt (Join-Path $plan.stageDirectory 'result.json') @{schema='append-art-stage-result-v1';completed=$true;configuration=(Record-AppendArt $Configuration);cells=$cells.ToArray();nativeParents=$parents.ToArray();closures=$closures.ToArray();closureParents=$closeParents.ToArray();baselineFourCellsEligible=$true;transportNegativesPerCell=14;common24='SEPARATE_PENDING_GATE';independentPortableAndOpaqueOracles='PENDING_SEPARATE_EXECUTION';completeIncrementQualification=$false;releaseQualified=$false}
}catch{
    Save-AppendArt (Join-Path $plan.stageDirectory 'failure.json') @{schema='append-art-stage-failure-v1';error=$_.Exception.Message;position=$_.InvocationInfo.PositionMessage;completedCells=$cells.ToArray();actualClosures=$closures.ToArray();observedUtc=[DateTimeOffset]::UtcNow.ToString('o');matrixPassed=$false;originalNativeOutcomesRewritten=$false}
    throw
}
