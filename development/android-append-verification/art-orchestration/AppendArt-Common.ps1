#requires -Version 7.6
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$WarningPreference='Stop'
$script:AppendArtModule=[IO.Path]::GetFullPath('..',$PSScriptRoot)
function Require-AppendArt([bool]$Condition,[string]$Code){if(!$Condition){throw $Code}}
function Complete-AppendArtShell([Diagnostics.Process]$Process,[int]$OwnedPid,[long]$StartTicks){
    Require-AppendArt ($OwnedPid -gt 0 -and $StartTicks -gt 0 -and $Process.Id -eq $OwnedPid -and $Process.StartTime.ToUniversalTime().Ticks -eq $StartTicks) 'APPEND_ART_SHELL_QUIESCENCE_IDENTITY'
    $terminationRequested=!$Process.HasExited
    if($terminationRequested){$Process.Kill();Require-AppendArt ($Process.WaitForExit(30000)) 'APPEND_ART_SHELL_QUIESCENCE_DEADLINE'}
    Require-AppendArt ($Process.HasExited) 'APPEND_ART_SHELL_NOT_TERMINAL'
    @{schema='append-shell-quiescence-v1';started=$true;terminal=$true;pid=$OwnedPid;startTicks=$StartTicks;terminationRequested=$terminationRequested;nativeExit=$Process.ExitCode;descendantsTerminated=$false;unrelatedProcessesStopped=$false;observedUtc=[DateTimeOffset]::UtcNow.ToString('o')}
}
function Record-AppendArt([string]$Path){$f=Get-Item -LiteralPath $Path;Require-AppendArt ($f -is [IO.FileInfo]) 'APPEND_ART_REGULAR_FILE';$ancestor=$f;while($null -ne $ancestor){Require-AppendArt (($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'APPEND_ART_REPARSE';$ancestor=if($ancestor -is [IO.FileInfo]){$ancestor.Directory}else{$ancestor.Parent}};@{path=$f.FullName;bytes=$f.Length;sha256=(Get-FileHash $f.FullName).Hash.ToLowerInvariant()}}
function Save-AppendArt([string]$Path,$Value){[IO.Directory]::CreateDirectory((Split-Path -Parent $Path))|Out-Null;$s=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$s.Write([Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 50)+"`n"))}finally{$s.Dispose()}}
function Assert-AppendArtRecord($Record){$a=Record-AppendArt $Record.path;Require-AppendArt ($a.bytes -eq $Record.bytes -and $a.sha256 -ceq $Record.sha256) 'APPEND_ART_BOUND_BYTES'}
function Get-AppendArtPlan($Config,[string]$RunId){
    Require-AppendArt ($RunId -cmatch '^[a-z0-9][a-z0-9-]{0,31}$' -and [IO.Path]::IsPathFullyQualified($Config.qualificationRoot)) 'APPEND_ART_ROOT_AND_RUN_ID'
    $prefix='full-'+$RunId
    $families=@(foreach($avd in $Config.avds){$api=$avd.api;$tag=$prefix+'-api'+$api;$owner=Join-Path $Config.qualificationRoot ('execution/'+$tag+'-owner');@{api=$api;avd=$avd;tag=$tag;ownerDirectory=$owner;ownerFile=Join-Path $owner 'owner.json';shellDirectory=Join-Path $Config.qualificationRoot ('native-parents/'+$tag+'-owner-shell');closeDirectory=Join-Path $Config.qualificationRoot ('execution/'+$tag+'-close');closeParentDirectory=Join-Path $Config.qualificationRoot ('native-parents/'+$tag+'-close');cells=@(foreach($variant in @('debug','r8')){$cell='api'+$api+'-'+$variant;@{cell=$cell;directory=Join-Path $Config.qualificationRoot ('execution/'+$prefix+'-'+$cell);parentDirectory=Join-Path $Config.qualificationRoot ('native-parents/'+$prefix+'-'+$cell)}})}})
    Require-AppendArt ($families.Count -eq 2 -and ($families.api-join ',') -ceq '30,37') 'APPEND_ART_FAMILIES'
    @{schema='append-art-plan-v1';runId=$RunId;stageDirectory=Join-Path $Config.qualificationRoot ('orchestration/'+$prefix);adbDirectory=Join-Path $Config.qualificationRoot ('execution/'+$prefix+'-adb-start-server');adbParentDirectory=Join-Path $Config.qualificationRoot ('native-parents/'+$prefix+'-adb-start-server');families=$families;logicalCells=@($families.cells.cell);expectedClosures=2;nativeExecution='NOT_EXECUTED';commonControls='SEPARATE_PENDING_GATE';releaseQualified=$false}
}
function Read-AppendArtConfig([string]$Path,[string]$ExpectedSha256){
    Require-AppendArt ((Record-AppendArt $Path).sha256 -ceq $ExpectedSha256) 'APPEND_ART_CONFIG_PIN'
    $config=Get-Content -Raw $Path|ConvertFrom-Json -AsHashtable -DateKind String
    Require-AppendArt ($config.schema -ceq 'append-art-frozen-context-v1' -and $config.profile -ceq 'Append' -and [IO.Path]::GetFullPath($config.toolRoot) -ieq [IO.Path]::GetFullPath('../art-tools',$PSScriptRoot)) 'APPEND_ART_CONFIG_SCHEMA'
    $null=Get-AppendArtPlan $config 'admission'
    foreach($r in @($config.adbPreparation,$config.prepared,$config.preparation,$config.packaging,$config.sdk,$config.primary,$config.context,$config.pwsh,$config.common)+@($config.toolFiles)+@($config.wrapperFiles)+@($config.avdFiles)+@($config.externalSources)+@($config.sdkExecutables)){Assert-AppendArtRecord $r}
    Require-AppendArt ($config.wrapperFiles.Count -eq 4 -and (($config.wrapperFiles.path|ForEach-Object {[IO.Path]::GetFileName($_)}|Sort-Object -CaseSensitive)-join ',') -ceq 'AppendArt-Common.ps1,AppendArt-ShellChild.ps1,Invoke-AppendArt.ps1,New-AppendArtConfiguration.ps1') 'APPEND_ART_WRAPPERS'
    . (Join-Path $config.toolRoot 'Append-NativeFunctions.ps1')
    $context=Get-AppendArtContext $config.prepared.path
    Require-AppendArt ($context.preparation.sha256 -ceq $config.preparation.sha256 -and $context.packaging.sha256 -ceq $config.packaging.sha256 -and $context.sdk.sha256 -ceq $config.sdk.sha256 -and $context.sourceConfig.sha256 -ceq $config.context.sha256 -and [IO.Path]::GetFullPath($context.build) -ieq [IO.Path]::GetFullPath($config.qualificationRoot)) 'APPEND_ART_ACTUAL_CONTEXT'
    $sdk=Read-AppendArtJson $config.sdk.path;$sdkAttempt=Split-Path -Leaf (Split-Path -Parent $sdk.nativeResults.path)
    $null=Assert-AppendSdkNative (Split-Path -Parent $sdk.plan.path) $sdkAttempt $sdk.parentController.parent.records[0].path
    Require-AppendArt ($config.avds.Count -eq 2 -and $config.avds[0].api -eq 30 -and $config.avds[1].api -eq 37 -and $config.avds[0].port -ne $config.avds[1].port) 'APPEND_ART_CLOSED_AVD_SELECTION'
    foreach($avd in $config.avds){Require-AppendArt ($avd.memoryMiB -eq 1536 -and $avd.readOnly -is [bool] -and $avd.readOnly -and (Test-Path $avd.imageDirectory -PathType Container)) 'APPEND_ART_AVD_PROFILE'}
    $config
}
function Assert-AppendArtNoJvm(){Require-AppendArt (@(Get-Process -Name java,javaw,javac,gradle,aapt,aapt2,dexdump,apksigner,apkanalyzer -ErrorAction SilentlyContinue).Count -eq 0) 'APPEND_ART_NO_JVM_GRADLE_SDK_WHILE_AVD'}
