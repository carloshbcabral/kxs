#requires -Version 7.6
param([Parameter(Mandatory)][string]$PlanFile)
. "$PSScriptRoot/AppendArt-Common.ps1"
$plan=Get-Content -LiteralPath $PlanFile -Raw|ConvertFrom-Json -AsHashtable -DateKind String
$config=Read-AppendArtConfig $plan.configuration.path $plan.configuration.sha256
$stage=Get-AppendArtPlan $config $plan.runId
$family=@($stage.families|Where-Object api -EQ $plan.api)
Require-AppendArt ($family.Count -eq 1 -and [IO.Path]::GetFullPath((Split-Path -Parent $PlanFile)) -ieq [IO.Path]::GetFullPath($family[0].shellDirectory)) 'APPEND_ART_SHELL_PLAN'
$family=$family[0];$directory=$family.shellDirectory;$avd=$family.avd
$env:JAVA_HOME=$config.environment.javaHome;$env:ANDROID_HOME=$config.environment.androidHome;$env:ANDROID_SDK_ROOT=$env:ANDROID_HOME;$env:GRADLE_USER_HOME=$config.environment.gradleUserHome;$env:JAVA_TOOL_OPTIONS='-Djdk.net.unixdomain.tmpdir='+$config.environment.socketDirectory
foreach($name in @('JDK_JAVA_OPTIONS','_JAVA_OPTIONS','JAVA_OPTS','GRADLE_OPTS','APKANALYZER_OPTS')){[Environment]::SetEnvironmentVariable($name,$null,[EnvironmentVariableTarget]::Process)}
try{
    & (Join-Path $config.toolRoot 'Launch-Emulator.ps1') -Api $avd.api -Avd $avd.name -AvdHome $avd.home -Port $avd.port -MemoryMiB 1536 -ReadOnly -DestinationDirectory $family.ownerDirectory -QualificationRoot $config.qualificationRoot 1> (Join-Path $directory 'child.stdout.log') 2> (Join-Path $directory 'child.stderr.log')
    Require-AppendArt (Test-Path -LiteralPath $family.ownerFile) 'APPEND_ART_PUBLIC_OWNER_REQUIRED'
    Save-AppendArt (Join-Path $directory 'child-result.json') @{schema='append-shell-child-v1';publicLaunchReturned=$true;pid=$PID;startTicks=(Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks;owner=(Record-AppendArt $family.ownerFile);launcherOwner=(Record-AppendArt (Join-Path $family.ownerDirectory 'launcher-owner.json'));adbTerminals=@(Get-ChildItem $family.ownerDirectory -Recurse -File -Filter terminal.json|ForEach-Object {Record-AppendArt $_.FullName});configuration=$plan.configuration;stdout=(Record-AppendArt (Join-Path $directory 'child.stdout.log'));stderr=(Record-AppendArt (Join-Path $directory 'child.stderr.log'));commonReceiptSynthesized=$false}
    exit 0
}catch{
    Save-AppendArt (Join-Path $directory 'child-error.json') @{schema='append-shell-child-error-v1';pid=$PID;error=$_.Exception.Message;position=$_.InvocationInfo.PositionMessage;observedUtc=[DateTimeOffset]::UtcNow.ToString('o');ownerMayExist=(Test-Path -LiteralPath (Join-Path $family.ownerDirectory 'launcher-owner.json'));nativeOutcomeRewritten=$false}
    exit 1
}
