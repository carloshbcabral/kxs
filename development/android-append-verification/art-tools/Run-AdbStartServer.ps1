param([Parameter(Mandatory)][string]$Inputs,[Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedInputsSha256,[Parameter(Mandatory)][string]$DestinationDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. "$PSScriptRoot/Read-AdbStartServer.ps1"
Adb-Require ((Adb-Record $Inputs).sha256 -ceq $ExpectedInputsSha256) 'ADB_START_INPUT_PIN'
$inputValue=Get-Content -Raw $Inputs|ConvertFrom-Json -AsHashtable -DateKind String
foreach($r in $inputValue.sources){Adb-Check $r};Adb-Check $inputValue.adb
Adb-Require (!(Test-Path $DestinationDirectory)) 'PRESERVE_ADB_START_ATTEMPT'
foreach($name in @('ADB_SERVER_SOCKET','ANDROID_ADB_SERVER_PORT','ADB_SERVER_PORT')){Adb-Require ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($name))) 'ADB_START_DEFAULT_ENDPOINT_REQUIRED'}
Adb-Require (@(Get-Process|Where-Object {$_.ProcessName -ceq 'emulator' -or $_.ProcessName.StartsWith('qemu-system',[StringComparison]::OrdinalIgnoreCase)}).Count -eq 0) 'ADB_START_BEFORE_OWNED_AVD_ONLY'
[IO.Directory]::CreateDirectory($DestinationDirectory)|Out-Null
$info=[Diagnostics.ProcessStartInfo]::new($inputValue.adb.path);$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true;$info.WorkingDirectory=$PSScriptRoot;$info.ArgumentList.Add('start-server')
foreach($name in @('JAVA_TOOL_OPTIONS','JDK_JAVA_OPTIONS','_JAVA_OPTIONS','JAVA_OPTS','GRADLE_OPTS')){$null=$info.Environment.Remove($name)}
$process=[Diagnostics.Process]::new();$process.StartInfo=$info
try{
    Adb-Require ($process.Start()) 'ADB_START_PROCESS_CREATION'
    $pidClient=$process.Id;$ticks=$process.StartTime.ToUniversalTime().Ticks
    $launch=@{schema='append-adb-start-server-launch-v1';executable=$inputValue.adb;arguments=@('start-server');pid=$pidClient;processStartTicksUtc=$ticks;parentPid=$PID;parentStartTicksUtc=(Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks;timeoutSeconds=30;endpoint='DEFAULT_TCP_5037';noServerStopRequested=$true}
    [IO.File]::WriteAllText("$DestinationDirectory/launch.json",($launch|ConvertTo-Json -Depth 8)+"`n",[Text.UTF8Encoding]::new($false))
    $so=$process.StandardOutput.ReadToEndAsync();$se=$process.StandardError.ReadToEndAsync();$exited=$process.WaitForExit(30000)
    if(!$exited){$process.Kill();$process.WaitForExit()}
    $stdout=$so.GetAwaiter().GetResult();$stderr=$se.GetAwaiter().GetResult()
    [IO.File]::WriteAllText("$DestinationDirectory/stdout.log",$stdout,[Text.UTF8Encoding]::new($false));[IO.File]::WriteAllText("$DestinationDirectory/stderr.log",$stderr,[Text.UTF8Encoding]::new($false))
    $native=@{schema='append-adb-start-server-native-v1';executable=$inputValue.adb;arguments=@('start-server');pid=$pidClient;processStartTicksUtc=$ticks;parentPid=$PID;parentStartTicksUtc=$launch.parentStartTicksUtc;nativeExit=$process.ExitCode;timedOut=!$exited;stdout=$stdout;stderr=$stderr;originalExitUnmodified=$true}
    [IO.File]::WriteAllText("$DestinationDirectory/native.json",($native|ConvertTo-Json -Depth 10)+"`n",[Text.UTF8Encoding]::new($false))
    $readback=Read-AdbStartServer $DestinationDirectory $inputValue
    [IO.File]::WriteAllText("$DestinationDirectory/readback.json",($readback|ConvertTo-Json -Depth 10)+"`n",[Text.UTF8Encoding]::new($false))
    Adb-Record "$DestinationDirectory/readback.json"|ConvertTo-Json -Compress
}finally{$process.Dispose()}
