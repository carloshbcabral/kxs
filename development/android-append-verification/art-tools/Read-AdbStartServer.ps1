Set-StrictMode -Version Latest
function Adb-Require([bool]$Condition,[string]$Code){if(!$Condition){throw $Code}}
function Adb-Record([string]$Path){$f=Get-Item -LiteralPath $Path;Adb-Require (!$f.PSIsContainer -and !($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'ADB_PREREQUISITE_REGULAR_FILE';@{path=$f.FullName;bytes=$f.Length;sha256=(Get-FileHash -LiteralPath $Path).Hash.ToLowerInvariant()}}
function Adb-Check($Bound){$a=Adb-Record $Bound.path;Adb-Require ($a.sha256 -ceq $Bound.sha256 -and $a.bytes -eq $Bound.bytes) 'ADB_PREREQUISITE_BOUND_BYTES'}
function Adb-Integer($Value){$Value -is [int] -or $Value -is [long]}
function Assert-AdbStartServerOutcome($Native,$ExpectedExecutable){
    Adb-Require ($Native.schema -ceq 'append-adb-start-server-native-v1' -and (Adb-Integer $Native.nativeExit) -and $Native.nativeExit -eq 0 -and $Native.timedOut -is [bool] -and !$Native.timedOut -and (Adb-Integer $Native.pid) -and $Native.pid -gt 0 -and (Adb-Integer $Native.processStartTicksUtc) -and $Native.processStartTicksUtc -gt 0) 'ADB_START_NATIVE_STATUS'
    Adb-Require ($Native.arguments -is [Array] -and $Native.arguments.Count -eq 1 -and $Native.arguments[0] -ceq 'start-server' -and [IO.Path]::IsPathFullyQualified($Native.executable.path) -and [IO.Path]::GetFullPath($Native.executable.path) -ieq [IO.Path]::GetFullPath($ExpectedExecutable.path) -and $Native.executable.sha256 -ceq $ExpectedExecutable.sha256 -and $Native.executable.bytes -eq $ExpectedExecutable.bytes) 'ADB_START_EXACT_COMMAND'
    Adb-Require ($Native.stdout -is [string] -and $Native.stderr -is [string] -and $Native.stdout.Length -eq 0 -and $Native.stderr.Length -le 4096) 'ADB_START_STREAM_PROFILE'
    $stderr=$Native.stderr.Replace("`r`n","`n")
    Adb-Require (!$stderr.Contains("`r")) 'ADB_START_STREAM_ENDING'
    $known="* daemon not running; starting now at tcp:5037`n* daemon started successfully`n"
    Adb-Require ($stderr -ceq '' -or $stderr -ceq $known) 'ADB_START_STDERR_VECTOR'
    @{schema='append-adb-start-server-outcome-v1';passed=$true;stderrClass=if($stderr.Length){'EXACT_DEFAULT_5037_STARTUP_INFORMATION'}else{'EMPTY_ALREADY_WARM'};clientPid=$Native.pid;serverProcessOwnershipClaimed=$false;unknownStderrAccepted=$false;subsequentInventoryStillStrict=$true;emulatorStarted=$false;androidCellCredit=0}
}
function Read-AdbStartServer([string]$Directory,$Inputs){
    $native=Get-Content -Raw "$Directory/native.json"|ConvertFrom-Json -AsHashtable -DateKind String
    $launch=Get-Content -Raw "$Directory/launch.json"|ConvertFrom-Json -AsHashtable -DateKind String
    Adb-Check $Inputs.adb;Adb-Check $launch.executable
    Adb-Require ($launch.pid -eq $native.pid -and $launch.processStartTicksUtc -eq $native.processStartTicksUtc -and $launch.arguments.Count -eq 1 -and $launch.arguments[0] -ceq 'start-server' -and $launch.executable.sha256 -ceq $Inputs.adb.sha256 -and $launch.timeoutSeconds -eq 30) 'ADB_START_ACTUAL_LAUNCH'
    Adb-Require ([IO.File]::ReadAllText("$Directory/stdout.log") -ceq $native.stdout -and [IO.File]::ReadAllText("$Directory/stderr.log") -ceq $native.stderr) 'ADB_START_ACTUAL_STREAMS'
    $facts=Assert-AdbStartServerOutcome $native $Inputs.adb
    @{facts=$facts;native=Adb-Record "$Directory/native.json";launch=Adb-Record "$Directory/launch.json";stdout=Adb-Record "$Directory/stdout.log";stderr=Adb-Record "$Directory/stderr.log";source='ACTUAL_EXPLICIT_START_SERVER_COMMAND'}
}
