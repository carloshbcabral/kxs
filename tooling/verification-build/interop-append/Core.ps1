Set-StrictMode -Version Latest
function Ar-Assert([bool]$Condition,[string]$Code){if(!$Condition){throw $Code}}
function Ar-Members($Value,[string[]]$Names,[string]$Code){
    Ar-Assert ($Value -is [Collections.IDictionary]) $Code
    $actual=@($Value.GetEnumerator()|ForEach-Object Key)
    Ar-Assert ($actual.Count -eq $Names.Count -and @($actual|Where-Object {$_ -cnotin $Names}).Count -eq 0) $Code
}
function Ar-Hash([byte[]]$Bytes){[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()}
function Ar-Record([string]$Path,[long]$Maximum=16777216,[bool]$AllowEmpty=$false){
    Ar-Assert ([IO.Path]::IsPathFullyQualified($Path)) 'APPEND_READER_ABSOLUTE_FILE'
    $file=Get-Item -LiteralPath $Path
    Ar-Assert ($file -is [IO.FileInfo] -and $file.Length -le $Maximum -and ($AllowEmpty -or $file.Length -gt 0)) 'APPEND_READER_FILE_BOUND'
    $ancestor=$file
    while($null -ne $ancestor){Ar-Assert (($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'APPEND_READER_REPARSE';$ancestor=if($ancestor -is [IO.FileInfo]){$ancestor.Directory}else{$ancestor.Parent}}
    $record=@{path=$file.FullName;bytes=$file.Length;sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
    if($null -ne (Get-Variable -Name ArBindings -Scope Script -ErrorAction SilentlyContinue)){$script:ArBindings[$record.path]=$record}
    return $record
}
function Ar-Bound($Record,[long]$Maximum=268435456,[bool]$AllowEmpty=$false){
    Ar-Assert ($Record -is [Collections.IDictionary] -and $Record.path -is [string] -and $Record.sha256 -is [string] -and $Record.sha256 -cmatch '^[a-f0-9]{64}$' -and ($Record.bytes -is [int] -or $Record.bytes -is [long])) 'APPEND_READER_RECORD_TYPE'
    $actual=Ar-Record $Record.path $Maximum $AllowEmpty
    Ar-Assert ($actual.sha256 -ceq $Record.sha256 -and $actual.bytes -eq $Record.bytes) 'APPEND_READER_BOUND_BYTES'
    return $actual
}
function Ar-Json([string]$Path){$null=Ar-Record $Path;Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json -AsHashtable -DateKind String}
function Ar-SamePath([string]$Left,[string]$Right){[string]::Equals([IO.Path]::GetFullPath($Left),[IO.Path]::GetFullPath($Right),[StringComparison]::OrdinalIgnoreCase)}
function Ar-FileInventory([string]$Directory){
    $pending=[Collections.Generic.Stack[string]]::new();$pending.Push([IO.Path]::GetFullPath($Directory));$count=0
    while($pending.Count -gt 0){$path=$pending.Pop();$item=Get-Item -LiteralPath $path -Force;Ar-Assert (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'APPEND_READER_REPARSE';foreach($entry in @(Get-ChildItem -LiteralPath $path -Force)){Ar-Assert (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'APPEND_READER_REPARSE';$count++;Ar-Assert ($count -le 10000) 'APPEND_READER_INVENTORY_BOUND';if($entry.PSIsContainer){$pending.Push($entry.FullName)}else{$entry}}}
}
function Ar-Args([string]$Path){
    $null=Ar-Record $Path 2097152
    foreach($line in [IO.File]::ReadAllLines($Path)){
        Ar-Assert ($line -cmatch '^"[\x20-\x21\x23-\x7e]*"$') 'APPEND_READER_ARGFILE'
        $value=$line.Substring(1,$line.Length-2).Replace('\\','\').Replace('\"','"')
        Ar-Assert ($line -ceq ('"'+$value.Replace('\','\\').Replace('"','\"')+'"')) 'APPEND_READER_ARGFILE_ESCAPING'
        $value
    }
}
function Ar-Native([string]$Directory,[string[]]$ExpectedArguments,$Executable,[bool]$ExpectedPassed){
    $nativeRecord=Ar-Record (Join-Path $Directory 'result.json');$native=Ar-Json $nativeRecord.path
    $launchRecord=Ar-Record (Join-Path $Directory 'launch.json');$launch=Ar-Json $launchRecord.path
    $actual=Ar-Bound $launch.executable
    Ar-Assert ($actual.sha256 -ceq $Executable.sha256 -and $actual.bytes -eq $Executable.bytes -and (Ar-SamePath $actual.path $Executable.path) -and ($native.pid -is [int] -or $native.pid -is [long]) -and $native.pid -gt 0 -and $native.pid -eq $launch.pid -and $native.exited -is [bool] -and $native.exited -and $native.timedOut -is [bool] -and !$native.timedOut -and ($native.nativeExit -is [int] -or $native.nativeExit -is [long]) -and $native.nativeExit -eq 0 -and $native.passed -is [bool] -and $native.passed -eq $ExpectedPassed -and $native.elapsedMilliseconds -ge 0 -and $native.elapsedMilliseconds -le $launch.deadlineSeconds*1000) 'APPEND_READER_NATIVE_IDENTITY'
    if($ExpectedArguments.Count -eq 0){throw 'APPEND_READER_EMPTY_COMMAND'}
    Ar-Assert ($launch.arguments.Count -eq 1 -and $launch.arguments[0] -is [string] -and $launch.arguments[0].StartsWith('@',[StringComparison]::Ordinal) -and !$launch.arguments[0].StartsWith('@@',[StringComparison]::Ordinal)) 'APPEND_READER_NATIVE_TRANSPORT'
    $arguments=@(Ar-Args $launch.arguments[0].Substring(1))
    Ar-Assert ($arguments.Count -eq $ExpectedArguments.Count) 'APPEND_READER_ARGUMENT_COUNT'
    for($index=0;$index -lt $arguments.Count;$index++){Ar-Assert ($arguments[$index] -ceq $ExpectedArguments[$index]) 'APPEND_READER_COMMAND'}
    foreach($pair in @(@('stdout.log','stdout'),@('stderr.log','stderr'))){$record=Ar-Record (Join-Path $Directory $pair[0]) 16777216 $true;Ar-Assert ([IO.File]::ReadAllText($record.path) -ceq $native[$pair[1]]) 'APPEND_READER_RAW_TRANSPORT'}
    return @{value=$native;record=$nativeRecord;launch=$launchRecord;arguments=$arguments}
}
function Ar-Save([string]$Path,$Value){
    $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$stream.Write([Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 60)+"`n"))}finally{$stream.Dispose()}
}
function Ar-NewDirectory([string]$Path){
    $full=[IO.Path]::GetFullPath($Path);$allowed=[IO.Path]::GetFullPath($script:AppendOutputBase)+[IO.Path]::DirectorySeparatorChar
    Ar-Assert ($full.StartsWith($allowed,[StringComparison]::OrdinalIgnoreCase) -and !(Test-Path -LiteralPath $full)) 'APPEND_READER_NEW_PRIVATE_OUTPUT'
    $ancestor=[IO.DirectoryInfo]::new($full).Parent
    while($null -ne $ancestor){Ar-Assert (!$ancestor.Exists -or ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'APPEND_READER_OUTPUT_REPARSE';$ancestor=$ancestor.Parent}
    [void][IO.Directory]::CreateDirectory($full);return $full
}
function Ar-ProtectedOutput([string]$OutputDirectory,[string]$ProjectRoot,$Runtime,[string]$CaptureRoot,[string]$GoldenRoot,[string]$DatasetPath=''){
    $output=[IO.Path]::GetFullPath($OutputDirectory)
    $paths=@($CaptureRoot,$GoldenRoot,$Runtime.value.classesDirectory,$PSScriptRoot,(Join-Path $Runtime.moduleRoot 'src'),(Join-Path $Runtime.moduleRoot 'tools'),(Join-Path $Runtime.moduleRoot 'licenses'),(Join-Path $Runtime.moduleRoot 'gradle'))
    foreach($relative in @('tooling','config','gradle','core/src','verification/src','verification/test-inputs')){$paths+=Join-Path $ProjectRoot $relative}
    foreach($gate in @('compile','primary','format')){$paths+=Split-Path -Parent $Runtime.value.quality[$gate].path}
    if($DatasetPath -cne ''){$paths+=Split-Path -Parent $DatasetPath}
    foreach($path in $paths){$protected=[IO.Path]::GetFullPath($path).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar);Ar-Assert (!(Ar-SamePath $output $protected) -and !$output.StartsWith($protected+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'APPEND_PROTECTED_OUTPUT_TREE'}
    return @{protectedTreeCount=$paths.Count;sourceAndCaptureTreesPreserved=$true;newNativeProcesses=0}
}
