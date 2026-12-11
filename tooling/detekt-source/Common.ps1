Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$script:DetektProject=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$script:DetektHome=Join-Path $script:DetektProject '.tools/detekt-source-v2'
$script:DetektSharedHome=Join-Path $script:DetektProject '.tools/detekt-source'
function Get-ToolHash([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Read-ToolJson([string]$Path){Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json}
function Write-ToolJson([string]$Path,$Value){[IO.Directory]::CreateDirectory((Split-Path -Parent $Path))|Out-Null;[IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 30)+"`n",[Text.UTF8Encoding]::new($false))}
function Assert-ToolPath([string]$Root,[string]$Relative){if([IO.Path]::IsPathRooted($Relative) -or $Relative -match '(^|[/\\])\.\.([/\\]|$)'){throw 'Unsafe relative tool path'};$path=[IO.Path]::GetFullPath((Join-Path $Root $Relative));$prefix=[IO.Path]::GetFullPath($Root).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar;if(!$path.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){throw 'Tool path escapes its root'};return $path}
function Copy-ToolFile([string]$Source,[string]$Target,[string]$Expected){if((Get-ToolHash $Source) -cne $Expected){throw 'Tool input checksum differs'};[IO.Directory]::CreateDirectory((Split-Path -Parent $Target))|Out-Null;[IO.File]::WriteAllBytes($Target,[IO.File]::ReadAllBytes($Source));if((Get-ToolHash $Target) -cne $Expected){throw 'Tool copy checksum differs'}}
function Assert-SourceTree([string]$Root,$Manifest){
 foreach($record in $Manifest.files){$path=Assert-ToolPath $Root $record.file;if((Get-ToolHash $path) -cne $record.sha256){throw ('Qualified tool source changed: '+$record.file)}}
 foreach($record in $Manifest.locks){if((Get-ToolHash (Assert-ToolPath $Root $record.file)) -cne $record.sha256){throw ('Tool dependency lock/verification changed: '+$record.file)}}
 $expected=@($Manifest.files|Where-Object {$_.file -match '\.(kt|kts)$'}|ForEach-Object file)
 $actual=@(Get-ChildItem -LiteralPath $Root -File -Recurse|Where-Object {$_.Extension -in @('.kt','.kts') -and $_.FullName -notmatch '[/\\](?:build|\.gradle|\.kotlin)[/\\]'}|ForEach-Object {[IO.Path]::GetRelativePath($Root,$_.FullName).Replace('\','/')})
 if($actual.Count -ne $expected.Count -or @($actual|Where-Object {$_ -cnotin $expected}).Count -ne 0){throw 'Extra/missing Kotlin tool source or build script'}
}function Invoke-DetektProcess([string]$Name,[string]$Executable,[string[]]$Arguments,[string]$Output,[int]$ExpectedExit=0){
 if(Test-Path -LiteralPath $Output){throw 'Preserve existing owned process output'}
 [IO.Directory]::CreateDirectory($Output)|Out-Null
 $info=[Diagnostics.ProcessStartInfo]::new($Executable);$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
 if($env:JAVA_TOOL_OPTIONS -notmatch '^\s*-Djdk.net.unixdomain.tmpdir=\S+\s*$'){throw 'Explicit short-socket JAVA_TOOL_OPTIONS is required'}
 $info.Environment['JAVA_TOOL_OPTIONS']=$env:JAVA_TOOL_OPTIONS;$info.Environment.Remove('JDK_JAVA_OPTIONS')|Out-Null;$info.Environment.Remove('_JAVA_OPTIONS')|Out-Null
 foreach($argument in $Arguments){$info.ArgumentList.Add($argument)}
 $process=[Diagnostics.Process]::new();$process.StartInfo=$info;$clock=[Diagnostics.Stopwatch]::StartNew()
 try{
  if(!$process.Start()){throw 'Owned tool process could not start'}
  Write-ToolJson (Join-Path $Output 'launch.json') @{name=$Name;pid=$process.Id;arguments=$Arguments;deadlineSeconds=180}
  $stdoutTask=$process.StandardOutput.ReadToEndAsync();$stderrTask=$process.StandardError.ReadToEndAsync();$timedOut=$false
  while(!$process.WaitForExit(1000)){if($clock.ElapsedMilliseconds -ge 180000){$timedOut=$true;break}}
  if($timedOut){$process.Kill();if(!$process.WaitForExit(30000)){throw 'Owned tool process did not terminate'}}
  $stdout=$stdoutTask.GetAwaiter().GetResult();$stderr=$stderrTask.GetAwaiter().GetResult()
  [IO.File]::WriteAllText((Join-Path $Output 'stdout.log'),$stdout,[Text.UTF8Encoding]::new($false));[IO.File]::WriteAllText((Join-Path $Output 'stderr.log'),$stderr,[Text.UTF8Encoding]::new($false))
  $warnings=@(Get-EnabledToolWarnings ($stdout+"`n"+$stderr))
  $result=@{name=$Name;pid=$process.Id;nativeExit=$process.ExitCode;timedOut=$timedOut;exited=$process.HasExited;elapsedMilliseconds=$clock.ElapsedMilliseconds;warnings=$warnings;expectedNativeExit=$ExpectedExit;stdout=$stdout;stderr=$stderr;passed=(!$timedOut -and $process.ExitCode -eq $ExpectedExit -and $warnings.Count -eq 0)}
  Write-ToolJson (Join-Path $Output 'terminal.json') $result
  return $result
 }finally{$process.Dispose()}
}function Assert-ToolPackage {
 $inventoryPath=Join-Path $PSScriptRoot 'package-files.json'
 if(!(Test-Path -LiteralPath $inventoryPath)){throw 'Maintained tool package inventory missing'}
 $inventory=Read-ToolJson $inventoryPath
 $actual=@(Get-ChildItem -LiteralPath $PSScriptRoot -File -Recurse|Where-Object Name -CNE 'package-files.json'|ForEach-Object {[IO.Path]::GetRelativePath($PSScriptRoot,$_.FullName).Replace('\','/')})
 $expected=@($inventory.files|ForEach-Object path)
 if($actual.Count -ne $expected.Count -or @($actual|Where-Object {$_ -cnotin $expected}).Count -ne 0 -or @($expected|Sort-Object -Unique -CaseSensitive).Count -ne $expected.Count){throw 'Extra/missing/duplicate maintained tool package file'}
 foreach($file in $inventory.files){if((Get-ToolHash (Assert-ToolPath $PSScriptRoot $file.path)) -cne $file.sha256){throw ('Maintained tool package changed: '+$file.path)}}
 return Get-ToolHash $inventoryPath
}