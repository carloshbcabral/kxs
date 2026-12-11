param(
    [Parameter(Mandatory)][string]$HostInputsManifest,
    [Parameter(Mandatory)][string]$ExternalFixtureDirectory,
    [Parameter(Mandatory)][string]$JdkHome,
    [Parameter(Mandatory)][string]$SocketDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. "$PSScriptRoot/tools/Common.ps1"
$repo=[IO.Path]::GetFullPath('../..',$PSScriptRoot)
. "$repo/tooling/verification-build/Common.ps1"
. "$repo/tooling/verification-runner/ArgumentFile.ps1"
$inputRecord=Get-AppendRecord $HostInputsManifest;$inputs=Read-AppendJson $HostInputsManifest
if($inputs.schema -cne 'kxs-multisignature-behavior-inputs-v1' -or $inputs.compileNoFriend -isnot [bool] -or !$inputs.compileNoFriend -or $inputs.jvmTarget -cne '17' -or @($inputs.sourceRecords).Count -ne 25 -or @($inputs.runtimeJars).Count -ne 7 -or @($inputs.compilerArguments|Where-Object {$_ -cmatch '^-Xfriend-paths(?:=|$)'}).Count){throw 'APPEND_PUBLIC_HOST_NO_FRIEND_INPUTS'}
foreach($record in @($inputs.sourceRecords)+@($inputs.inputFiles)+@($inputs.outputFiles)+@($inputs.runtimeJars)+@($inputs.sourceManifest,$inputs.matrix,$inputs.productJar)){$null=Assert-AppendRecord $record}
if(@(Get-Process|Where-Object {$_.ProcessName -ceq 'emulator' -or $_.ProcessName.StartsWith('qemu-system',[StringComparison]::OrdinalIgnoreCase)}).Count){throw 'APPEND_NO_HOST_JVM_WHILE_AVD'}
$out=Assert-AppendFreshRoot $OutputDirectory
if($out.StartsWith($repo.TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){throw 'APPEND_HOST_OUTPUT_OUTSIDE_SOURCE_CHECKOUT'}
$jdk=[IO.Path]::GetFullPath($JdkHome);$java=Get-AppendRecord "$jdk/bin/java.exe"
$socket=[IO.Path]::GetFullPath($SocketDirectory)
if(!(Test-Path -LiteralPath $socket -PathType Container) -or $socket -match '\s'){throw 'APPEND_EXISTING_SHORT_SOCKET_DIRECTORY'}
$env:JAVA_HOME=$jdk;$env:JAVA_TOOL_OPTIONS='-Djdk.net.unixdomain.tmpdir='+$socket
foreach($name in @('JDK_JAVA_OPTIONS','_JAVA_OPTIONS','JAVA_OPTS','GRADLE_OPTS')){[Environment]::SetEnvironmentVariable($name,$null,[EnvironmentVariableTarget]::Process)}
$arguments=@('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',((@($inputs.classDirectories)+@($inputs.productJar.path)+@($inputs.runtimeJars.path))-join [IO.Path]::PathSeparator),'kotlinxmlsigner.privatefixtures.multisignature.AppendHostProbe',$inputs.inputRoot,"$out/observations",[IO.Path]::GetFullPath($ExternalFixtureDirectory))
[void][IO.Directory]::CreateDirectory($out)
$transport=Write-JdkArgumentFile $arguments "$out/host.args"
$native=Invoke-VerificationChild $java.path @('@'+"$out/host.args") "$out/native" 300
if(!$native.passed){throw 'APPEND_HOST_FAILED_PRESERVE_ORIGINAL_PARENT'}
# Prepare.ps1 independently replays the parent, launch, argfile, logs and all wire rows.
Write-AppendJson "$out/result.json" @{schema='append-public-host-execution-v1';passed=$true;inputs=$inputRecord;native=Get-AppendRecord "$out/native/result.json";observations=Get-AppendRecord "$out/observations/observations.tsv";argumentTransport=$transport;androidExecuted=$false;coverageCredit=0;productQualified=$false}
Get-AppendRecord "$out/result.json"|ConvertTo-Json -Compress