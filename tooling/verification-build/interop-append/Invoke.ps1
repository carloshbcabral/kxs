#requires -Version 7.6
param([Parameter(Mandatory)][string]$Dataset,[Parameter(Mandatory)][string]$ExpectedDatasetSha256,[Parameter(Mandatory)][string]$SocketDirectory,[Parameter(Mandatory)][string]$OutputBase,[Parameter(Mandatory)][string]$OutputDirectory,[switch]$Execute)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$WarningPreference='Stop'
$script:AppendOutputBase=[IO.Path]::GetFullPath($OutputBase)
$script:ArBindings=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($name in @('Core.ps1','Runtime.ps1','Captures.ps1','Host.ps1','Dataset.ps1')){. (Join-Path $PSScriptRoot $name)}
$state=Ar-Dataset $Dataset $ExpectedDatasetSha256
$output=[IO.Path]::GetFullPath($OutputDirectory);$observation=Join-Path $output 'observations';$controller=Join-Path $output 'native'
Ar-Assert (!(Test-Path -LiteralPath $output)) 'APPEND_INVOKE_PRESERVE_OUTPUT'
$outputProtection=Ar-ProtectedOutput $output $state.value.projectRoot $state.runtime $state.value.captureRoot $state.value.goldenRoot $Dataset
$arguments=@(Ar-OracleArguments $state $observation);Ar-Assert ($arguments.Count -eq 13) 'APPEND_INVOKE_ARGUMENT_COUNT'
if(!$Execute){return @{schema='kxs-independent-append-execution-preview-v1';status='ACTUAL_CURRENT_RUNTIME_AND_HOST_INPUTS_VERIFIED';dataset=$state.record;logicalArguments=$arguments;nativeProcessesStarted=0}}
Ar-Assert (@(Get-Process|Where-Object {$_.ProcessName -ceq 'emulator' -or $_.ProcessName.StartsWith('qemu-system',[StringComparison]::OrdinalIgnoreCase)}).Count -eq 0) 'APPEND_INVOKE_NO_AVD'
$root=$state.value.projectRoot
$common=Ar-Record (Join-Path $root 'tooling/verification-build/Common.ps1');$transportHelper=Ar-Record (Join-Path $root 'tooling/verification-runner/ArgumentFile.ps1')
. $common.path;. $transportHelper.path
$env:JAVA_HOME=Split-Path -Parent (Split-Path -Parent $state.runtime.value.java.path)
$env:JAVA_TOOL_OPTIONS='-Djdk.net.unixdomain.tmpdir='+$SocketDirectory
foreach($name in @('JDK_JAVA_OPTIONS','_JAVA_OPTIONS','JAVA_OPTS','GRADLE_OPTS')){[Environment]::SetEnvironmentVariable($name,$null,[EnvironmentVariableTarget]::Process)}
$output=Ar-NewDirectory $output
$transport=Write-JdkArgumentFile $arguments (Join-Path $output 'java.args')
Ar-Save (Join-Path $output 'plan.json') @{schema='kxs-independent-append-owned-plan-v1';dataset=$state.record;wrapper=(Ar-Record $PSCommandPath);runtime=$state.runtime.record;readerPackage=$state.readerPackage;common=$common;argumentHelper=$transportHelper;logicalArguments=$arguments;argumentFile=$transport;socketDirectory=$SocketDirectory;captureRoot=$state.value.captureRoot;observationDirectory=$observation;controllerDirectory=$controller;bindings=@($script:ArBindings.Values|Sort-Object path)}
$script:VerificationProject=$root
$native=Invoke-VerificationChild $state.runtime.value.java.path @('@'+$transport.path) $controller 180
Ar-Save (Join-Path $output 'execution.json') @{schema='kxs-independent-append-owned-execution-v1';dataset=$state.record;plan=(Ar-Record (Join-Path $output 'plan.json'));originalNative=(Ar-Record (Join-Path $controller 'result.json'));nativeOutcomeRewritten=$false;formalAdmission='REQUIRED';readerPackage=$state.readerPackage}
Ar-Assert ($native.nativeExit -eq 0 -and $native.exited -is [bool] -and $native.exited -and $native.timedOut -is [bool] -and !$native.timedOut) 'APPEND_INVOKE_NATIVE_FAILED_PRESERVE_OUTPUT'
Ar-Record (Join-Path $output 'execution.json')|ConvertTo-Json -Compress
