#requires -Version 7.6
param([Parameter(Mandatory)][string]$CoreToolsRoot,[Parameter(Mandatory)][string]$Dataset,[Parameter(Mandatory)][string]$ExpectedDatasetSha256,[Parameter(Mandatory)][string]$SocketDirectory,[Parameter(Mandatory)][string]$OutputBase,[Parameter(Mandatory)][string]$OutputDirectory,[switch]$Execute)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$WarningPreference='Stop'
$script:AppendOutputBase=[IO.Path]::GetFullPath($OutputBase)
$script:ArBindings=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($name in @('Core.ps1','Runtime.ps1','Captures.ps1','Host.ps1','Wire.ps1','Diagnostics.ps1')){. (Join-Path $CoreToolsRoot $name)}
. (Join-Path $PSScriptRoot 'Functions.ps1')
$state=Aa-Dataset $Dataset $ExpectedDatasetSha256 $CoreToolsRoot
$output=[IO.Path]::GetFullPath($OutputDirectory);$observations=Join-Path $output 'observations';$controller=Join-Path $output 'native'
Aa-ProtectedOutput $output $state
Ar-Assert (!(Test-Path -LiteralPath $output)) 'AA_PRESERVE_NATIVE_OUTPUT'
$arguments=@(Aa-Arguments $state $observations);Ar-Assert ($arguments.Count -eq 13) 'AA_NATIVE_ARGUMENT_COUNT'
if(!$Execute){return @{schema='kxs-independent-public-append-android-native-preview-v1';passed=$true;dataset=$state.record;mode=$state.value.mode;actualAndroidCell=$state.source.record;currentOracleRuntime=$state.runtime.record;logicalArguments=$arguments;nativeProcessesStarted=0;oracleBehaviorAssessed=$false}}
Ar-Assert (@(Get-Process|Where-Object {$_.ProcessName -ceq 'emulator' -or $_.ProcessName.StartsWith('qemu-system',[StringComparison]::OrdinalIgnoreCase)}).Count -eq 0) 'AA_NO_OWNED_OR_OTHER_AVD_DURING_HOST_ORACLE'
$root=$state.value.projectRoot;$common=Ar-Record (Join-Path $root 'tooling/verification-build/Common.ps1');$argumentHelper=Ar-Record (Join-Path $root 'tooling/verification-runner/ArgumentFile.ps1')
. $common.path;. $argumentHelper.path
$env:JAVA_HOME=Split-Path -Parent (Split-Path -Parent $state.runtime.value.java.path);$env:JAVA_TOOL_OPTIONS='-Djdk.net.unixdomain.tmpdir='+$SocketDirectory
foreach($name in @('JDK_JAVA_OPTIONS','_JAVA_OPTIONS','JAVA_OPTS','GRADLE_OPTS')){[Environment]::SetEnvironmentVariable($name,$null,[EnvironmentVariableTarget]::Process)}
$output=Ar-NewDirectory $output;$transport=Write-JdkArgumentFile $arguments (Join-Path $output 'java.args')
Ar-Save (Join-Path $output 'plan.json') @{schema='kxs-independent-public-append-android-owned-plan-v1';dataset=$state.record;wrapper=(Ar-Record $PSCommandPath);coreReaderPackage=$state.packages.core;adapterPackage=$state.packages.adapter;runtime=$state.runtime.record;common=$common;argumentHelper=$argumentHelper;logicalArguments=$arguments;transport=$transport;socketDirectory=$SocketDirectory;captureRoot=$state.value.captureRoot;observations=$observations;controller=$controller;bindings=@($script:ArBindings.Values|Sort-Object path)}
$script:VerificationProject=$root;$native=Invoke-VerificationChild $state.runtime.value.java.path @('@'+$transport.path) $controller 180
Ar-Save (Join-Path $output 'execution.json') @{schema='kxs-independent-public-append-android-owned-execution-v1';dataset=$state.record;plan=(Ar-Record (Join-Path $output 'plan.json'));native=(Ar-Record (Join-Path $controller 'result.json'));nativeOutcomeRewritten=$false;formalAdmission='REQUIRED';coreReaderPackage=$state.packages.core;adapterPackage=$state.packages.adapter}
Ar-Assert ($native.nativeExit -eq 0 -and $native.exited -is [bool] -and $native.exited -and $native.timedOut -is [bool] -and !$native.timedOut) 'AA_NATIVE_FAILED_PRESERVE_ORIGINAL_RECEIPT'
Ar-Record (Join-Path $output 'execution.json')|ConvertTo-Json -Compress
