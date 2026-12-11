#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$PreparationDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPreparationSha256,
    [Parameter(Mandatory)][string]$SocketDirectory,
    [ValidatePattern('^[a-z0-9-]+$')][string]$Attempt='inspection-001',
    [switch]$Execute
)
. "$PSScriptRoot/Append-SdkFunctions.ps1"
$prepared=Assert-AppendSdkPreparation $PreparationDirectory
ASdkRequire ($prepared.freeze.sha256 -ceq $ExpectedPreparationSha256) 'APPEND_SDK_FREEZE_PIN'
$repo=[IO.Path]::GetFullPath('../../..',$PSScriptRoot)
$arguments=@('-NoLogo','-NoProfile','-File',"$PSScriptRoot/Run-SdkInspection.ps1",'-PreparationDirectory',([IO.Path]::GetFullPath($PreparationDirectory)),'-Attempt',$Attempt,'-ExpectedPreparationSha256',$ExpectedPreparationSha256,'-Execute')
$directory=Join-Path ([IO.Path]::GetFullPath($PreparationDirectory)) ('controller-'+$Attempt)
ASdkRequire (!(Test-Path -LiteralPath $directory)) 'APPEND_SDK_PRESERVE_PARENT'
if(!$Execute){@{schema='append-sdk-parent-plan-v1';arguments=$arguments;controllerDirectory=$directory;nativeExecution='NOT_EXECUTED';expectedJobs=$prepared.expectedJobs.Count}|ConvertTo-Json -Depth 8;return}
if(@(Get-Process|Where-Object {$_.ProcessName -ceq 'emulator' -or $_.ProcessName.StartsWith('qemu-system',[StringComparison]::OrdinalIgnoreCase)}).Count){throw 'APPEND_NO_SDK_JVM_WHILE_AVD'}
ASdkRequire ([IO.Path]::IsPathFullyQualified($SocketDirectory) -and (Test-Path -LiteralPath $SocketDirectory -PathType Container) -and $SocketDirectory -cnotmatch '\s') 'APPEND_SDK_EXPLICIT_SOCKET_DIRECTORY'
$env:JAVA_TOOL_OPTIONS='-Djdk.net.unixdomain.tmpdir='+$SocketDirectory
$env:JAVA_HOME=$prepared.plan.javaHome;$env:ANDROID_HOME=$prepared.plan.sdkRoot;$env:ANDROID_SDK_ROOT=$prepared.plan.sdkRoot
. "$repo/tooling/verification-build/Common.ps1"
$script:VerificationProject=$prepared.context.build
$pwsh=Join-Path $PSHOME 'pwsh.exe'
$native=Invoke-VerificationChild $pwsh $arguments $directory 1800
ASdkRequire ($native.passed -is [bool] -and $native.passed) 'APPEND_SDK_PARENT_FAILED'
$null=& "$PSScriptRoot/Assess-SdkOutputs.ps1" -PreparationDirectory $PreparationDirectory -Attempt $Attempt -ParentControllerReceipt "$directory/result.json"
@{schema='append-sdk-parent-result-v1';passed=$true;nativeController=ASdkRecord "$directory/result.json";assessment=ASdkRecord (Join-Path $PreparationDirectory ('attempts/'+$Attempt+'/assessment.json'));androidExecuted=$false;releaseQualified=$false}|ConvertTo-Json -Depth 8
