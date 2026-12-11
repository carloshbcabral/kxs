#requires -Version 7.6
# Launch this outer orchestrator directly from PowerShell/CI, never from Gradle qualityCheck.
# A Gradle-owned invocation could wait recursively for the same build. No automatic replay exists.
param(
    [Parameter(Mandatory)][string]$Plan,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPlanSha256,
    [Parameter(Mandatory)][string]$Step,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateSet('IO','Execute')][string]$Mode='IO',
    [ValidateRange(10,43200)][int]$DeadlineSeconds=600
)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Workflow-PlanFunctions.ps1')
if((Get-WorkflowFileRecord $Plan).sha256 -cne $ExpectedPlanSha256){throw 'Explicit workflow plan pin differs.'}
$definition=Get-Content -LiteralPath $Plan -Raw|ConvertFrom-Json -AsHashtable
$root=[IO.Path]::GetFullPath($definition.checkoutRoot)
if(![string]::Equals($root,$script:VerificationProject,[StringComparison]::OrdinalIgnoreCase)){throw 'Run the executor installed in the planned source checkout.'}
$resolverName=switch -CaseSensitive ($definition.schema){
    'source-checkout-workflow-plan-v1' {'Workflow-ResolveStep.ps1'}
    'source-verification-completion-plan-v1' {'Completion-ResolveStep.ps1'}
    default {throw 'Unknown workflow plan schema.'}
}
$selected=@($definition.steps|Where-Object id -CEQ $Step)
if($selected.Count -ne 1){throw 'Expected one named workflow stage.'}
$output=[IO.Path]::GetFullPath($OutputDirectory)
$buildPrefix=[IO.Path]::GetFullPath((Join-Path $root 'build')).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
function Assert-WorkflowBuildDestination([string]$Path) {
    $cursor=[IO.Path]::GetFullPath($Path)
    if(!$cursor.StartsWith($buildPrefix,[StringComparison]::OrdinalIgnoreCase)){throw 'Workflow writes must remain inside this checkout build/.'}
    while($cursor.Length -ge $root.Length){
        try {
            if(([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Workflow write destination has a reparse-point ancestor.'}
        } catch {
            $cause=$_.Exception.GetBaseException()
            if($cause -isnot [IO.FileNotFoundException] -and $cause -isnot [IO.DirectoryNotFoundException]){throw}
        }
        if([string]::Equals($cursor,$root,[StringComparison]::OrdinalIgnoreCase)){break}
        $cursor=[IO.Path]::GetDirectoryName($cursor)
    }
}
Assert-WorkflowBuildDestination $output
if(!$output.StartsWith($buildPrefix,[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $output)){throw 'Use a new executor output directory within this checkout build/.'}
foreach($absent in $selected[0].mustNotExist){
    $prefix=[IO.Path]::GetFullPath($absent).TrimEnd('\','/')
    if($output -ieq $prefix -or $output.StartsWith($prefix+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){throw 'Executor metadata cannot occupy a stage create-new output directory.'}
}
$resolver=Join-Path $PSScriptRoot $resolverName
$resolvedPath=Join-Path $output 'resolved.json'
$null=& $resolver -Plan $Plan -ExpectedPlanSha256 $ExpectedPlanSha256 -Step $Step -OutputPath $resolvedPath
$resolved=Get-Content -LiteralPath $resolvedPath -Raw|ConvertFrom-Json -AsHashtable
$resolvedRecord=Get-BuildRecord $resolvedPath
$controller=Join-Path $output 'controller'
$argumentsPath=Join-Path $output 'gradle-arguments.json'
if($resolved.kind -ceq 'Gradle'){
    if($resolved.ContainsKey('argumentFile')){$argumentsPath=[IO.Path]::GetFullPath($resolved.argumentFile)}
    if($resolved.ContainsKey('controllerDirectory')){$controller=[IO.Path]::GetFullPath($resolved.controllerDirectory)}
    foreach($path in @($argumentsPath,$controller)){Assert-WorkflowBuildDestination $path;if(Test-Path -LiteralPath $path){throw 'Preserve existing Gradle arguments/controller; select a fresh stage.'}}
}elseif($resolved.kind -cne 'PowerShell'){throw 'Unknown resolved workflow stage kind.'}
$bound=@((Get-BuildRecord $Plan),(Get-BuildRecord $PSCommandPath),(Get-BuildRecord $resolver),(Get-BuildRecord "$PSScriptRoot/Workflow-PlanFunctions.ps1"),(Get-BuildRecord "$PSScriptRoot/Common.ps1"),$resolvedRecord,$resolved.script)
$child=Get-BuildRecord "$PSScriptRoot/Workflow-StepChild.ps1"
$bound+=$child
if($resolved.ContainsKey('externalGradleInit')){$bound+=$resolved.externalGradleInit}
function Assert-WorkflowExecutionInputs {
    foreach($record in $bound){Assert-WorkflowRecord $record}
    Assert-WorkflowSourceSnapshot $root $definition.sourceInputs
}
Assert-WorkflowExecutionInputs
Write-BuildJson (Join-Path $output 'preexecution.json') @{schema='owned-workflow-step-preexecution-v1';mode=$Mode;plan=(Get-BuildRecord $Plan);step=$Step;resolved=$resolvedRecord;bindings=$bound;environment=$resolved.environment;deadlineSeconds=$DeadlineSeconds;controllerDirectory=$controller;gradleArgumentFile=if($resolved.kind -ceq 'Gradle'){$argumentsPath}else{$null};mustRunOutsideGradle=$true;automaticReplay=$false;validationScope='OWNING_SCRIPT_GUARDS_PLUS_DECLARED_OUTPUT_FILES'}
if($Mode -ceq 'IO'){
    Write-BuildJson (Join-Path $output 'result.json') @{schema='owned-workflow-step-result-v1';status='IO_PREPARED';prepared=$true;executed=$false;step=$Step;plan=(Get-BuildRecord $Plan);resolved=$resolvedRecord;nativeProcessesStarted=0;ownedControllersStarted=0;declaredOutputsVerified=$false;coverageGateEvaluated=$false;releaseQualified=$false}
    Write-Output 'WORKFLOW_STEP_PREPARED_IO_NO_NATIVE'
    return
}
$previousEnvironment=@{}
foreach($key in $resolved.environment.Keys){
    if($key -cnotin @('JAVA_HOME','ANDROID_HOME','GRADLE_USER_HOME','JAVA_TOOL_OPTIONS')){throw 'Unexpected workflow environment key.'}
    $previousEnvironment[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
}
try {
    foreach($key in $resolved.environment.Keys){[Environment]::SetEnvironmentVariable($key,[string]$resolved.environment[$key],'Process')}
    Assert-WorkflowExecutionInputs
    $pwsh=(Get-Process -Id $PID).Path
    if($resolved.kind -ceq 'Gradle'){
        Write-BuildJson $argumentsPath $resolved.arguments
        # Direct exact six-argument transport is required by Admit-JacocoController.
        $arguments=@('-NoLogo','-NoProfile','-File',$resolved.script.path,'-ArgumentsFile',$argumentsPath)
    }else{
        $arguments=@('-NoLogo','-NoProfile','-File',$child.path,'-Resolved',$resolvedPath,'-ExpectedResolvedSha256',$resolvedRecord.sha256,'-ExpectedChildSha256',$child.sha256)
    }
    $native=Invoke-VerificationChild $pwsh $arguments $controller $DeadlineSeconds
    if(!$native.passed){throw 'Owned workflow stage failed, timed out or emitted blocking warnings; preserve its actual controller output.'}
    Assert-WorkflowExecutionInputs
    Assert-WorkflowBuildDestination $output
    $outputs=@(foreach($path in $resolved.outputsExpected){if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw ('Declared workflow output was not produced: '+$path)};Get-BuildRecord $path})
    Write-BuildJson (Join-Path $output 'result.json') @{schema='owned-workflow-step-result-v1';status='EXECUTED';passed=$true;executed=$true;step=$Step;plan=(Get-BuildRecord $Plan);resolved=$resolvedRecord;controller=(Get-BuildRecord (Join-Path $controller 'result.json'));outputs=$outputs;ownedControllersStarted=1;descendantProcessScope='OWNING_STAGE_RECEIPTS';declaredOutputsVerified=$true;owningScriptReturnedNormally=$true;validationScope='OWNING_SCRIPT_GUARDS_PLUS_DECLARED_OUTPUT_FILES';coverageGateEvaluated=$false;releaseQualified=$false;automaticReplay=$false}
    Write-Output 'WORKFLOW_STEP_EXECUTED_NATIVE0_DECLARED_OUTPUTS_VERIFIED'
} catch {
    $reason=$_.Exception.Message
    $nativeRecord=if(Test-Path -LiteralPath (Join-Path $controller 'result.json') -PathType Leaf){Get-BuildRecord (Join-Path $controller 'result.json')}else{$null}
    Write-BuildJson (Join-Path $output 'failure.json') @{schema='owned-workflow-step-failure-v1';status='FAILED';passed=$false;step=$Step;reason=$reason;plan=(Get-BuildRecord $Plan);resolved=$resolvedRecord;actualController=$nativeRecord;processReceiptInvented=$false;automaticReplay=$false;releaseQualified=$false}
    throw
} finally {
    foreach($key in $previousEnvironment.Keys){[Environment]::SetEnvironmentVariable($key,$previousEnvironment[$key],'Process')}
}
