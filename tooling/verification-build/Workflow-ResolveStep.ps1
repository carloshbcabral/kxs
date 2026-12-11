#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Plan,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedPlanSha256,
    [Parameter(Mandatory)][string]$Step,
    [Parameter(Mandatory)][string]$OutputPath
)
. (Join-Path $PSScriptRoot 'Workflow-PlanFunctions.ps1')
if((Get-WorkflowFileRecord $Plan).sha256 -cne $ExpectedPlanSha256){throw 'Frozen workflow plan hash differs.'}
$value=Get-Content -LiteralPath $Plan -Raw|ConvertFrom-Json -AsHashtable
if($value.schema -cne 'source-checkout-workflow-plan-v1' -or $value.nativeProcessesStarted -ne 0 -or $value.copiedReceiptsAccepted -or $value.fullExecuted -or $value.releaseQualified){throw 'Source-checkout workflow preparation required.'}
foreach($record in @($value.jdkRelease,$value.androidPlatform,$value.androidPlatformProperties)+@($value.sourceInputs)){Assert-WorkflowRecord $record}
$inventory=Get-WorkflowSourceInventory $value.checkoutRoot
if($inventory.files.Count -ne $value.sourceInputs.Count){throw 'Source checkout membership changed after preparation.'}
$stepRows=@($value.steps|Where-Object id -CEQ $Step)
if($stepRows.Count -ne 1){throw 'Expected one explicitly named prepared stage.'}
$selected=$stepRows[0];Assert-WorkflowRecord $selected.script
foreach($path in $selected.requires){if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw ('Workflow prerequisite not produced yet: '+$path)}}
foreach($path in $selected.mustNotExist){if(Test-Path -LiteralPath $path){throw ('Preserve previous stage output; choose a new source checkout/attempt: '+$path)}}
$resolved=[ordered]@{}
if($selected.kind -ceq 'PowerShell'){
    foreach($key in $selected.parameters.Keys){$resolved[$key]=Resolve-WorkflowParameter $selected.parameters[$key] $value.checkoutRoot}
}elseif($selected.kind -cne 'Gradle'){throw 'Unknown workflow stage kind.'}
$result=@{schema='resolved-source-workflow-step-v1';step=$Step;kind=$selected.kind;script=$selected.script;parameters=$resolved;environment=$value.environment;workingDirectory=$value.checkoutRoot;plan=Get-WorkflowFileRecord $Plan;sourceOnlyAtPreparation=$value.sourceOnlyAtPreparation;nativeProcessesStarted=0;outputsExpected=$selected.outputs;acceptance=$selected.acceptance;validationMustUseActualStageOutcome=$true}
if($value.ContainsKey('externalGradleInit') -and $value.externalGradleInit.path -cin $selected.requires){
    Assert-WorkflowRecord $value.externalGradleInit
    $result.externalGradleInit=$value.externalGradleInit
}
if($selected.kind -ceq 'Gradle'){$result.arguments=$selected.arguments}
$destination=[IO.Path]::GetFullPath($OutputPath)
$prefix=[IO.Path]::GetFullPath((Join-Path $value.checkoutRoot 'build')).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
if(!$destination.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $destination)){throw 'Use a new resolved argument file within this checkout build/.'}
[void][IO.Directory]::CreateDirectory((Split-Path -Parent $destination))
[IO.File]::WriteAllText($destination,($result|ConvertTo-Json -Depth 25)+"`n",[Text.UTF8Encoding]::new($false))
@{resolved=$destination;sha256=(Get-WorkflowFileRecord $destination).sha256;nativeProcessesStarted=0}|ConvertTo-Json
