#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Resolved,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedResolvedSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedChildSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Workflow-PlanFunctions.ps1')
if((Get-WorkflowFileRecord $PSCommandPath).sha256 -cne $ExpectedChildSha256 -or (Get-WorkflowFileRecord $Resolved).sha256 -cne $ExpectedResolvedSha256){throw 'Typed workflow child/source argument pin differs.'}
$value=Get-Content -LiteralPath $Resolved -Raw|ConvertFrom-Json -AsHashtable
if($value.schema -cnotin @('resolved-source-workflow-step-v1','resolved-source-verification-completion-step-v1') -or $value.kind -cne 'PowerShell' -or $value.nativeProcessesStarted -ne 0 -or $value.parameters -isnot [Collections.IDictionary]){throw 'Resolved PowerShell workflow parameters required.'}
$root=[IO.Path]::GetFullPath('../..',$PSScriptRoot)
if(![string]::Equals($root,[IO.Path]::GetFullPath($value.workingDirectory),[StringComparison]::OrdinalIgnoreCase)){throw 'Workflow child must execute from the resolved source checkout.'}
Assert-WorkflowRecord $value.plan
Assert-WorkflowRecord $value.script
$prefix=$root.TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
if(![IO.Path]::GetFullPath($value.script.path).StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetExtension($value.script.path) -cne '.ps1'){throw 'Workflow script must belong to the current source checkout.'}
$parameters=@{}
foreach($key in $value.parameters.Keys){
    if($key -cnotmatch '^[A-Za-z][A-Za-z0-9]*$'){throw 'Invalid typed workflow parameter name.'}
    $item=$value.parameters[$key]
    $items=if($item -is [array]){@($item)}else{,@($item)}
    foreach($entry in $items){if($entry -isnot [string] -and $entry -isnot [bool] -and $entry -isnot [int] -and $entry -isnot [long]){throw 'Only resolved scalar values or scalar arrays are supported.'}}
    $parameters[$key]=$item
}
Push-Location -LiteralPath $root
try {
    # Splat the actual JSON array values; never pass arrays through native -File string parsing.
    & $value.script.path @parameters
    if(!$?){throw 'Owning workflow script did not return successfully.'}
} finally {Pop-Location}
