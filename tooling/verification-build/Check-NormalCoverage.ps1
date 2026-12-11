#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$WorkflowReceipt,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedWorkflowReceiptSha256,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. (Join-Path $PSScriptRoot 'Workflow-PlanFunctions.ps1')
. (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')

$root = $script:VerificationProject
$receiptRecord = Get-WorkflowFileRecord $WorkflowReceipt
if ($receiptRecord.sha256 -cne $ExpectedWorkflowReceiptSha256) { throw 'Explicit coverage workflow receipt pin differs.' }
$receipt = Get-Content -LiteralPath $receiptRecord.path -Raw | ConvertFrom-Json -AsHashtable
if ($receipt.schema -cne 'owned-workflow-step-result-v1' -or $receipt.status -cne 'EXECUTED' -or
    $receipt.step -cne 'aggregate-normal' -or !$receipt.passed -or !$receipt.executed -or
    !$receipt.owningScriptReturnedNormally -or !$receipt.declaredOutputsVerified -or $receipt.outputs.Count -ne 1) {
    throw 'An executed normal coverage aggregate workflow receipt is required.'
}
foreach ($record in @($receipt.plan, $receipt.resolved, $receipt.controller, $receipt.outputs[0])) {
    Assert-WorkflowRecord $record
}
$plan = Get-Content -LiteralPath $receipt.plan.path -Raw | ConvertFrom-Json -AsHashtable
if ($plan.schema -cne 'source-verification-completion-plan-v1' -or !$plan.freshModeOnly -or
    $plan.sourceArchivesAllowed -or $plan.reusedApprovalsAllowed -or $plan.unchangedEvidenceFactsReused -or
    [IO.Path]::GetFullPath($plan.checkoutRoot) -ine $root) {
    throw 'Coverage must come from the fresh normal workflow in this checkout.'
}
Assert-WorkflowRecord $plan.phase1Plan
foreach ($record in $plan.toolPrerequisites) { Assert-WorkflowRecord $record }
Assert-WorkflowSourceSnapshot $root $plan.sourceInputs

$stages = @($plan.steps | Where-Object id -CEQ 'aggregate-normal')
$resolved = Get-Content -LiteralPath $receipt.resolved.path -Raw | ConvertFrom-Json -AsHashtable
$reader = Get-WorkflowFileRecord (Join-Path $PSScriptRoot 'Verify-NormalCoverageAggregate.ps1')
if ($stages.Count -ne 1 -or $stages[0].kind -cne 'PowerShell' -or
    $resolved.schema -cne 'resolved-source-verification-completion-step-v1' -or
    $resolved.step -cne 'aggregate-normal' -or $resolved.kind -cne 'PowerShell' -or
    $resolved.plan.path -ine $receipt.plan.path -or $resolved.plan.sha256 -cne $receipt.plan.sha256 -or
    $resolved.workingDirectory -ine $root -or $resolved.script.path -ine $reader.path -or
    $resolved.script.sha256 -cne $reader.sha256 -or $stages[0].script.sha256 -cne $reader.sha256) {
    throw 'The executed aggregate recipe differs from the current normal reader.'
}
$parameters = $resolved.parameters
foreach ($name in @('CoreReadback', 'ExpectedCoreReadbackSha256', 'EvidenceReadback',
        'ExpectedEvidenceReadbackSha256', 'EvidenceControls', 'ExpectedEvidenceControlsSha256', 'OutputDirectory')) {
    if (!$parameters.Contains($name) -or $parameters[$name] -cne (Resolve-WorkflowParameter $stages[0].parameters[$name] $root)) {
        throw 'The aggregate inputs differ from the executed workflow recipe.'
    }
}
$saved = $receipt.outputs[0]
if ([IO.Path]::GetFullPath((Join-Path $parameters.OutputDirectory 'result.json')) -ine $saved.path) {
    throw 'The workflow output differs from the executed aggregate recipe.'
}
$controller = Get-Content -LiteralPath $receipt.controller.path -Raw | ConvertFrom-Json -AsHashtable
if (!$controller.passed -or $controller.nativeExit -ne 0 -or !$controller.exited -or $controller.timedOut -or
    $controller.warnings.Count -ne 0 -or $controller.stdout -cnotmatch '(?m)^NORMAL_THREE_MODULE_COVERAGE_AGGREGATE_PASSED\r?$') {
    throw 'A successful owned aggregate controller is required.'
}

$core = Get-Content -LiteralPath $parameters.CoreReadback -Raw | ConvertFrom-Json -AsHashtable
$evidence = Get-Content -LiteralPath $parameters.EvidenceReadback -Raw | ConvertFrom-Json -AsHashtable
$evidenceStages = @($plan.steps | Where-Object id -CEQ 'read-evidence-gradle-coverage')
if ($core.coreAssessment.path -ine $plan.collectionAssessment -or $evidenceStages.Count -ne 1) {
    throw 'The readbacks must belong to this normal collection.'
}
$evidenceRecipe = $evidenceStages[0].parameters
$collection = Get-WorkflowFileRecord $evidenceRecipe.Collection
if (@($evidence.bindings | Where-Object { $_.path -ieq $collection.path -and $_.sha256 -ceq $collection.sha256 }).Count -ne 1) {
    throw 'The evidence readback must bind the current normal collection.'
}
$null = Get-EvidenceCollection $collection.path $evidenceRecipe.ControllerDirectory

$parameters.OutputDirectory = $OutputDirectory
& $reader.path @parameters
Assert-WorkflowSourceSnapshot $root $plan.sourceInputs
$original = [Text.Json.Nodes.JsonNode]::Parse([IO.File]::ReadAllText($saved.path))
$current = [Text.Json.Nodes.JsonNode]::Parse([IO.File]::ReadAllText((Join-Path $OutputDirectory 'result.json')))
if (![Text.Json.Nodes.JsonNode]::DeepEquals($original, $current)) {
    throw 'The current readback differs from the admitted normal aggregate.'
}
Write-Output 'CURRENT_CHECKOUT_NORMAL_COVERAGE_PASSED'
