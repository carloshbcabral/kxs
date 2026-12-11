param([Parameter(Mandatory)][string]$Collection,[Parameter(Mandatory)][string]$ControllerDirectory,[Parameter(Mandatory)][string]$OutputDirectory)
. (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')
$admitted=Get-EvidenceCollection $Collection $ControllerDirectory
$value = $admitted.value
Write-BuildJson (Join-Path $OutputDirectory 'assessment.json') @{
    schema='packaged-evidence-collection-assessment-v1'; passed=$true
    collection=(Get-BuildRecord $Collection); controller=$admitted.controller; processScope=$admitted.processScope
    nativeTasks=$value.collectorExecutionsInCurrentController; groupsPerEngine=$value.groupsPerEngine; casesPerEngine=$value.casesPerEngine
    ownedClasses=$value.classes; callerSources=$value.callerSources; originResourcesPerProcess=$value.originResourcesPerProcess
    bindings=$admitted.files; reportersExecuted=$false; thresholdsEvaluated=$false; androidExecution='NEX'; privateCoverageResultsTransferred=$false
}
Write-Output 'PACKAGED_EVIDENCE_MATCHED_COLLECTION_IO_PASS_NO_NATIVE_STARTED'
