param(
    [Parameter(Mandatory)][string]$Collection,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCollectionSha256,
    [Parameter(Mandatory)][string]$ControllerDirectory,
    [Parameter(Mandatory)][string]$CurrentCallerManifest,
    [string]$OutputDirectory,
    [switch]$Inspect
)
. (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')
$collectionRecord=Get-BuildRecord $Collection
if($collectionRecord.sha256 -cne $ExpectedCollectionSha256){throw 'EVIDENCE_REUSE_COLLECTION_PIN'}
# Original receipts/paths remain untouched. Missing or changed original inputs reject; there is
# no archive fallback, relocated-record rebinding, new parent or automatic workload rerun.
$admitted=Get-EvidenceCollection $Collection $ControllerDirectory
if(($admitted.value.ContainsKey('status') -and $admitted.value.status -ceq 'IO_RECONCILED') -or !$admitted.native.passed -or $admitted.native.nativeExit -ne 0){throw 'EVIDENCE_REUSE_ORIGINAL_PARENT0_REQUIRED'}
$current=Get-EvidenceInputs $CurrentCallerManifest
function Assert-UnchangedEvidenceSet($Old,$New,[string]$Name,[string]$Key){
    if($Old.Count -ne $New.Count){throw ('EVIDENCE_REUSE_'+$Name+'_MEMBERSHIP')}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($record in $Old){
        $id=[string]$record.$Key;$match=@($New|Where-Object { [string]::Equals([string]$_.$Key,$id,[StringComparison]::OrdinalIgnoreCase) })
        if(!$seen.Add($id) -or $match.Count -ne 1 -or $record.sha256 -cne $match[0].sha256 -or $record.bytes -ne $match[0].bytes){throw ('EVIDENCE_REUSE_'+$Name+'_BYTES')}
    }
}
Assert-UnchangedEvidenceSet @($admitted.manifest.artifact.measuredClasses) @($current.artifact.measuredClasses) 'OWNED92' 'relativePath'
Assert-UnchangedEvidenceSet @($admitted.manifest.artifact.sourceInputs) @($current.artifact.sourceInputs) 'SOURCE41' 'path'
Assert-UnchangedEvidenceSet @($admitted.manifest.sourceInputs) @($current.sourceInputs) 'CALLER63' 'path'
Assert-UnchangedEvidenceSet @($admitted.manifest.resources) @($current.resources) 'CALLER_CLASSES' 'resource'
Assert-UnchangedEvidenceSet @($admitted.manifest.artifact.runtimeLibraries|ForEach-Object implementation) @($current.artifact.runtimeLibraries|ForEach-Object implementation) 'RUNTIME6' 'path'
foreach($name in @('registry','testInputs','identity')){if($admitted.manifest.$name.sha256 -cne $current.$name.sha256 -or $admitted.manifest.$name.bytes -ne $current.$name.bytes){throw 'EVIDENCE_REUSE_TEST_OR_IDENTITY_CHANGED'}}
$origin=Get-Content -LiteralPath $admitted.value.originBinding.path -Raw|ConvertFrom-Json -AsHashtable
Assert-EvidenceRecord $origin.preparation
$preparation=Get-Content -LiteralPath $origin.preparation.path -Raw|ConvertFrom-Json -AsHashtable
if($preparation.sources.Count -ne 2){throw 'EVIDENCE_REUSE_ORIGIN_SOURCE_SET'}
$adapterProof=@(foreach($name in @('kxscoverageguard/RuntimeGuard.java','kxscoverageqa/RuntimeResourceManifest.java')){
    $original=Join-Path "$script:VerificationProject/tooling/verification-audit/origin/src" $name
    $text=[IO.File]::ReadAllText($original);$count=if($name.StartsWith('kxscoverageguard/')){2}else{1}
    if([regex]::Matches($text,'(?<![0-9])350(?![0-9])').Count -ne $count -or [regex]::Matches($text,[regex]::Escape('342+8')).Count -ne 1 -or $text -cmatch '(?<![0-9])92(?![0-9])'){throw 'EVIDENCE_REUSE_CURRENT_ORIGIN_ADAPTER_REVIEW_REQUIRED'}
    $derived=$text.Replace('350','92').Replace('342+8','92')
    if($derived.Replace('Expected exact92 resource scope.','Expected exact342+8 resource scope.').Replace('92','350') -cne $text){throw 'EVIDENCE_REUSE_CURRENT_ORIGIN_NOT_REVERSIBLE'}
    $old=@($preparation.sources|Where-Object {$_.derived.path.Replace([char]92,[char]47).EndsWith('/'+$name,[StringComparison]::Ordinal)})
    if($old.Count -ne 1){throw 'EVIDENCE_REUSE_OLD_DERIVED_SOURCE_SET'}
    Assert-EvidenceRecord $old[0].derived
    $hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($derived))).ToLowerInvariant()
    if($hash -cne $old[0].derived.sha256 -or [Text.Encoding]::UTF8.GetByteCount($derived) -ne $old[0].derived.bytes){throw 'EVIDENCE_REUSE_EFFECTIVE92_AGENT_ALGORITHM_CHANGED'}
    @{currentOriginal=(Get-BuildRecord $original);unchangedEffective92Source=$old[0].derived;inverseRestoresCurrentOriginal=$true;effectiveSourceBytesEqual=$true}
})
$proof=@{schema='evidence-unchanged-collection-reuse-admission-v1';passed=$true;collection=$collectionRecord;controller=$admitted.controller;currentCallerManifest=(Get-BuildRecord $CurrentCallerManifest);originalCallerManifest=$admitted.value.callerManifest;ownedClasses=92;sourceFiles=41;callerSources=63;runtimeLibraries=6;groupsPerEngine=8;casesPerEngine=412;originalNativeTasks=16;originalParentExit=0;originalReceiptsModified=$false;sourceRecordsRebound=$false;newNativeProcesses=0;newWorkloads=0;currentOriginScope=350;unchangedEffectiveOriginScope=92;adapterProof=$adapterProof;bindings=$admitted.files;currentReportingAndAggregateGatesStillRequired=$true;currentCoreApprovalTransferred=$false;AndroidQualified=$false;releaseQualified=$false}
if($Inspect){return $proof}
if([string]::IsNullOrWhiteSpace($OutputDirectory)){throw 'EVIDENCE_REUSE_NEW_OUTPUT_REQUIRED'}
Write-BuildJson (Join-Path $OutputDirectory 'result.json') $proof
$proof|ConvertTo-Json -Depth 20
