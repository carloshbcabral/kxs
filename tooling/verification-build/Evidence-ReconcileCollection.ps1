param(
    [Parameter(Mandatory)][string]$OriginalAdmission,
    [Parameter(Mandatory)][string]$CallerManifest,
    [Parameter(Mandatory)][string]$CompileReceipt,
    [Parameter(Mandatory)][string]$PrimaryReceipt,
    [Parameter(Mandatory)][string]$OriginBinding,
    [Parameter(Mandatory)][string]$ContinuationControllerDirectory,
    [Parameter(Mandatory)][string]$AttemptDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')
$manifest=Get-EvidenceInputs $CallerManifest
$old=Get-Content -LiteralPath $OriginalAdmission -Raw|ConvertFrom-Json -AsHashtable
if($old.schema -cne 'evidence-collector-origin-lines-io-admission-v1' -or !$old.passed -or $old.originalControllerExit -ne 1 -or $old.originalTaskReceiptExisted -or !$old.orderedOrdinalTuplesEqual -or $old.newNativeProcesses -ne 0){throw 'Explicit original newline-only IO admission is required.'}
foreach($key in @('originalController','originalLaunch','originalStdout','originalStderr','originalRecipe','expectedOrigin','observedOrigin','trace','report','log','derivedReceipt')){Assert-EvidenceRecord $old[$key]}
$native=Assert-EvidenceNativeController $ContinuationControllerDirectory $true
$tasks=@($native.stdout -split '\r?\n'|Where-Object {$_ -cmatch '^> Task :evidence-verification:run[A-Z].*Contracts(?:IntelliJ)?(?: |$)'})
if($tasks.Count -ne 16 -or @($tasks|Where-Object {$_ -ceq '> Task :evidence-verification:runIntegrationContracts SKIPPED'}).Count -ne 1 -or @($tasks|Where-Object {$_ -cmatch ' (?:UP-TO-DATE|NO-SOURCE|FROM-CACHE|FAILED)$'}).Count -ne 0){throw 'Continuation must preserve one skipped admitted task and15actual executed tasks.'}
$value=@{identity=$manifest.identity;artifact=$manifest.productArtifact;callerManifest=(Get-BuildRecord $CallerManifest);compileReceipt=(Get-BuildRecord $CompileReceipt);primaryReceipt=(Get-BuildRecord $PrimaryReceipt);originBinding=(Get-BuildRecord $OriginBinding)}
$state=Get-EvidenceCollectionState $manifest $value (Read-EvidenceProperties $manifest.identity.path)
$receipt=Read-EvidenceProperties $old.derivedReceipt.path
foreach($key in $state.Keys){if($key -cnotin @('buildScriptSha256','harnessTreeSha256')){foreach($prefix in @('before.','after.')){if($receipt[$prefix+$key] -cne $state[$key]){throw 'Another derived first-receipt input changed; reconciliation refused.'}}}}
if($receipt['before.harnessTreeSha256'] -cne (Get-EvidenceTreeHash $manifest.sourceInputs $script:VerificationProject) -or $receipt['after.harnessTreeSha256'] -cne $receipt['before.harnessTreeSha256']){throw 'Original derived receipt did not contain the diagnosed compiler63-only hash.'}
$harness=@(@('evidence-verification/src/main/kotlin','verification/src/main/kotlin/kotlinxmlsigner/verification/coverage')|ForEach-Object {Get-ChildItem -LiteralPath (Join-Path $script:VerificationProject $_) -Recurse -File -Filter '*.kt'|ForEach-Object {Get-BuildRecord $_.FullName}})
if($harness.Count -ne 68){throw 'Original allSource identity must have63compiler inputs plus5excluded RAW sources.'}
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(Test-Path -LiteralPath $output){throw 'Preserve the previous collection reconciliation.'}
[void][IO.Directory]::CreateDirectory($output)
$corrected=[Collections.Generic.SortedDictionary[string,string]]::new([StringComparer]::Ordinal)
foreach($key in $receipt.Keys){$corrected.Add($key,$receipt[$key])}
foreach($prefix in @('before.','after.')){$corrected[$prefix+'harnessTreeSha256']=$state.harnessTreeSha256}
$receiptPath=Join-Path $output 'derived-first-receipt.properties'
[IO.File]::WriteAllText($receiptPath,((@($corrected.GetEnumerator()|ForEach-Object {$_.Key+'='+$_.Value}) -join "`n")+"`n"),[Text.UTF8Encoding]::new($false))
$old.originalDerivedReceipt=$old.derivedReceipt;$old.derivedReceipt=Get-BuildRecord $receiptPath;$old.state.harnessTreeSha256=$state.harnessTreeSha256
$old.supersededAdmission=Get-BuildRecord $OriginalAdmission
$old.derivationCorrection='Original recipe allSource hash includes68source files; compiler inputs remain exactly63. Five RAW files are identity-only, uncompiled and unexecuted.'
Write-BuildJson "$output/admission.json" $old
foreach($engine in @('intellij','jacoco')){
    $rows=@(Get-ChildItem -LiteralPath "$AttemptDirectory/$engine/receipts" -File -Filter '*.properties')
    if($rows.Count -ne 8){throw 'Exactly eight original evidence receipts are required per engine.'}
    $value[$engine]=@($rows|ForEach-Object {
        $path=if($_.FullName -ceq (Get-Content -LiteralPath $OriginalAdmission -Raw|ConvertFrom-Json -AsHashtable).derivedReceipt.path){$receiptPath}else{$_.FullName}
        $fields=Read-EvidenceProperties $path
        @{receipt=(Get-BuildRecord $path);matrix=$fields.corpus;cases=[int]$fields.caseCount;trace=(Get-BuildRecord $fields.data);report=(Get-BuildRecord $fields.report);origin=(Get-BuildRecord $fields.runtimeResource)}
    })
}
$reconciliation=@{schema='packaged-evidence-collection-reconciliation-v1';passed=$true;status='IO_RECONCILED';correction='DERIVED_FIRST_RECEIPT_HARNESS_ALLSOURCE68_VERSUS_COMPILER63_ONLY';originalControllerExit=1;originalControllerExitRewritten=$false;originalController=(Get-BuildRecord "$ContinuationControllerDirectory/result.json");firstController=$old.originalController;supersededAdmission=(Get-BuildRecord $OriginalAdmission);correctedAdmission=(Get-BuildRecord "$output/admission.json");originalDerivedReceipt=$old.originalDerivedReceipt;correctedDerivedReceipt=$old.derivedReceipt;recipeUnchangedDuringNativeContinuation=$true;originalTaskReceiptExisted=$false;stateProvenance=$old.beforeStateProvenance;harnessIdentitySources=$harness;compilerSources=63;identityOnlyRawSources=5;rawSourcesCompiled=$false;rawCasesExecuted=$false;newNativeProcesses=0;newWorkloads=0;nativeTaskExits=16;nativeTaskFailures=0;parentReceiptsRewritten=$false}
Write-BuildJson "$output/reconciliation.json" $reconciliation
$value.schema='packaged-evidence-matched-collection-v1';$value.passed=$true;$value.status='IO_RECONCILED';$value.classes=92;$value.sourceFiles=41;$value.callerSources=63;$value.groupsPerEngine=8;$value.casesPerEngine=412;$value.nativeCollectorExecutions=16;$value.collectorExecutionsInCurrentController=15;$value.reusedCollectorAdmission=Get-BuildRecord "$output/admission.json";$value.reconciliation=Get-BuildRecord "$output/reconciliation.json";$value.runtimeLibraries=$manifest.artifact.runtimeLibraries;$value.originResourcesPerProcess=92;$value.originPositiveAndWrongHashControlsPassed=$true;$value.reportersExecuted=$false;$value.thresholdsEvaluated=$false;$value.androidExecution='NEX';$value.privateCoverageResultsTransferred=$false;$value.releaseQualified=$false
Write-BuildJson "$output/collection.json" $value
$assessment=Get-EvidenceCollection "$output/collection.json" $ContinuationControllerDirectory
Write-BuildJson "$output/assessment.json" @{schema='packaged-evidence-collection-assessment-v1';passed=$true;status='IO_RECONCILED';collection=(Get-BuildRecord "$output/collection.json");controller=$assessment.controller;originalControllerExit=1;originalControllerExitRewritten=$false;firstController=$old.originalController;nativeTasks=16;groupsPerEngine=8;casesPerEngine=412;actualAarClasses=92;callerSources=63;identityOnlyRawSources=5;originResourcesPerProcess=92;newNativeProcesses=0;newWorkloads=0;bindings=$assessment.files;thresholdsEvaluated=$false}
Write-Output 'EVIDENCE412_COLLECTION16_NATIVE0_IO_RECONCILED_BOTH_PARENT1_PRESERVED_NO_REPLAY'
