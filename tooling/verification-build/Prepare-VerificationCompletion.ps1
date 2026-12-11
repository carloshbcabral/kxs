#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Phase1Plan,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPhase1PlanSha256,
    [Parameter(Mandatory)][string]$FormatterExecutable,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$ExistingEvidenceCollection,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedExistingEvidenceCollectionSha256,
    [string]$ExistingEvidenceControllerDirectory,
    [string]$FreshEvidenceReason,
    [string]$ExistingOracleRuntimeManifest,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedExistingOracleRuntimeManifestSha256,
    [ValidatePattern('^attempt-[0-9]{3}$')][string]$Attempt='attempt-001'
)
. (Join-Path $PSScriptRoot 'Workflow-PlanFunctions.ps1')
if((Get-WorkflowFileRecord $Phase1Plan).sha256 -cne $ExpectedPhase1PlanSha256){throw 'Explicit first-phase plan pin differs.'}
$phase1=Get-Content -LiteralPath $Phase1Plan -Raw|ConvertFrom-Json -AsHashtable
if($phase1.schema -cne 'source-checkout-workflow-plan-v1' -or $phase1.copiedReceiptsAccepted -or $phase1.continuation.parameters.Mode -cne 'Normal'){throw 'Current source-checkout first-phase plan with normal continuation required.'}
$root=[IO.Path]::GetFullPath($phase1.checkoutRoot)
function CompletionPath([string]$Relative){[IO.Path]::GetFullPath($Relative,$root)}
function Phase1Step([string]$Id){$rows=@($phase1.steps|Where-Object id -CEQ $Id);if($rows.Count -ne 1){throw 'Required first-phase producer recipe is missing or duplicated.'};return $rows[0]}
foreach($record in @($phase1.jdkRelease,$phase1.androidPlatform,$phase1.androidPlatformProperties)){Assert-WorkflowRecord $record}
$gradleInit=$null
$gradleInitArguments=@()
$gradleInitPrerequisites=@()
$callerProducer=(Phase1Step 'build-final-callers').parameters
if($phase1.ContainsKey('externalGradleInit')){
    $gradleInit=$phase1.externalGradleInit
    if($null -eq $gradleInit -or ![IO.Path]::IsPathFullyQualified($gradleInit.path) -or
       $gradleInit.sha256 -cnotmatch '^[a-f0-9]{64}$' -or $gradleInit.bytes -le 0){
        throw 'First-phase external Gradle init file identity is invalid.'
    }
    Assert-WorkflowRecord $gradleInit
    if(!$callerProducer.ContainsKey('GradleInitScript') -or !$callerProducer.ContainsKey('ExpectedGradleInitSha256') -or
       $callerProducer.GradleInitScript -cne $gradleInit.path -or $callerProducer.ExpectedGradleInitSha256 -cne $gradleInit.sha256){
        throw 'The first-phase Gradle mirror differs from the final caller producer.'
    }
    $gradleInitArguments=@('--init-script',$gradleInit.path)
    $gradleInitPrerequisites=@($gradleInit.path)
}elseif($callerProducer.ContainsKey('GradleInitScript') -or $callerProducer.ContainsKey('ExpectedGradleInitSha256')){
    throw 'The first-phase plan omits the external Gradle init used by the final callers.'
}
$formatter=Get-WorkflowFileRecord $FormatterExecutable
$formatterPolicy=Get-Content -LiteralPath (CompletionPath 'tooling/formatter/manifest.json') -Raw|ConvertFrom-Json -AsHashtable
if($formatter.sha256 -cne $formatterPolicy.executableSha256){throw 'Explicit native formatter differs from the checked-in pin.'}
$base=CompletionPath "build/verification-completion/$Attempt"
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(!$output.StartsWith(((CompletionPath 'build').TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $output)){throw 'Use a new completion-plan directory within the selected checkout build/.'}
$fullParameters=$phase1.continuation.parameters
$inputs=$fullParameters.Inputs
$export=Phase1Step 'export-runner-inputs'
$collection=[IO.Path]::GetFullPath('full/'+$fullParameters.Attempt,$export.parameters.OutputRoot)
$assessment=Join-Path $collection 'assessment-owned.json'
$coverageTools=CompletionPath 'verification/build/reports/coverage-tool-inputs.json'
$jacoco="$base/core-jacoco"
$coreReport="$base/core-report"
$evidenceReportDirectory='packaged-evidence-pkix'
$evidenceScopesPath=CompletionPath 'evidence-verification/artifact-scopes.json'
if(Test-Path -LiteralPath $evidenceScopesPath -PathType Leaf){
    $evidenceScopes=Get-Content -LiteralPath $evidenceScopesPath -Raw|ConvertFrom-Json -AsHashtable
    $evidenceBuildSource=[IO.File]::ReadAllText((CompletionPath 'evidence-core/build.gradle.kts'))
    $declaredVersion=[regex]::Matches($evidenceBuildSource,'(?m)^version = "([A-Za-z0-9_.-]+)"\r?$')
    if($evidenceScopes.schema -cne 'evidence-artifact-scopes-v1' -or $declaredVersion.Count -ne 1){throw 'Expected one explicit evidence artifact scope and version.'}
    $version=$declaredVersion[0].Groups[1].Value
    if(!$evidenceScopes.versions.ContainsKey($version)){throw 'The evidence artifact has no declared completion scope.'}
    $evidenceReportDirectory=$evidenceScopes.versions[$version].reportDirectory
    if($evidenceReportDirectory -cnotmatch '^[A-Za-z0-9_-]+$'){throw 'Invalid evidence report directory in artifact scope.'}
}
$evidenceInputs=CompletionPath "evidence-verification/build/reports/$evidenceReportDirectory/$Attempt/inputs.json"
$evidenceBuild="$base/evidence-build"
$evidenceCompile="$base/evidence-compile/compile.json"
$evidencePrimary="$base/evidence-primary/primary.json"
$evidenceOrigin="$base/evidence-origin/binding.json"
$evidenceCollect="$base/evidence-collection"
$evidenceRun=CompletionPath "evidence-verification/build/packaged-coverage/$Attempt"
$evidencePreparation="$base/evidence-report-preparation/preparation.json"
$evidenceReport="$base/evidence-report"
$oracle=CompletionPath "development/interop-verification/build/completion-$Attempt"
$coreScopeRecord=$null
$coreScopeArguments=@()
$registryPath=CompletionPath 'verification/test-inputs/registry.json'
$expectedGroups=37
$originCount=354
$aggregateCoreClasses=342
if($phase1.ContainsKey('coreCoverageScope')){
    $coreScopeRecord=$phase1.coreCoverageScope
    Assert-WorkflowRecord $coreScopeRecord
    $scope=Get-Content -LiteralPath $coreScopeRecord.path -Raw|ConvertFrom-Json
    if($scope.schema -cne 'opc-core-coverage-scope-v1' -or $scope.scope -cne 'OpcCore' -or
        $scope.attempt -cnotmatch '^attempt-[0-9]{3}$' -or $scope.qualified -ne $false){
        throw 'Invalid numbered core coverage scope.'
    }
    $scopeDirectory=CompletionPath "build/core-verification/$($scope.attempt)/scope"
    $registryPath=Join-Path $scopeDirectory 'registry.json'
    if($coreScopeRecord.path -ine (Join-Path $scopeDirectory 'scope.json') -or $scope.registry.path -ine $registryPath -or
        !$export.parameters.ContainsKey('CoverageScope') -or !$export.parameters.ContainsKey('ExpectedCoverageScopeSha256') -or
        $export.parameters.CoverageScope -ine $coreScopeRecord.path -or $export.parameters.ExpectedCoverageScopeSha256 -cne $coreScopeRecord.sha256){
        throw 'Numbered scope differs from the first-phase runner input recipe.'
    }
    Assert-WorkflowRecord $scope.registry
    $coreScopeArguments=@("-PcoreVerificationAttempt=$($scope.attempt)","-PcoreVerificationScopeSha256=$($coreScopeRecord.sha256)")
    . (CompletionPath 'tooling/verification-runner/Checks.ps1')
    $workload=Get-OpcCoverageWorkload $scope
    $expectedGroups=$workload.groups
    $originCount=$workload.productShape.resources
    $aggregateCoreClasses=$workload.productShape.productClasses
}
if(Test-Path -LiteralPath $inputs -PathType Leaf){
    $runnerInputs=Get-Content -LiteralPath $inputs -Raw|ConvertFrom-Json -AsHashtable
    if($null -ne $coreScopeRecord){
        if(!$runnerInputs.ContainsKey('coverageScope')){throw 'Current runner inputs do not bind the numbered core scope.'}
        $selectedScope=$runnerInputs.coverageScope
        Assert-WorkflowRecord $selectedScope
        if($selectedScope.path -ine $coreScopeRecord.path -or $selectedScope.sha256 -cne $coreScopeRecord.sha256 -or
            $runnerInputs.registry.path -ine $registryPath -or $runnerInputs.registry.sha256 -cne $scope.registry.sha256){
            throw 'Current runner inputs differ from the selected core scope.'
        }
    }elseif($runnerInputs.ContainsKey('coverageScope')){
        throw 'The phase-one plan omits the numbered scope selected by the current runner inputs.'
    }
}
$registry=Get-Content -LiteralPath $registryPath -Raw|ConvertFrom-Json -AsHashtable
if($registry.groups.Count -ne $expectedGroups){throw 'Current registry group count differs from the selected coverage scope.'}
$vendorGroup=$registry.groups[0].group
$vendorIdentity=Join-Path $export.parameters.IdentityDirectory 'vendor.identity'
$strict=@('--offline','--no-daemon','--no-build-cache','--max-workers=1','--console=plain','--warning-mode=fail','--dependency-verification=strict')
$reuseEvidence = ![string]::IsNullOrWhiteSpace($ExistingEvidenceCollection)
if($reuseEvidence){
    if($phase1.sourceOnlyAtPreparation -or [string]::IsNullOrWhiteSpace($ExistingEvidenceControllerDirectory) -or $ExpectedExistingEvidenceCollectionSha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Existing-evidence reuse requires an inspected development checkout and explicit original collection/controller/pin.'}
    $evidenceRun=Split-Path -Parent ([IO.Path]::GetFullPath($ExistingEvidenceCollection))
    $evidenceController=[IO.Path]::GetFullPath($ExistingEvidenceControllerDirectory)
    if((Split-Path -Leaf $ExistingEvidenceCollection) -cne 'collection.json'){throw 'Existing evidence must be the original producer collection.json.'}
    # Fail before the expensive Full if original records or unchanged module/source guards cannot be reopened.
    $evidenceReuseReadiness=& (CompletionPath 'tooling/verification-build/Evidence-AdmitReuseCollection.ps1') -Collection $ExistingEvidenceCollection -ExpectedCollectionSha256 $ExpectedExistingEvidenceCollectionSha256 -ControllerDirectory $evidenceController -CurrentCallerManifest $evidenceInputs -Inspect
} else {
    if($ExpectedExistingEvidenceCollectionSha256 -or $ExistingEvidenceControllerDirectory){throw 'Incomplete existing-evidence reuse parameters.'}
    if(!$phase1.sourceOnlyAtPreparation -and [string]::IsNullOrWhiteSpace($FreshEvidenceReason)){throw 'Development completion requires explicit reusable evidence inputs or a documented reason for fresh collection.'}
    $evidenceController="$evidenceCollect/controller"
    $evidenceReuseReadiness=$null
}
$oracleRuntime="$oracle/quality/runtime.json"
$oracleQualityResult="$oracle/quality/result.json"
$reuseOracle=![string]::IsNullOrWhiteSpace($ExistingOracleRuntimeManifest)
if($reuseOracle){
    if($phase1.sourceOnlyAtPreparation -or $ExpectedExistingOracleRuntimeManifestSha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Explicit existing formal runtime reuse requires an inspected development checkout and pin.'}
    . (CompletionPath 'tooling/verification-build/Interop-EnvelopingCollectionChecks.ps1')
    $compilerInputs=CompletionPath 'development/interop-verification/build/reports/interop-compiler-inputs.json'
    $oracleReuseReadiness=Get-InteropEnvelopingCompilerState $compilerInputs (Get-WorkflowFileRecord $compilerInputs).sha256 $ExistingOracleRuntimeManifest $ExpectedExistingOracleRuntimeManifestSha256
    if($null -eq $oracleReuseReadiness.quality -or !$oracleReuseReadiness.quality.formalQualityPassed){throw 'Current closed11/44/2 formal runtime required.'}
    $oracleRuntime=[IO.Path]::GetFullPath($ExistingOracleRuntimeManifest)
    $oracleQualityResult=Join-Path (Split-Path -Parent $oracleRuntime) 'result.json'
    $null=Get-WorkflowFileRecord $oracleQualityResult
}else{
    if($ExpectedExistingOracleRuntimeManifestSha256){throw 'Incomplete existing formal runtime pin.'}
    $oracleReuseReadiness=$null
}
$steps=[Collections.Generic.List[object]]::new()
function AddCompletionScript([string]$Id,[string]$Script,$Parameters,[string[]]$Requires,[string[]]$Absent,[string[]]$Outputs,[string]$Acceptance){$steps.Add(@{id=$Id;kind='PowerShell';script=(Get-WorkflowFileRecord (CompletionPath $Script));parameters=$Parameters;requires=$Requires;mustNotExist=$Absent;outputs=$Outputs;acceptance=$Acceptance})}
function AddCompletionGradle([string]$Id,[string[]]$Arguments,[string]$ArgumentsPath,[string]$Controller,[string[]]$Requires,[string[]]$Absent,[string[]]$Outputs,[string]$Acceptance){$steps.Add(@{id=$Id;kind='Gradle';script=(Get-WorkflowFileRecord (CompletionPath 'tooling/verification-build/Gradle-Child.ps1'));arguments=$Arguments+$gradleInitArguments;argumentFile=$ArgumentsPath;controllerDirectory=$Controller;launcherProfile='CURRENT_PWSH_-NoLogo_-NoProfile_-File_GRADLE_CHILD_-ArgumentsFile_JSON';requires=$Requires+$gradleInitPrerequisites;mustNotExist=$Absent;outputs=$Outputs;acceptance=$Acceptance})}
AddCompletionScript 'full-normal' 'tooling/verification-build/Run-Collection.ps1' $fullParameters @($inputs,$fullParameters.InputControls,$fullParameters.AppendInputControls,(Join-Path (Phase1Step 'native-r70').parameters.OutputDirectory 'result.json'),(Join-Path (Phase1Step 'generate-fixtures').parameters.OutputDirectory 'result.json')) @($collection,$fullParameters.OutputDirectory) @($assessment,(Join-Path $fullParameters.OutputDirectory 'result.json')) "Run $(2*$expectedGroups) owned workload processes, $expectedGroups groups per engine, with $(4*$expectedGroups) module receipts and $originCount protected origins per process. Require the current PC64 and AP8 inputs, all 298 protocol controls, and native parent exit 0."
$r70Directory=(Phase1Step 'build-final-callers').parameters.R70DeclarationDirectory
$r70Receipts=@((Phase1Step 'generate-r70-declaration').outputs)
if([string]::IsNullOrWhiteSpace($r70Directory) -or $r70Receipts.Count -ne 1 -or
   ![string]::Equals([IO.Path]::GetFullPath($r70Receipts[0]),(Join-Path $r70Directory 'declaration-receipt.json'),[StringComparison]::OrdinalIgnoreCase)){
    throw 'The coverage tool export requires the same generated R70 declaration used by the final callers.'
}
$coverageToolsArguments=@(':verification:exportCoverageToolInputs',('-Pr70DeclarationDirectory='+$r70Directory))+$strict+$coreScopeArguments
AddCompletionGradle 'export-coverage-tools' $coverageToolsArguments "$base/coverage-tools/arguments.json" "$base/coverage-tools/controller" @($assessment,$r70Receipts[0]) @("$base/coverage-tools") @($coverageTools) 'Current strict compiler/API inputs for both native reporters, using the same generated R70 declaration as the final callers.'
$jacocoArguments=@(':verification:matchedCoreJacocoReport',':verification:matchedVendorJacocoReport',('-PmatchedCollectionRoot='+$collection),('-PmatchedReportRoot='+$jacoco))+$strict+$coreScopeArguments
AddCompletionGradle 'report-core-jacoco' $jacocoArguments "$jacoco/jacoco-arguments.json" "$jacoco/jacoco-controller" @($assessment,$coverageTools) @($jacoco) @("$jacoco/JACOCO/core.xml","$jacoco/JACOCO/vendor.xml") 'Exact scoped Admit-JacocoController argument profile and jacoco-controller layout. Native task success is separate from numeric gates; no workload dependencies.'
$coreReportParameters=@{Inputs=$inputs;ExpectedInputSha256=@{sha256Of=$inputs};CollectionDirectory=$collection;Assessment=$assessment;CoverageTools=$coverageTools;ExistingJacocoRoot=$jacoco;OutputDirectory=$coreReport;Mode='Execute';CollectionMode='Normal'}
if($null -ne $gradleInit){
    $coreReportParameters.GradleInitScript=$gradleInit.path
    $coreReportParameters.ExpectedGradleInitSha256=$gradleInit.sha256
}
AddCompletionScript 'report-core-normal' 'tooling/verification-build/Report-Coverage.ps1' $coreReportParameters (@($assessment,$coverageTools,"$jacoco/JACOCO/core.xml","$jacoco/JACOCO/vendor.xml")+$gradleInitPrerequisites) @($coreReport) @("$coreReport/result.json") 'Actual IntelliJ core+patch reports;16native integrity controls per engine and IO reporting/ownership/diagnostic controls. Preserve stock JaCoCo misses. No source archive.'
AddCompletionGradle 'export-evidence-inputs' (@(':evidence-verification:exportPackagedEvidenceInputs',('-PevidenceArtifactAttempt='+$Attempt))+$strict) "$evidenceBuild/arguments.json" "$evidenceBuild/controller" @($assessment) @($evidenceBuild) @($evidenceInputs) 'Use the declared release AAR class and source scope and the current caller inventory. Admit a fresh Gradle controller, including an exact up-to-date artifact from the analyzer input export.'
if(!$ExistingEvidenceCollection){
AddCompletionScript 'admit-evidence-build' 'tooling/verification-build/Evidence-AdmitBuild.ps1' @{ControllerDirectory="$evidenceBuild/controller";OutputDirectory="$base/evidence-compile";CallerManifest=$evidenceInputs} @($evidenceInputs,"$evidenceBuild/controller/result.json") @("$base/evidence-compile") @($evidenceCompile) 'Current actual Gradle/Kotlin task outcome and fresh local compile receipt; compiler is not invented as a separate process.'
AddCompletionScript 'analyze-evidence' 'tooling/verification-build/Evidence-Analyze.ps1' @{CallerManifest=$evidenceInputs;CompileReceipt=$evidenceCompile;OutputDirectory="$base/evidence-primary"} @($evidenceInputs,$evidenceCompile) @("$base/evidence-primary") @($evidencePrimary) 'Actual full analysis of the current caller sources with strict API, zero warnings, findings and resolution diagnostics.'
AddCompletionScript 'build-evidence-origin123' 'tooling/verification-build/Evidence-PrepareOrigin.ps1' @{CallerManifest=$evidenceInputs;OutputDirectory="$base/evidence-origin";Execute=$true} @($evidencePrimary) @("$base/evidence-origin") @($evidenceOrigin) 'Fresh artifact-specific origin binding with native compile, pack, and positive and wrong-hash controls.'
$vendorReceipt=Join-Path $collection "receipts/INTELLIJ/vendor-$vendorGroup.properties"
$evidenceComparison="$evidenceRun/reports/intellij/engine-comparison.json"
$evidenceArguments=@(
    ':evidence-verification:collectPackagedEvidence', ':evidence-verification:evidenceCoverageVerify',
    ('-PevidenceArtifactAttempt='+$Attempt), ('-PevidenceCollectionAttempt='+$Attempt),
    ('-PevidenceCompileReceipt='+$evidenceCompile), ('-PevidencePrimaryReceipt='+$evidencePrimary),
    ('-PevidenceOriginBinding='+$evidenceOrigin), ('-PevidenceVendorIdentity='+$vendorIdentity),
    ('-PevidenceVendorReceipt='+$vendorReceipt)
)+$strict
AddCompletionGradle 'collect-evidence-normal' $evidenceArguments "$evidenceCollect/arguments.json" "$evidenceCollect/controller" @($evidenceCompile,$evidencePrimary,$evidenceOrigin,$vendorIdentity,$vendorReceipt) @($evidenceCollect,$evidenceRun) @("$evidenceRun/collection.json",$evidenceComparison,"$evidenceRun/reports/intellij/integrity-inputs.properties") 'Run the complete declared case matrix per engine and verify ordered artifact origin tuples in each process, with the normal primary gate, both reporters and 16 shared integrity controls.'
AddCompletionScript 'read-evidence-gradle-coverage' 'tooling/verification-build/Read-NormalGradleEvidenceCoverage.ps1' @{Collection="$evidenceRun/collection.json";ControllerDirectory=$evidenceController;ExpectedComparisonSha256=@{sha256Of=$evidenceComparison};OutputDirectory="$base/evidence-gradle-coverage"} @("$evidenceRun/collection.json",$evidenceComparison,"$evidenceController/result.json") @("$base/evidence-gradle-coverage") @("$base/evidence-gradle-coverage/result.json") 'Verify the successful Gradle controller, exact workload scope, current ownership and both native reports.'
$evidenceReadback="$base/evidence-gradle-coverage/result.json"
$vendorJacocoReceipt=Join-Path $collection "receipts/JACOCO/vendor-$vendorGroup.properties"
$nativeEvidenceControls="$base/evidence-native-controls/result.json"
AddCompletionScript 'verify-evidence-native-controls' 'tooling/verification-build/Evidence-CheckNativeCoverage.ps1' @{Collection="$evidenceRun/collection.json";ControllerDirectory=$evidenceController;Readback=$evidenceReadback;ExpectedReadbackSha256=@{sha256Of=$evidenceReadback};CoverageTools=$coverageTools;VendorIdentity=$vendorIdentity;VendorIntellijReceipt=$vendorReceipt;VendorJacocoReceipt=$vendorJacocoReceipt;OutputDirectory="$base/evidence-native-controls";RequireSharedControls=$true} @($evidenceReadback,$coverageTools,$vendorIdentity,$vendorReceipt,$vendorJacocoReceipt,"$evidenceRun/reports/intellij/integrity-inputs.properties") @("$base/evidence-native-controls") @($nativeEvidenceControls) 'Run both sets of 16 native controls on the admitted Gradle reports and verify the 16 shared controls. Preserve the collected workloads.'
$coreReadback="$base/core-readback/result.json"
AddCompletionScript 'read-core-normal' 'tooling/verification-build/Read-NormalCoreCoverage.ps1' @{CoreReport="$coreReport/result.json";ExpectedCoreReportSha256=@{sha256Of="$coreReport/result.json"};OutputDirectory="$base/core-readback"} @("$coreReport/result.json") @("$base/core-readback") @($coreReadback) 'Revalidate the actual core and parser reports and their successful Normal collection.'
AddCompletionScript 'aggregate-normal' 'tooling/verification-build/Verify-NormalCoverageAggregate.ps1' @{CoreReadback=$coreReadback;ExpectedCoreReadbackSha256=@{sha256Of=$coreReadback};EvidenceReadback=$evidenceReadback;ExpectedEvidenceReadbackSha256=@{sha256Of=$evidenceReadback};EvidenceControls=$nativeEvidenceControls;ExpectedEvidenceControlsSha256=@{sha256Of=$nativeEvidenceControls};OutputDirectory="$base/aggregate"} @($coreReadback,$evidenceReadback,$nativeEvidenceControls) @("$base/aggregate") @("$base/aggregate/result.json") 'Verify the three disjoint module scopes, the native evidence controls and the unchanged 95/90 primary thresholds. Preserve comparative measurements.'
} else {
    AddCompletionScript 'admit-unchanged-evidence-collection' 'tooling/verification-build/Evidence-AdmitReuseCollection.ps1' @{Collection=$ExistingEvidenceCollection;ExpectedCollectionSha256=$ExpectedExistingEvidenceCollectionSha256;ControllerDirectory=$ExistingEvidenceControllerDirectory;CurrentCallerManifest=$evidenceInputs;OutputDirectory="$base/evidence-reuse"} @($ExistingEvidenceCollection,$evidenceInputs,"$ExistingEvidenceControllerDirectory/result.json") @("$base/evidence-reuse") @("$base/evidence-reuse/result.json") 'Reuse only original parent0 8x412 traces with identical92classes/41sources/63callers/6runtime/test/identity bytes and byte-identical effective92-origin source. Reopen original records; no archive fallback, rebinding, or automatic workload rerun. Fresh reporting/QA/aggregate remain required.'
AddCompletionScript 'read-evidence-normal' 'tooling/verification-build/Evidence-ReadCollection.ps1' @{Collection="$evidenceRun/collection.json";ControllerDirectory=$evidenceController;OutputDirectory="$base/evidence-readback"} @("$evidenceRun/collection.json","$evidenceController/result.json") @("$base/evidence-readback") @("$base/evidence-readback/assessment.json") 'IO revalidate all16receipts, exact412observations per label and current identities; no reconciliation/imported receipt.'
AddCompletionScript 'prepare-evidence-report' 'tooling/verification-build/Evidence-PrepareReport.ps1' @{Collection="$evidenceRun/collection.json";ControllerDirectory=$evidenceController;CoverageTools=$coverageTools;VendorIdentity=$vendorIdentity;VendorIntellijReceipt=(Join-Path $collection "receipts/INTELLIJ/vendor-$vendorGroup.properties");VendorJacocoReceipt=(Join-Path $collection "receipts/JACOCO/vendor-$vendorGroup.properties");JavaHome=$phase1.environment.JAVA_HOME;OutputDirectory="$base/evidence-report-preparation"} @("$base/evidence-readback/assessment.json",$coverageTools) @("$base/evidence-report-preparation") @($evidencePreparation) 'Current real evidence collection plus current independent vendor-payload controls. Original unchanged evidence facts retain their original parent; current vendor controls and fresh reporting are required.'
AddCompletionScript 'report-evidence-normal' 'tooling/verification-build/Evidence-Report.ps1' @{Preparation=$evidencePreparation;SocketDirectory=$export.parameters.SocketDirectory;OutputDirectory=$evidenceReport;Execute=$true} @($evidencePreparation) @($evidenceReport) @("$evidenceReport/result.json") 'Six actual native processes: strict scoped QA compiler, IntelliJ, detached JaCoCo,16controls per engine and unchanged shared16controls;0workload replay.'
AddCompletionScript 'aggregate-normal' 'tooling/verification-build/Admit-AggregateCoverage.ps1' @{CoreReport="$coreReport/result.json";ExpectedCoreReportSha256=@{sha256Of="$coreReport/result.json"};EvidenceReport="$evidenceReport/result.json";ExpectedEvidenceReportSha256=@{sha256Of="$evidenceReport/result.json"};CollectionMode='Normal';OutputDirectory="$base/aggregate"} @("$coreReport/result.json","$evidenceReport/result.json") @("$base/aggregate") @("$base/aggregate/result.json") "IO actual native XML/counter and parent0 admission; $aggregateCoreClasses core, 8 parser and 92 evidence classes, with disjoint ownership; 95/90 per owned module and aggregate; preserve comparative misses."
}
if(!$reuseOracle){
AddCompletionScript 'qualify-oracle' 'tooling/verification-build/Interop-Qualify.ps1' @{OutputDirectory="$oracle/quality";FormatterExecutable=$formatter.path} @("$base/aggregate/result.json") @("$oracle/quality") @("$oracle/quality/runtime.json","$oracle/quality/result.json") 'Separate actual compiler/maintained-primary/native-formatter gates for independent17sources/57resources/2pinned dependencies, no product/friend/signing; no lock update.'
}
$envelopingCompilerInputs=CompletionPath 'development/interop-verification/build/reports/interop-compiler-inputs.json'
AddCompletionScript 'run-enveloping-oracles' 'tooling/verification-build/Interop-EnvelopingCollection.ps1' @{Inputs=$inputs;ExpectedInputSha256=@{sha256Of=$inputs};CollectionDirectory=$collection;Assessment=$assessment;CompilerInputs=$envelopingCompilerInputs;ExpectedCompilerInputsSha256=@{sha256Of=$envelopingCompilerInputs};RuntimeManifest=$oracleRuntime;ExpectedRuntimeManifestSha256=@{sha256Of=$oracleRuntime};OutputDirectory="$base/enveloping-oracles";Execute=$true} @($inputs,$assessment,$oracleQualityResult,$oracleRuntime,$envelopingCompilerInputs) @("$base/enveloping-oracles") @("$base/enveloping-oracles/result.json") 'Two actual independent enveloping oracles over this Normal Full fixture:120rows/360Boolean checks/280classified expected negative warnings/24transport controls; current seventeen-source/57-resource formal runtime and exact Full lineage required; no archives, signing or collector replay.'
AddCompletionScript 'run-detached-oracles' 'tooling/verification-build/Interop-DetachedCollection.ps1' @{Inputs=$inputs;ExpectedInputSha256=@{sha256Of=$inputs};CollectionDirectory=$collection;Assessment=$assessment;CompilerInputs=$envelopingCompilerInputs;ExpectedCompilerInputsSha256=@{sha256Of=$envelopingCompilerInputs};RuntimeManifest=$oracleRuntime;ExpectedRuntimeManifestSha256=@{sha256Of=$oracleRuntime};OutputDirectory="$base/detached-oracles";Execute=$true} @($inputs,$assessment,$oracleQualityResult,$oracleRuntime,$envelopingCompilerInputs) @("$base/detached-oracles") @("$base/detached-oracles/result.json") 'Run two independent PORTABLE40 detached oracles against the selected normal Full collection for 240 rows, 720 Boolean checks, 560 classified expected warnings and 24 reader controls. Require all five runtime profiles, the selected core and eight parser origins, current protocol controls, the shared seven-key public declaration and the formally checked oracle runtime.'
AddCompletionScript 'run-multireference-oracles' 'tooling/verification-build/Interop-MultiReferenceCollection.ps1' @{Inputs=$inputs;ExpectedInputSha256=@{sha256Of=$inputs};CollectionDirectory=$collection;Assessment=$assessment;CompilerInputs=$envelopingCompilerInputs;ExpectedCompilerInputsSha256=@{sha256Of=$envelopingCompilerInputs};RuntimeManifest=$oracleRuntime;ExpectedRuntimeManifestSha256=@{sha256Of=$oracleRuntime};OutputDirectory="$base/multireference-oracles";Execute=$true} @($inputs,$assessment,$oracleQualityResult,$oracleRuntime,$envelopingCompilerInputs) @("$base/multireference-oracles") @("$base/multireference-oracles/result.json") 'Two new independent PORTABLE29 oracles over current PARENT_ADMITTED Full lineage:29originals/71references/115rows/513booleans/371exact expected warnings per engine,12transport negatives per dataset. Formal17/57/2 source/class/quality closure required; generic expected-warning false retained, no signing, private keys, old approval or Android transfer.'
foreach($engine in @('INTELLIJ','JACOCO')){
    $label=$engine.ToLowerInvariant();$index="$oracle/index-$label/capture-index.json";$dataset="$oracle/dataset-$label/input-bindings.json"
    AddCompletionScript "index-host-$label" 'tooling/verification-build/Interop-HostIndex.ps1' @{CollectionAssessment=$assessment;ExpectedCollectionAssessmentSha256=@{sha256Of=$assessment};Engine=$engine;DatasetId="host-$label";DestinationDirectory="$oracle/index-$label";CollectionMode='Normal'} @($assessment,$oracleQualityResult) @("$oracle/index-$label") @($index) 'Bind this normal Full process/capture transport and its exact240public files; no signing recreation/copies or legacy source beforeimages.'
    AddCompletionScript "prepare-dataset-$label" 'development/interop-verification/tools/Prepare-Dataset.ps1' @{CaptureIndex=$index;ExpectedCaptureIndexSha256=@{sha256Of=$index};DestinationDirectory="$oracle/dataset-$label"} @($index) @("$oracle/dataset-$label") @($dataset) 'IO admission of120actual XML/key pairs, exact matrix/URI/hash provenance; source bytes referenced directly.'
    AddCompletionScript "run-oracle-$label" 'development/interop-verification/tools/Run-Dataset.ps1' @{Dataset=$dataset;ExpectedDatasetSha256=@{sha256Of=$dataset};RuntimeManifest=$oracleRuntime;ExpectedRuntimeManifestSha256=@{sha256Of=$oracleRuntime};DestinationDirectory="$oracle/run-$label"} @($dataset,$oracleRuntime) @("$oracle/run-$label") @("$oracle/run-$label/assessment.json") 'One bounded native host oracle per dataset,360rows/1080booleans/840intentional negative diagnostics plus12transport mutants. Both labels use same matrix. No ART oracle credit.'
}
$inventory=Get-WorkflowSourceInventory $root
$sources=@($inventory.files|Sort-Object FullName|ForEach-Object {(Get-WorkflowFileRecord $_.FullName)+@{relativePath=[IO.Path]::GetRelativePath($root,$_.FullName).Replace([char]92,[char]47)}})
$value=@{schema='source-verification-completion-plan-v1';phase1Plan=(Get-WorkflowFileRecord $Phase1Plan);checkoutRoot=$root;environment=$phase1.environment;toolPrerequisites=@($phase1.jdkRelease,$phase1.androidPlatform,$phase1.androidPlatformProperties,$formatter);sourceInputs=$sources;steps=$steps.ToArray();collectionDirectory=$collection;collectionAssessment=$assessment;freshModeOnly=$true;sourceArchivesAllowed=$false;reusedApprovalsAllowed=$false;unchangedEvidenceFactsReused=$reuseEvidence;formalRuntimeReused=$reuseOracle;oracleReuseReadiness=$oracleReuseReadiness;evidenceReuseReadiness=$evidenceReuseReadiness;freshEvidenceReason=$FreshEvidenceReason;androidIncluded=$false;networkAccessAllowed=$false;nativeProcessesStarted=0;fullExecuted=$false;reportersExecuted=$false;oracleExecuted=$false;releaseQualified=$false;continuation='Android source-only APK/device qualification is a separate next phase; no current completion status is inferred.'}
if($null -ne $coreScopeRecord){$value.coreCoverageScope=$coreScopeRecord}
if($null -ne $gradleInit){
    Assert-WorkflowRecord $gradleInit
    $value.externalGradleInit=$gradleInit
    $value.toolPrerequisites+=@($gradleInit)
}
[void][IO.Directory]::CreateDirectory($output)
[IO.File]::WriteAllText("$output/plan.json",($value|ConvertTo-Json -Depth 30)+"`n",[Text.UTF8Encoding]::new($false))
@{plan="$output/plan.json";sha256=(Get-WorkflowFileRecord "$output/plan.json").sha256;steps=$steps.Count;nativeProcessesStarted=0;fullExecuted=$false;androidIncluded=$false}|ConvertTo-Json
