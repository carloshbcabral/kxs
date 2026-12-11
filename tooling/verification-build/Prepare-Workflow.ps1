#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$CheckoutRoot,
    [Parameter(Mandatory)][string]$JdkHome,
    [Parameter(Mandatory)][string]$AndroidHome,
    [Parameter(Mandatory)][string]$AndroidPlatformDirectory,
    [Parameter(Mandatory)][string]$GradleUserHome,
    [Parameter(Mandatory)][string]$SocketDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidatePattern('^attempt-[0-9]{3}$')][string]$Attempt='attempt-001',
    [ValidatePattern('^attempt-[0-9]{3}$')][string]$CoreVerificationAttempt,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$CoreVerificationScopeSha256,
    [string]$SoapArtMatrixManifest,
    [string]$ProfilePilotManifest,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedProfilePilotManifestSha256,
    [string]$GradleInitScript,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedGradleInitSha256,
    [switch]$AllowNetwork,
    [switch]$InspectExistingCheckout,
    [ValidatePattern('^retry-[0-9]{3}$')][string]$CallerBuildRetry,
    [ValidatePattern('^retry-[0-9]{3}$')][string]$CallerAnalysisRetry,
    [ValidateRange(180,900)][int]$CallerAnalysisDeadlineSeconds=180,
    [ValidatePattern('^retry-[0-9]{3}$')][string]$RunnerInputRetry,
    [string]$ExistingPairedFixtureAssessment,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedExistingPairedFixtureSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Workflow-PlanFunctions.ps1')
$root=[IO.Path]::GetFullPath($CheckoutRoot)
function WorkflowPath([string]$Relative){[IO.Path]::GetFullPath($Relative,$root)}
function WorkflowRecord([string]$Path){$file=Get-Item -LiteralPath $Path;if($file.PSIsContainer -or $file.Length -eq 0){throw 'Nonempty workflow source/prerequisite required.'};@{path=$file.FullName;bytes=$file.Length;sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}}
foreach($path in @('settings.gradle.kts','build.gradle.kts','gradlew.bat','gradle/wrapper/gradle-wrapper.jar','tooling/verification-build/Workflow-ResolveStep.ps1','tooling/verification-build/Workflow-PlanFunctions.ps1')){$null=WorkflowRecord (WorkflowPath $path)}
foreach($name in @('java.exe','javac.exe','jar.exe','javap.exe')){$null=WorkflowRecord (Join-Path $JdkHome "bin/$name")}
$release=WorkflowRecord (Join-Path $JdkHome 'release')
if([IO.File]::ReadAllText($release.path) -cnotmatch '(?m)^JAVA_RUNTIME_VERSION="27\+35"\r?$'){throw 'The selected development JDK must be27+35.'}
$platform=[IO.Path]::GetFullPath($AndroidPlatformDirectory)
if(!$platform.StartsWith(([IO.Path]::GetFullPath($AndroidHome).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)){throw 'Explicit Android platform must belong to the selected SDK.'}
$sdk=WorkflowRecord (Join-Path $platform 'android.jar')
$sdkProperties=WorkflowRecord (Join-Path $platform 'source.properties')
if([IO.File]::ReadAllText($sdkProperties.path) -cnotmatch '(?m)^AndroidVersion[.]ApiLevel=37(?:[.]0)?\r?$'){throw 'The selected SDK platform must supply API37.'}
foreach($directory in @($GradleUserHome,$SocketDirectory)){if(![IO.Path]::IsPathFullyQualified($directory) -or !(Test-Path -LiteralPath $directory -PathType Container)){throw 'Explicit existing absolute Gradle-cache/socket directory required.'}}
if($SocketDirectory -match '\s'){throw 'Select an existing short socket directory without whitespace.'}
$output=[IO.Path]::GetFullPath($OutputDirectory)
$buildPrefix=(WorkflowPath 'build').TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
if(!$output.StartsWith($buildPrefix,[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $output)){throw 'Use a new output directory under this checkout build/.'}
$inventory=Get-WorkflowSourceInventory $root
$existing=@($inventory.developmentDirectories)
function Get-SourceOnlyScopeFiles($Existing) {
    $buildRoot = WorkflowPath 'build'
    if ($Existing.Count -ne 1 -or $Existing[0] -ine $buildRoot) {
        throw 'Source-only preparation requires a clean checkout with only the selected generated scope.'
    }

    $directory = Get-Item -LiteralPath $buildRoot -Force
    foreach ($name in @('core-verification', $CoreVerificationAttempt, 'scope')) {
        if (!$directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Generated scope directories must be ordinary checkout directories.'
        }
        $entries = @(Get-ChildItem -LiteralPath $directory.FullName -Force)
        if ($entries.Count -ne 1 -or $entries[0].Name -cne $name) {
            throw 'Source-only preparation rejects build outputs beyond the selected generated scope.'
        }
        $directory = $entries[0]
    }
    if (!$directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Generated scope directories must be ordinary checkout directories.'
    }

    $names = @('scope.json', 'registry.json', 'source-manifest.json', 'curation-manifest.json')
    $entries = @(Get-ChildItem -LiteralPath $directory.FullName -Force)
    if ($entries.Count -ne $names.Count) {
        throw 'Source-only preparation requires exactly the selected generated scope files.'
    }
    foreach ($file in $entries) {
        if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Name -cnotin $names) {
            throw 'Source-only preparation requires ordinary generated scope files.'
        }
    }
    return $entries
}if(!$InspectExistingCheckout -and $existing.Count -ne 0 -and (!$CoreVerificationAttempt -or !$CoreVerificationScopeSha256)){throw 'Source-only preparation rejects existing build/tool/runtime state. Use a new isolated source checkout.'}
if(($CallerBuildRetry -or $CallerAnalysisRetry -or $RunnerInputRetry) -and !$InspectExistingCheckout){throw 'Stage retries require an existing development checkout.'}
$sourceFiles=@($inventory.files)
if($sourceFiles.Count -lt 100){throw 'Incomplete source checkout.'}
$sources=@($sourceFiles|Sort-Object FullName|ForEach-Object {(Get-WorkflowFileRecord $_.FullName)+@{relativePath=[IO.Path]::GetRelativePath($root,$_.FullName).Replace([char]92,[char]47)}})
$base=WorkflowPath "build/workflow/$Attempt"
$corePrefix=''
$workload=$null
$productScope='Full37'
$coreScopeRecord=$null
$coreArguments=@()
$coreCallerParameters=@{}
$coreInputParameters=@{}
$soapMatrixRecord=$null
$profilePilotRecord=$null
if(($ProfilePilotManifest -or $ExpectedProfilePilotManifestSha256) -and
    (!$ProfilePilotManifest -or !$ExpectedProfilePilotManifestSha256 -or !$CoreVerificationAttempt -or !$CoreVerificationScopeSha256)){
    throw 'Private profile input requires the explicit manifest and hash with a numbered coverage scope.'
}
if ($PSBoundParameters.ContainsKey('SoapArtMatrixManifest') -and (!$CoreVerificationAttempt -or !$CoreVerificationScopeSha256)) {
    throw 'Private SOAP matrix input requires an explicit numbered coverage scope.'
}
if($CoreVerificationAttempt -or $CoreVerificationScopeSha256){
    if(!$CoreVerificationAttempt -or !$CoreVerificationScopeSha256){throw 'Both numbered OPC coverage parameters are required.'}
    $corePrefix="core-verification/$CoreVerificationAttempt/"
    $scopeFile=WorkflowPath ("build/"+$corePrefix+"scope/scope.json")
    $sourceOnlyScopeFiles = @()
    if (!$InspectExistingCheckout) {
        $sourceOnlyScopeFiles = @(Get-SourceOnlyScopeFiles $existing)
    }
    $coreScopeRecord=WorkflowRecord $scopeFile
    $selectedScope=Get-Content -LiteralPath $scopeFile -Raw | ConvertFrom-Json
    if($coreScopeRecord.sha256 -cne $CoreVerificationScopeSha256 -or
        $selectedScope.schema -cne 'opc-core-coverage-scope-v1' -or
        $selectedScope.scope -cne 'OpcCore' -or $selectedScope.attempt -cne $CoreVerificationAttempt){
        throw 'Current numbered OPC scope does not match the workflow parameters.'
    }
    if (!$InspectExistingCheckout) {
        if ($selectedScope.qualified -isnot [bool] -or $selectedScope.qualified) {
            throw 'Source-only preparation requires unqualified generated scope metadata.'
        }
        $files = [ordered]@{
            'scope.json' = $coreScopeRecord
            'registry.json' = $selectedScope.registry
            'source-manifest.json' = $selectedScope.sourceManifest
            'curation-manifest.json' = $selectedScope.curation
        }
        foreach ($file in $sourceOnlyScopeFiles) {
            $expected = $files[$file.Name]
            if ($null -eq $expected -or $expected.path -ine $file.FullName) {
                throw 'Generated scope file path does not belong to this checkout.'
            }
            Assert-WorkflowRecord $expected
        }
    }
    . (WorkflowPath 'tooling/verification-runner/Checks.ps1')
    $workload=Get-OpcCoverageWorkload $selectedScope
    $productScope=$workload.productShape.name
    $soapSelected=$workload['publicSoapArtMatrix'] -eq $true
    if ($soapSelected -ne $PSBoundParameters.ContainsKey('SoapArtMatrixManifest')) {
        throw 'Private SOAP matrix input must match the selected coverage workload.'
    }
    if ($soapSelected) {
        . (WorkflowPath 'tooling/verification-runner/SoapArtMatrixContract.ps1')
        $soapMatrixRecord=(Read-SoapArtOriginalMatrix $SoapArtMatrixManifest).record
    }
    $profilesSelected=$workload['publicProfilePilots'] -eq $true
    if($profilesSelected -ne [bool]$ProfilePilotManifest){throw 'Private profile input must match the selected coverage workload.'}
    if($profilesSelected){
        . (WorkflowPath 'tooling/verification-runner/ProfilePilotInputs.ps1')
        $profilePilotRecord=(Read-ProfilePilotInputs $ProfilePilotManifest $ExpectedProfilePilotManifestSha256 $root).record
    }
    $coreArguments=@("-PcoreVerificationAttempt=$CoreVerificationAttempt","-PcoreVerificationScopeSha256=$CoreVerificationScopeSha256")
    $coreCallerParameters=@{CoreVerificationAttempt=$CoreVerificationAttempt;CoreVerificationScopeSha256=$CoreVerificationScopeSha256}
    $coreInputParameters=@{CoverageScope=$scopeFile;ExpectedCoverageScopeSha256=$CoreVerificationScopeSha256}
    if ($null -ne $soapMatrixRecord) { $coreInputParameters.SoapArtMatrixManifest=$soapMatrixRecord.path }
    if($null -ne $profilePilotRecord){
        $coreInputParameters.ProfilePilotManifest=$profilePilotRecord.path
        $coreInputParameters.ExpectedProfilePilotManifestSha256=$profilePilotRecord.sha256
    }
}
$artifact=WorkflowPath "build/${corePrefix}reports/verification/android-consumer-artifacts.json"
$caller=WorkflowPath "verification/build/${corePrefix}reports/caller-inputs.json"
$identityDirectory=WorkflowPath "verification/build/${corePrefix}coverage-inputs"
$r70=WorkflowPath "build/verification-audit/r70/$Attempt"
$audit="$r70/execution/$Attempt/result.json"
$controls=WorkflowPath "build/verification-audit/r70/controls-$Attempt"
$proofRoot=WorkflowPath "build/verification-audit/r70/proof-$Attempt"
$proof="$proofRoot/proof.json"
$declaration=WorkflowPath ("build/generated/verification-audit/r70/"+$Attempt)
$origin=WorkflowPath "build/verification-audit/origin/$Attempt"
$callerBuild=if($CallerBuildRetry){"$base/callers-build-$CallerBuildRetry"}else{"$base/callers-build"}
$primary=if($CallerAnalysisRetry){"$base/callers-primary-$CallerAnalysisRetry"}else{"$base/callers-primary"}
$nativeR70="$base/native-r70";$fixtures="$base/fixtures"
$inputs=if($RunnerInputRetry){"$base/runner-inputs-$RunnerInputRetry.json"}else{"$base/runner-inputs.json"}
$inputSuffix=if($RunnerInputRetry){"-$RunnerInputRetry"}else{''}
$inputControls="$base/input-controls$inputSuffix"
$appendControls="$base/append-input-controls$inputSuffix"
$fullPreflight="$base/full-preflight$inputSuffix"
$strict=@('--no-daemon','--no-build-cache','--max-workers=1','--console=plain','--warning-mode=fail','--dependency-verification=strict')
if(!$AllowNetwork){$strict+='--offline'}
$gradleInit=$null
$gradlePrerequisites=@()
if($GradleInitScript -or $ExpectedGradleInitSha256){
    if(!$GradleInitScript -or !$ExpectedGradleInitSha256 -or ![IO.Path]::IsPathFullyQualified($GradleInitScript)){
        throw 'An explicit absolute Gradle init script and SHA256 are required together.'
    }
    $gradleInit=WorkflowRecord $GradleInitScript
    if($gradleInit.sha256 -cne $ExpectedGradleInitSha256){throw 'The explicit Gradle init script hash differs.'}
    $strict+=@('--init-script',$gradleInit.path)
    $gradlePrerequisites=@($gradleInit.path)
    $coreCallerParameters.GradleInitScript=$gradleInit.path
    $coreCallerParameters.ExpectedGradleInitSha256=$gradleInit.sha256
}
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Read-AppendFixture.ps1')
if([string]::IsNullOrWhiteSpace($ExistingPairedFixtureAssessment) -or [string]::IsNullOrWhiteSpace($ExpectedExistingPairedFixtureSha256)){throw 'APPEND_WORKFLOW_REQUIRES_EXPLICIT_EXTERNAL_MATCHING_SYNTHETIC_FIXTURE_NO_KEY_EMBEDDING'}
$existingPairedData=Read-AppendFixtureData $ExistingPairedFixtureAssessment $ExpectedExistingPairedFixtureSha256 $root
$steps=[Collections.Generic.List[object]]::new()
function AddWorkflowScript([string]$Id,[string]$Script,$Parameters,[string[]]$Requires,[string[]]$Absent,[string[]]$Outputs,[string]$Contract){$steps.Add(@{id=$Id;kind='PowerShell';script=WorkflowRecord (WorkflowPath $Script);parameters=$Parameters;requires=$Requires;mustNotExist=$Absent;outputs=$Outputs;acceptance=$Contract})}
function AddWorkflowGradle([string]$Id,[string[]]$Tasks,[string[]]$Requires,[string[]]$Outputs,[string]$Contract){$steps.Add(@{id=$Id;kind='Gradle';script=WorkflowRecord (WorkflowPath 'tooling/verification-build/Gradle-Child.ps1');arguments=@($Tasks)+$strict+$coreArguments;requires=$Requires+$gradlePrerequisites;mustNotExist=@();outputs=$Outputs;acceptance=$Contract})}
AddWorkflowGradle 'bootstrap-main' @(':verification:compileKotlin',':verification:unpackPackagedProduct') @() @($artifact,(WorkflowPath 'verification/build/classes/kotlin/main/kotlinxmlsigner/verification/XmlReferenceProbeSessions.class')) 'Actual normal Android AAR+transitives; PENDING bootstrap main only; compiler warnings blocking. No final caller export or product behavior.'
AddWorkflowScript 'prepare-r70' 'tooling/verification-audit/Prepare-R70.ps1' @{ProductJar=(WorkflowPath "build/${corePrefix}verification-artifacts/core/classes.jar");ProductClassesDirectory=(WorkflowPath "verification/build/${corePrefix}packaged-product-classes");ProductScope=$productScope;ProductSourceDirectory=(WorkflowPath 'core/src/main/kotlin');CallbackClass=(WorkflowPath 'verification/build/classes/kotlin/main/kotlinxmlsigner/verification/XmlReferenceProbeSessions.class');CallbackSource=(WorkflowPath 'verification/src/main/kotlin/kotlinxmlsigner/verification/XmlReferenceProbeSession.kt');ArtifactManifest=$artifact;OutputDirectory=$r70} @($artifact) @($r70) @("$r70/inputs.json","$r70/preexecution-freeze.json") 'Current packaged classes and runtime sources for the selected scope, with the actual callback.'
AddWorkflowScript 'audit-r70' 'tooling/verification-audit/Run-R70.ps1' @{Inputs="$r70/inputs.json";ExpectedFreezeSha256=@{sha256Of="$r70/preexecution-freeze.json"};JdkHome=[IO.Path]::GetFullPath($JdkHome);Attempt=$Attempt;ExecuteJvm=$true} @("$r70/inputs.json","$r70/preexecution-freeze.json") @("$r70/execution/$Attempt") @($audit) 'Actual auditor compilation, two inventory/audit closures, seven checkpoints and callback bytecode review; no application methods invoked.'
AddWorkflowScript 'controls-r70' 'tooling/verification-audit/Run-Controls.ps1' @{AuditResult=$audit;JdkHome=[IO.Path]::GetFullPath($JdkHome);OutputDirectory=$controls;ExecuteJvm=$true} @($audit) @($controls) @("$controls/result.json") 'All15scanner,4array-overload and2conservative-callback controls must pass freshly.'
AddWorkflowScript 'issue-r70-proof' 'tooling/verification-audit/Issue-R70Proof.ps1' @{AuditResult=$audit;ControlsResult="$controls/result.json";OutputDirectory=$proofRoot} @($audit,"$controls/result.json") @($proofRoot) @($proof) 'IO issuance binds the actual current21controls and current raw source/class/dependency fingerprints.'
AddWorkflowScript 'generate-r70-declaration' 'tooling/verification-audit/New-R70Declaration.ps1' @{Proof=$proof;ExpectedProofSha256=@{sha256Of=$proof};OutputDirectory=$declaration;ArtifactManifest=$artifact} @($proof) @($declaration) @("$declaration/declaration-receipt.json") 'Generate HASH_BOUND only after reviewed proof. This is not native70 success.'
AddWorkflowScript 'validate-r70-declaration' 'tooling/verification-audit/Validate-R70Proof.ps1' @{DeclarationReceipt="$declaration/declaration-receipt.json";ArtifactManifest=$artifact} @("$declaration/declaration-receipt.json",$artifact) @() @() 'Revalidate every transitive live proof input before compiling exactly3replacement classes.'
AddWorkflowScript 'build-final-callers' 'tooling/verification-build/Build-Callers.ps1' (@{OutputDirectory=$callerBuild;R70DeclarationDirectory=$declaration}+$coreCallerParameters) (@("$declaration/declaration-receipt.json")+$gradlePrerequisites) @($callerBuild) @($caller,"$callerBuild/summary.json") 'All selected caller pools. The internal JAR replaces exactly three declaration classes and preserves all other scoped caller classes and one metadata resource, using the packaged product and strict locks.'
foreach($phase in @('Prepare','Build','ExportInputs','Audit','RuntimeControls','Qualify','Accept','Verify')){
    $parameters=@{Phase=$phase;Attempt=$Attempt}
    if($AllowNetwork -and $phase -cin @('Prepare','Build','ExportInputs')){$parameters.AllowNetwork=$true}
    AddWorkflowScript ('analyzer-'+$phase.ToLowerInvariant()) 'tooling/detekt-source/Bootstrap.ps1' $parameters @() @() @() 'Fresh source-built maintained analyzer construction/qualification. Do not seed installation or acceptance receipts.'
}
AddWorkflowScript 'analyze-final-callers' 'tooling/verification-build/Analyze-Callers.ps1' @{CallerManifest=$caller;OutputDirectory=$primary;PoolDeadlineSeconds=$CallerAnalysisDeadlineSeconds} @($caller,"$callerBuild/summary.json") @($primary) @("$primary/summary.json") 'Eight real maintained analyzer processes; strict source/friend/JDK/classpath/configuration/report/zero-warning bindings.'
AddWorkflowGradle 'prepare-coverage-identities' @(':verification:prepareCoverageIdentities') @($artifact) @((Join-Path $identityDirectory 'core.identity'),(Join-Path $identityDirectory 'vendor.identity')) 'Selected core and eight-class maintained parser scopes with exact patch ownership.'
AddWorkflowScript 'prepare-origin287' 'tooling/verification-audit/Prepare-Origin.ps1' @{ArtifactManifest=$artifact;OutputDirectory=$origin;ProductScope=$productScope} @($artifact) @($origin) @("$origin/inputs.json") 'Bind the selected AAR class resources and eight maintained parser class resources.'
AddWorkflowScript 'build-origin287' 'tooling/verification-audit/Build-Origin.ps1' @{Inputs="$origin/inputs.json";JdkHome=[IO.Path]::GetFullPath($JdkHome);ExecuteJvm=$true} @("$origin/inputs.json") @("$origin/construction") @("$origin/construction/result.json") 'Compile existing2origin Java tools and actual native agent/JavaURL manifest; positive and wrong-hash controls must pass.'
AddWorkflowScript 'native-r70' 'tooling/verification-build/Run-R70.ps1' @{CallerManifest=$caller;ArtifactManifest=$artifact;OriginResult="$origin/construction/result.json";Proof=$proof;OutputDirectory=$nativeR70} @($caller,$proof,"$origin/construction/result.json","$primary/summary.json") @($nativeR70) @("$nativeR70/report.json","$nativeR70/result.json") 'Execute the 70 host cases with the fresh static proof and selected ordered resource-origin tuples.'
AddWorkflowScript 'generate-fixtures' 'tooling/verification-build/Generate-Fixtures.ps1' @{CallerManifest=$caller;ArtifactManifest=$artifact;OutputDirectory=$fixtures;ExistingPairedFixtureAssessment=$existingPairedData.assessment.path;ExpectedExistingPairedFixtureSha256=$existingPairedData.assessment.sha256} @($caller,"$primary/summary.json",$existingPairedData.assessment.path) @($fixtures) @("$fixtures/result.json","$fixtures/paired-data-reuse.json") 'Two fresh deterministic creation probes; explicit matching external seven-key fixture data reused in place, original receipts unchanged; no new key generation, private-key copying or current-product approval transfer.'
$pools=@('internal','public','ecdsa-codec','ecdsa-engine-paired','enveloping','detached','multireference','multisignature')
if ($null -ne $workload -and $workload.as4Pools) { $pools += @('as4-bridge','as4-transport') }
$exportPrerequisites=@($caller,"$primary/summary.json","$nativeR70/result.json","$fixtures/result.json")
if ($null -ne $soapMatrixRecord) { $exportPrerequisites+=$soapMatrixRecord.path }
if($null -ne $profilePilotRecord){$exportPrerequisites+=$profilePilotRecord.path}
AddWorkflowScript 'export-runner-inputs' 'tooling/verification-runner/Export-Inputs.ps1' (@{ArtifactManifest=$artifact;CallerManifest=$caller;CompileReceipts=@($pools|ForEach-Object {"$callerBuild/$_.json"});PrimaryReceipts=@($pools|ForEach-Object {"$primary/$_.json"});OriginInputs="$origin/construction/result.json";R70Report="$nativeR70/report.json";CreationProbeDirectories=@("$fixtures/creation-probe-1","$fixtures/creation-probe-2");PairedFixtureDirectory=$existingPairedData.keyRoot;PairedFixtureAssessment=$existingPairedData.assessment.path;OutputRoot="$base/collection";JdkHome=[IO.Path]::GetFullPath($JdkHome);SocketDirectory=[IO.Path]::GetFullPath($SocketDirectory);IdentityDirectory=$identityDirectory;OutputPath=$inputs}+$coreInputParameters) $exportPrerequisites @($inputs) @($inputs) 'IO export accepts only current successful actual receipts and generated inputs. No historical/archive fallback.'
AddWorkflowScript 'test-runner-inputs' 'tooling/verification-runner/Test-Inputs.ps1' @{Inputs=$inputs;ExpectedInputSha256=@{sha256Of=$inputs};OutputRoot=$inputControls} @($inputs) @($inputControls) @("$inputControls/result.json") 'Same14input/origin+24primary-analysis+26closed-runtime-profile controls,64total with actual input/source receipt binding; IO only, no product coverage.'
AddWorkflowScript 'test-append-inputs' 'tooling/verification-runner/Test-AppendInputs.ps1' @{Inputs=$inputs;ExpectedInputSha256=@{sha256Of=$inputs};OutputRoot=$appendControls} @($inputs,"$inputControls/result.json") @($appendControls) @("$appendControls/result.json") 'Supplemental AP8 append pool/source/friend/asset controls over the exact same actual new input manifest; PC64 remains separately mandatory. No workloads or approvals transferred.'
AddWorkflowScript 'preflight-normal-full' 'tooling/verification-build/Run-Collection.ps1' @{Inputs=$inputs;ExpectedInputSha256=@{sha256Of=$inputs};OutputDirectory=$fullPreflight;InputControls="$inputControls/result.json";ExpectedInputControlsSha256=@{sha256Of="$inputControls/result.json"};AppendInputControls="$appendControls/result.json";ExpectedAppendInputControlsSha256=@{sha256Of="$appendControls/result.json"};Attempt=$Attempt;Mode='IO'} @($inputs,"$inputControls/result.json","$appendControls/result.json") @($fullPreflight) @("$fullPreflight/result.json") 'Normal-mode input admission before Full. This stage executes no workloads.'
[void][IO.Directory]::CreateDirectory($output)
$plan=@{schema='source-checkout-workflow-plan-v1';checkoutRoot=$root;sourceOnlyAtPreparation=(!$InspectExistingCheckout);existingDevelopmentDirectories=$existing;networkAccessExplicitlyAllowed=[bool]$AllowNetwork;gradleCacheIsPrerequisiteNotApproval=$true;copiedReceiptsAccepted=$false;nativeProcessesStarted=0;productBehaviorExecuted=$false;fullExecuted=$false;releaseQualified=$false;environment=@{JAVA_HOME=[IO.Path]::GetFullPath($JdkHome);ANDROID_HOME=[IO.Path]::GetFullPath($AndroidHome);GRADLE_USER_HOME=[IO.Path]::GetFullPath($GradleUserHome);JAVA_TOOL_OPTIONS=('-Djdk.net.unixdomain.tmpdir='+[IO.Path]::GetFullPath($SocketDirectory))};jdkRelease=$release;androidPlatform=$sdk;androidPlatformProperties=$sdkProperties;sourceInputs=$sources;externalPairedFixtureData=$existingPairedData;externalFixtureIsDataNotApproval=$true;coldFullRequiresExternalMatchingFixture=$true;steps=$steps.ToArray();continuation=@{script='tooling/verification-build/Run-Collection.ps1';parameters=@{Inputs=$inputs;ExpectedInputSha256=@{sha256Of=$inputs};OutputDirectory="$base/full-controller";InputControls="$inputControls/result.json";ExpectedInputControlsSha256=@{sha256Of="$inputControls/result.json"};AppendInputControls="$appendControls/result.json";ExpectedAppendInputControlsSha256=@{sha256Of="$appendControls/result.json"};Attempt=$Attempt;Mode='Normal'};scope='A separately invoked Full executes the selected matched workloads after bound PC64 and AP8 proofs. Coverage reporting and release qualification require their own receipts.'}}
if($null -ne $coreScopeRecord){$plan.coreCoverageScope=$coreScopeRecord}
if($null -ne $soapMatrixRecord){$plan.externalSoapArtMatrix=$soapMatrixRecord}
if($null -ne $profilePilotRecord){$plan.externalProfilePilotManifest=$profilePilotRecord}
if($null -ne $gradleInit){$plan.externalGradleInit=$gradleInit}
[IO.File]::WriteAllText("$output/plan.json",($plan|ConvertTo-Json -Depth 25)+"`n",[Text.UTF8Encoding]::new($false))
@{plan="$output/plan.json";sha256=(WorkflowRecord "$output/plan.json").sha256;steps=$steps.Count;nativeProcessesStarted=0;sourceOnlyAtPreparation=(!$InspectExistingCheckout)}|ConvertTo-Json
