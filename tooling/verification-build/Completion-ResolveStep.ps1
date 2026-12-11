#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Plan,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPlanSha256,
    [Parameter(Mandatory)][string]$Step,
    [Parameter(Mandatory)][string]$OutputPath
)
. (Join-Path $PSScriptRoot 'Workflow-PlanFunctions.ps1')
if((Get-WorkflowFileRecord $Plan).sha256 -cne $ExpectedPlanSha256){throw 'Explicit completion plan hash differs.'}
$value=Get-Content -LiteralPath $Plan -Raw|ConvertFrom-Json -AsHashtable
if($value.schema -cne 'source-verification-completion-plan-v1' -or !$value.freshModeOnly -or $value.sourceArchivesAllowed -or $value.reusedApprovalsAllowed -or $value.androidIncluded -or $value.networkAccessAllowed -or $value.nativeProcessesStarted -ne 0 -or $value.fullExecuted -or $value.reportersExecuted -or $value.oracleExecuted -or $value.releaseQualified){throw 'Fresh normal verification completion plan required.'}
foreach($record in @($value.phase1Plan)+@($value.toolPrerequisites)+@($value.sourceInputs)){Assert-WorkflowRecord $record}
$phase1=Get-Content -LiteralPath $value.phase1Plan.path -Raw|ConvertFrom-Json -AsHashtable
if($value.ContainsKey('coreCoverageScope') -ne $phase1.ContainsKey('coreCoverageScope')){throw 'The completion plan and phase-one plan select different core scopes.'}
$gradleInit=$null
if($value.ContainsKey('externalGradleInit') -ne $phase1.ContainsKey('externalGradleInit')){
    throw 'The completion plan and first-phase plan select different external Gradle init files.'
}
if($phase1.ContainsKey('externalGradleInit')){
    $gradleInit=$value.externalGradleInit
    $phase1Init=$phase1.externalGradleInit
    if($null -eq $gradleInit -or $null -eq $phase1Init -or ![IO.Path]::IsPathFullyQualified($gradleInit.path) -or
       $gradleInit.path -cne $phase1Init.path -or $gradleInit.sha256 -cne $phase1Init.sha256 -or $gradleInit.bytes -ne $phase1Init.bytes){
        throw 'The completion plan and first-phase plan select different external Gradle init files.'
    }
    Assert-WorkflowRecord $gradleInit
    $toolPins=@($value.toolPrerequisites|Where-Object path -CEQ $gradleInit.path)
    if($toolPins.Count -ne 1 -or $toolPins[0].sha256 -cne $gradleInit.sha256 -or $toolPins[0].bytes -ne $gradleInit.bytes){
        throw 'The completion prerequisites omit the exact first-phase Gradle init record.'
    }
}
$gradleInitArgumentCount=if($null -ne $gradleInit){2}else{0}
$coreScopeArguments=@()
if($value.ContainsKey('coreCoverageScope')){
    $pin=$value.coreCoverageScope
    $phase1Pin=$phase1.coreCoverageScope
    Assert-WorkflowRecord $pin
    if($pin.path -ine $phase1Pin.path -or $pin.sha256 -cne $phase1Pin.sha256 -or $pin.bytes -ne $phase1Pin.bytes){throw 'The completion plan and phase-one plan select different core scopes.'}
    $scope=Get-Content -LiteralPath $pin.path -Raw|ConvertFrom-Json
    if($scope.schema -cne 'opc-core-coverage-scope-v1' -or $scope.scope -cne 'OpcCore' -or
        $scope.attempt -cnotmatch '^attempt-[0-9]{3}$' -or $scope.qualified -ne $false){
        throw 'Invalid numbered core coverage scope.'
    }
    . ([IO.Path]::GetFullPath('tooling/verification-runner/Checks.ps1',$value.checkoutRoot))
    $null=Get-OpcCoverageProductShape $scope
    $expectedScope=[IO.Path]::GetFullPath("build/core-verification/$($scope.attempt)/scope/scope.json",$value.checkoutRoot)
    if($pin.path -ine $expectedScope){throw 'Unexpected numbered core coverage scope location.'}
    $expectedRegistry=Join-Path (Split-Path -Parent $expectedScope) 'registry.json'
    if($scope.registry.path -ine $expectedRegistry){throw 'Unexpected numbered core registry location.'}
    Assert-WorkflowRecord $scope.registry
    . (Join-Path $value.checkoutRoot 'tooling/verification-runner/Checks.ps1')
    $null=Get-OpcCoverageWorkload $scope
    $coreScopeArguments=@("-PcoreVerificationAttempt=$($scope.attempt)","-PcoreVerificationScopeSha256=$($pin.sha256)")
}
$runnerPath=$phase1.continuation.parameters.Inputs
if(Test-Path -LiteralPath $runnerPath -PathType Leaf){
    $runnerInputs=Get-Content -LiteralPath $runnerPath -Raw|ConvertFrom-Json -AsHashtable
    if($runnerInputs.ContainsKey('coverageScope') -ne $value.ContainsKey('coreCoverageScope')){
        throw 'The completion plan and produced runner inputs select different core scopes.'
    }
    if($value.ContainsKey('coreCoverageScope')){
        $runnerPin=$runnerInputs.coverageScope
        Assert-WorkflowRecord $runnerPin
        if($runnerPin.path -ine $pin.path -or $runnerPin.sha256 -cne $pin.sha256 -or $runnerPin.bytes -ne $pin.bytes -or
            $runnerInputs.registry.path -ine $scope.registry.path -or $runnerInputs.registry.sha256 -cne $scope.registry.sha256){
            throw 'The completion plan and produced runner inputs select different core scopes.'
        }
    }
}
$inventory=Get-WorkflowSourceInventory $value.checkoutRoot
if($inventory.files.Count -ne $value.sourceInputs.Count){throw 'Source membership changed since completion preparation.'}
$rows=@($value.steps|Where-Object id -CEQ $Step)
if($rows.Count -ne 1){throw 'Expected one explicit completion stage.'}
$selected=$rows[0];Assert-WorkflowRecord $selected.script
foreach($path in $selected.requires){if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw ('Completion prerequisite is not yet produced: '+$path)}}
foreach($path in $selected.mustNotExist){if(Test-Path -LiteralPath $path){throw ('Preserve earlier completion output: '+$path)}}
$needsGradleInit=$null -ne $gradleInit -and ($selected.kind -ceq 'Gradle' -or $Step -ceq 'report-core-normal')
if($needsGradleInit -and @($selected.requires|Where-Object {$_ -ceq $gradleInit.path}).Count -ne 1){
    throw 'The selected completion stage omits the first-phase Gradle init prerequisite.'
}
$resolved=[ordered]@{}
if($selected.kind -ceq 'PowerShell'){
    foreach($key in $selected.parameters.Keys){
        if($key -cin @('SourceArchive','ExpectedSourceArchiveSha256','ReuseSuccessfulPrefix','PriorCaptureIndex','PriorAdapterSource','UpdateLocks')){throw 'Historical/reused approval and lock-update switches are outside this normal plan.'}
        $resolved[$key]=Resolve-WorkflowParameter $selected.parameters[$key] $value.checkoutRoot
    }
    $hasGradleInitParameters=$resolved.Contains('GradleInitScript') -or $resolved.Contains('ExpectedGradleInitSha256')
    if($hasGradleInitParameters -ne $needsGradleInit -or ($needsGradleInit -and
       (!$resolved.Contains('GradleInitScript') -or !$resolved.Contains('ExpectedGradleInitSha256') -or
        $resolved.GradleInitScript -cne $gradleInit.path -or $resolved.ExpectedGradleInitSha256 -cne $gradleInit.sha256))){
        throw 'Core reporting must receive the same explicit Gradle init path and digest as the first phase.'
    }
    if($resolved.Contains('CollectionMode') -and $resolved.CollectionMode -cne 'Normal'){throw 'Completion collection mode must be Normal.'}
}elseif($selected.kind -ceq 'Gradle'){
    if(@($selected.arguments|Where-Object {$_ -isnot [string] -or $_ -cmatch 'write-locks|write-verification-metadata|evidenceReusedCollectorAdmission'}).Count -ne 0){throw 'Normal completion Gradle profile cannot update locks/pins or reuse a collector admission.'}
    $required=@('--offline','--no-daemon','--no-build-cache','--max-workers=1','--console=plain','--warning-mode=fail','--dependency-verification=strict')
    foreach($option in $required){if(@($selected.arguments|Where-Object {$_ -ceq $option}).Count -ne 1){throw 'Exact strict offline completion options required.'}}
    $arguments=@($selected.arguments)
    $initOptions=@($arguments|Where-Object {$_ -cmatch '^(?:--init-script(?:=|$)|-I)'} )
    if($needsGradleInit){
        if($initOptions.Count -ne 1 -or $arguments.Count -lt 2 -or
           $arguments[-2] -cne '--init-script' -or $arguments[-1] -cne $gradleInit.path){
            throw 'Exact first-phase Gradle init suffix required.'
        }
    }elseif($initOptions.Count -ne 0){
        throw 'Unbound completion Gradle init script.'
    }
    if($Step -ceq 'report-core-jacoco'){
        if($arguments.Count -ne (11+$coreScopeArguments.Count+$gradleInitArgumentCount) -or $arguments[0] -cne ':verification:matchedCoreJacocoReport' -or $arguments[1] -cne ':verification:matchedVendorJacocoReport' -or $arguments[2] -cne ('-PmatchedCollectionRoot='+$value.collectionDirectory)){throw 'Exact current JaCoCo task/root argument profile required.'}
        $reportPrefix='-PmatchedReportRoot='
        if(!$arguments[3].StartsWith($reportPrefix,[StringComparison]::Ordinal)){throw 'Exact current JaCoCo report argument required.'}
        $reportRoot=$arguments[3].Substring($reportPrefix.Length)
        if($selected.argumentFile -cne "$reportRoot/jacoco-arguments.json" -or $selected.controllerDirectory -cne "$reportRoot/jacoco-controller"){throw 'Exact Admit-JacocoController file layout required.'}
        for($index=0;$index -lt 7;$index++){if($arguments[$index+4] -cne $required[$index]){throw 'Exact Admit-JacocoController option order required.'}}
        for($index=0;$index -lt $coreScopeArguments.Count;$index++){if($arguments[$index+11] -cne $coreScopeArguments[$index]){throw 'Exact numbered JaCoCo attempt and scope pin required.'}}
    }elseif($Step -ceq 'export-coverage-tools'){
        $callerProducer=@($phase1.steps|Where-Object id -CEQ 'build-final-callers')
        if($callerProducer.Count -ne 1 -or [string]::IsNullOrWhiteSpace($callerProducer[0].parameters.R70DeclarationDirectory) -or
           $arguments.Count -ne (9+$coreScopeArguments.Count+$gradleInitArgumentCount) -or
           $arguments[0] -cne ':verification:exportCoverageToolInputs' -or
           $arguments[1] -cne ('-Pr70DeclarationDirectory='+$callerProducer[0].parameters.R70DeclarationDirectory)){
            throw 'Exact coverage tool export and final caller R70 declaration required.'
        }
        for($index=0;$index -lt $required.Count;$index++){if($arguments[$index+2] -cne $required[$index]){throw 'Exact coverage tool export option order required.'}}
        for($index=0;$index -lt $coreScopeArguments.Count;$index++){if($arguments[$index+9] -cne $coreScopeArguments[$index]){throw 'Coverage tool export must use the selected core attempt and scope pin.'}}
    }
}else{throw 'Unknown completion stage kind.'}
$result=@{schema='resolved-source-verification-completion-step-v1';step=$Step;kind=$selected.kind;script=$selected.script;parameters=$resolved;environment=$value.environment;workingDirectory=$value.checkoutRoot;plan=(Get-WorkflowFileRecord $Plan);nativeProcessesStarted=0;outputsExpected=$selected.outputs;acceptance=$selected.acceptance;validationMustUseActualStageOutcome=$true;sourceArchivesAllowed=$false;reusedApprovalsAllowed=$false;androidIncluded=$false}
if($selected.kind -ceq 'Gradle'){$result.arguments=$selected.arguments;$result.argumentFile=$selected.argumentFile;$result.controllerDirectory=$selected.controllerDirectory;$result.launcherProfile=$selected.launcherProfile}
if($needsGradleInit){$result.externalGradleInit=$gradleInit}
$destination=[IO.Path]::GetFullPath($OutputPath)
$prefix=[IO.Path]::GetFullPath((Join-Path $value.checkoutRoot 'build')).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
if(!$destination.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $destination)){throw 'Use a new resolved completion recipe under this checkout build/.'}
[void][IO.Directory]::CreateDirectory((Split-Path -Parent $destination))
[IO.File]::WriteAllText($destination,($result|ConvertTo-Json -Depth 30)+"`n",[Text.UTF8Encoding]::new($false))
@{resolved=$destination;sha256=(Get-WorkflowFileRecord $destination).sha256;nativeProcessesStarted=0}|ConvertTo-Json
