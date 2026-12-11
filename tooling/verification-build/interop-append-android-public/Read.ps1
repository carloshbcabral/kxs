#requires -Version 7.6
param([Parameter(Mandatory)][string]$CoreToolsRoot,[Parameter(Mandatory)][string]$Dataset,[Parameter(Mandatory)][string]$ExpectedDatasetSha256,[Parameter(Mandatory)][string]$Execution,[Parameter(Mandatory)][string]$ExpectedExecutionSha256,[Parameter(Mandatory)][string]$OutputBase,[Parameter(Mandatory)][string]$OutputDirectory,[switch]$ReadOnly,[string]$ExpectedAdmissionSha256)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$WarningPreference='Stop'
$script:AppendOutputBase=[IO.Path]::GetFullPath($OutputBase)
$script:ArBindings=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($name in @('Core.ps1','Runtime.ps1','Captures.ps1','Host.ps1','Wire.ps1','Diagnostics.ps1')){. (Join-Path $CoreToolsRoot $name)}
. (Join-Path $PSScriptRoot 'Functions.ps1')
$state=Aa-Dataset $Dataset $ExpectedDatasetSha256 $CoreToolsRoot
Aa-ProtectedOutput $OutputDirectory $state
$executionRecord=Ar-Record $Execution;Ar-Assert ($executionRecord.sha256 -ceq $ExpectedExecutionSha256) 'AA_EXECUTION_PIN';$executionValue=Ar-Json $Execution
Ar-Members $executionValue @('schema','dataset','plan','native','nativeOutcomeRewritten','formalAdmission','coreReaderPackage','adapterPackage') 'AA_EXECUTION_FIELDS'
Ar-Assert ($executionValue.schema -ceq 'kxs-independent-public-append-android-owned-execution-v1' -and $executionValue.dataset.sha256 -ceq $state.record.sha256 -and $executionValue.coreReaderPackage.sha256 -ceq $state.packages.core.sha256 -and $executionValue.adapterPackage.sha256 -ceq $state.packages.adapter.sha256 -and (Ar-SamePath $executionValue.coreReaderPackage.path $state.packages.core.path) -and (Ar-SamePath $executionValue.adapterPackage.path $state.packages.adapter.path) -and $executionValue.nativeOutcomeRewritten -is [bool] -and !$executionValue.nativeOutcomeRewritten -and $executionValue.formalAdmission -ceq 'REQUIRED') 'AA_EXECUTION_SCOPE'
foreach($row in @($executionValue.dataset,$executionValue.plan,$executionValue.native,$executionValue.coreReaderPackage,$executionValue.adapterPackage)){$null=Ar-Bound $row}
$plan=Ar-Json $executionValue.plan.path
Ar-Assert ($plan.schema -ceq 'kxs-independent-public-append-android-owned-plan-v1' -and $plan.dataset.sha256 -ceq $state.record.sha256 -and $plan.runtime.sha256 -ceq $state.runtime.record.sha256 -and $plan.coreReaderPackage.sha256 -ceq $state.packages.core.sha256 -and $plan.adapterPackage.sha256 -ceq $state.packages.adapter.sha256 -and (Ar-SamePath $plan.coreReaderPackage.path $state.packages.core.path) -and (Ar-SamePath $plan.adapterPackage.path $state.packages.adapter.path) -and (Ar-SamePath $plan.captureRoot $state.value.captureRoot) -and (Ar-SamePath $plan.wrapper.path (Join-Path $PSScriptRoot 'Invoke.ps1')) -and (Ar-SamePath $executionValue.native.path (Join-Path $plan.controller 'result.json'))) 'AA_PLAN_SCOPE'
foreach($row in @($plan.dataset,$plan.wrapper,$plan.coreReaderPackage,$plan.adapterPackage,$plan.runtime,$plan.common,$plan.argumentHelper)+@($plan.bindings)){$null=Ar-Bound $row 268435456 $true}
$arguments=@(Aa-Arguments $state $plan.observations)
Ar-Assert ($plan.logicalArguments.Count -eq $arguments.Count) 'AA_PLAN_ARGUMENT_COUNT'
for($index=0;$index -lt $arguments.Count;$index++){Ar-Assert ($plan.logicalArguments[$index] -ceq $arguments[$index]) 'AA_PLAN_ARGUMENTS'}
$transport=$plan.transport
Ar-Members $transport @('path','sha256','argumentCount','logicalArgumentsSha256','encoding','quotedOneArgumentPerLine','logicalArguments') 'AA_TRANSPORT_FIELDS'
$argfile=Ar-Record $transport.path 2097152
Ar-Assert ($argfile.sha256 -ceq $transport.sha256 -and $transport.argumentCount -eq 13 -and $transport.encoding -ceq 'UTF8_NO_BOM_PRINTABLE_ASCII' -and $transport.quotedOneArgumentPerLine -is [bool] -and $transport.quotedOneArgumentPerLine -and $transport.logicalArguments.Count -eq 13) 'AA_TRANSPORT_SCOPE'
for($index=0;$index -lt $arguments.Count;$index++){Ar-Assert ($transport.logicalArguments[$index] -ceq $arguments[$index]) 'AA_TRANSPORT_ARGUMENTS'}
$logicalHash=Ar-Hash ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject ([string[]]$arguments) -Compress)))
Ar-Assert ($logicalHash -ceq $transport.logicalArgumentsSha256) 'AA_TRANSPORT_LOGICAL_HASH'
$launch=Ar-Json (Join-Path $plan.controller 'launch.json')
Ar-Assert ($launch.arguments.Count -eq 1 -and $launch.arguments[0] -ceq ('@'+$argfile.path)) 'AA_TRANSPORT_LAUNCH'
$native=Ar-Native $plan.controller $arguments $state.runtime.value.java $false
Ar-Assert ($native.record.sha256 -ceq $executionValue.native.sha256) 'AA_ORIGINAL_NATIVE'
$assessment=Ar-Wire $state.captureInputs $state.matrix $state.value.mode $plan.observations $native.value $plan.socketDirectory $state.public $state.goldens
$assessment.schema='kxs-independent-public-append-android-admission-v1';$assessment.dataset=$state.record;$assessment.execution=$executionRecord;$assessment.originalNative=$native.record;$assessment.coreReaderPackage=$state.packages.core;$assessment.adapterPackage=$state.packages.adapter;$assessment.runtime=$state.runtime.record;$assessment.compilerInputs=$state.runtime.compilerRecord;$assessment.actualAndroidCell=$state.source.record;$assessment.actualCommonAndroidParent=$state.source.commonParent;$assessment.actualTransport14=$state.source.transport;$assessment.actualCommonFive=$state.source.commonFiveControls;$assessment.androidKeyOriginRevalidated=$state.selection.keyOriginAttested;$assessment.oracleRuntime='HOST_OVER_ACTUAL_ART_BYTES';$assessment.androidNativeProcessesStarted=0;$assessment.newNativeProcesses=0
foreach($row in @($script:ArBindings.Values)){$null=Ar-Bound $row 268435456 $true}
$assessment.bindings=@($script:ArBindings.Values|Sort-Object path)
if($ReadOnly){$record=Ar-Record (Join-Path $OutputDirectory 'assessment.json');Ar-Assert ($record.sha256 -ceq $ExpectedAdmissionSha256) 'AA_PRIOR_ADMISSION_PIN';$prior=Ar-Json $record.path;Ar-Assert ($prior.originalNative.sha256 -ceq $assessment.originalNative.sha256 -and $prior.dataset.sha256 -ceq $assessment.dataset.sha256 -and $prior.actualAndroidCell.sha256 -ceq $assessment.actualAndroidCell.sha256 -and $prior.wire.sha256 -ceq $assessment.wire.sha256 -and $prior.actualCommonFive.sha256 -ceq $assessment.actualCommonFive.sha256) 'AA_PRIOR_ADMISSION';return $assessment}
$output=Ar-NewDirectory $OutputDirectory;Ar-Save (Join-Path $output 'assessment.json') $assessment
Ar-Record (Join-Path $output 'assessment.json')|ConvertTo-Json -Compress
