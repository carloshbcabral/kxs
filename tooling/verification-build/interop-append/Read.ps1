#requires -Version 7.6
param([Parameter(Mandatory)][string]$Dataset,[Parameter(Mandatory)][string]$ExpectedDatasetSha256,[Parameter(Mandatory)][string]$Execution,[Parameter(Mandatory)][string]$ExpectedExecutionSha256,[Parameter(Mandatory)][string]$OutputBase,[Parameter(Mandatory)][string]$OutputDirectory,[switch]$ReadOnly,[string]$ExpectedAdmissionSha256)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$WarningPreference='Stop'
$script:AppendOutputBase=[IO.Path]::GetFullPath($OutputBase)
$script:ArBindings=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($name in @('Core.ps1','Runtime.ps1','Captures.ps1','Host.ps1','Dataset.ps1','Wire.ps1','Diagnostics.ps1')){. (Join-Path $PSScriptRoot $name)}
$state=Ar-Dataset $Dataset $ExpectedDatasetSha256
$executionRecord=Ar-Record $Execution;Ar-Assert ($executionRecord.sha256 -ceq $ExpectedExecutionSha256) 'APPEND_READ_EXECUTION_PIN';$executionValue=Ar-Json $Execution
Ar-Members $executionValue @('schema','dataset','plan','originalNative','nativeOutcomeRewritten','formalAdmission','readerPackage') 'APPEND_READ_EXECUTION_FIELDS'
Ar-Assert ($executionValue.schema -ceq 'kxs-independent-append-owned-execution-v1' -and $executionValue.dataset.sha256 -ceq $state.record.sha256 -and $executionValue.readerPackage.sha256 -ceq $state.readerPackage.sha256 -and $executionValue.nativeOutcomeRewritten -is [bool] -and !$executionValue.nativeOutcomeRewritten -and $executionValue.formalAdmission -ceq 'REQUIRED') 'APPEND_READ_EXECUTION_SCOPE'
foreach($row in @($executionValue.dataset,$executionValue.plan,$executionValue.originalNative,$executionValue.readerPackage)){$null=Ar-Bound $row}
$plan=Ar-Json $executionValue.plan.path
Ar-Assert ($plan.schema -ceq 'kxs-independent-append-owned-plan-v1' -and $plan.dataset.sha256 -ceq $state.record.sha256 -and $plan.runtime.sha256 -ceq $state.runtime.record.sha256 -and $plan.readerPackage.sha256 -ceq $state.readerPackage.sha256 -and (Ar-SamePath $plan.captureRoot $state.value.captureRoot) -and (Ar-SamePath $executionValue.originalNative.path (Join-Path $plan.controllerDirectory 'result.json'))) 'APPEND_READ_PLAN_SCOPE'
foreach($row in @($plan.dataset,$plan.wrapper,$plan.runtime,$plan.readerPackage,$plan.common,$plan.argumentHelper)+@($plan.bindings)){$null=Ar-Bound $row 268435456 $true}
$expected=@(Ar-OracleArguments $state $plan.observationDirectory)
Ar-Assert ($plan.logicalArguments.Count -eq $expected.Count -and (Ar-SamePath $plan.wrapper.path (Join-Path (Split-Path -Parent $state.readerPackage.path) 'Invoke.ps1'))) 'APPEND_READ_COMMAND_SCOPE'
for($index=0;$index -lt $expected.Count;$index++){Ar-Assert ($plan.logicalArguments[$index] -ceq $expected[$index]) 'APPEND_READ_COMMAND'}
$transport=$plan.argumentFile
Ar-Members $transport @('path','sha256','argumentCount','logicalArgumentsSha256','encoding','quotedOneArgumentPerLine','logicalArguments') 'APPEND_READ_TRANSPORT_FIELDS'
$argumentRecord=Ar-Record $transport.path 2097152
Ar-Assert ($argumentRecord.sha256 -ceq $transport.sha256 -and $transport.argumentCount -eq $expected.Count -and $transport.encoding -ceq 'UTF8_NO_BOM_PRINTABLE_ASCII' -and $transport.quotedOneArgumentPerLine -is [bool] -and $transport.quotedOneArgumentPerLine -and $transport.logicalArguments.Count -eq $expected.Count) 'APPEND_READ_TRANSPORT_SCOPE'
for($index=0;$index -lt $expected.Count;$index++){Ar-Assert ($transport.logicalArguments[$index] -ceq $expected[$index]) 'APPEND_READ_TRANSPORT_ARGUMENTS'}
$logicalHash=Ar-Hash ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject ([string[]]$expected) -Compress)))
Ar-Assert ($logicalHash -ceq $transport.logicalArgumentsSha256) 'APPEND_READ_TRANSPORT_LOGICAL_HASH'
$launch=Ar-Json (Join-Path $plan.controllerDirectory 'launch.json')
Ar-Assert ($launch.arguments.Count -eq 1 -and $launch.arguments[0] -ceq ('@'+$argumentRecord.path)) 'APPEND_READ_TRANSPORT_LAUNCH'
$null=Ar-ProtectedOutput $OutputDirectory $state.value.projectRoot $state.runtime $state.value.captureRoot $state.value.goldenRoot $Dataset
$native=Ar-Native $plan.controllerDirectory $expected $state.runtime.value.java $false
Ar-Assert ($native.record.sha256 -ceq $executionValue.originalNative.sha256) 'APPEND_READ_ORIGINAL_NATIVE'
$assessment=Ar-Wire $state.captureInputs $state.matrix $state.value.mode $plan.observationDirectory $native.value $plan.socketDirectory $state.public $state.goldens
$assessment.schema='kxs-independent-append-admission-v1';$assessment.runtime=$state.runtime.record;$assessment.compilerInputs=$state.runtime.compilerRecord;$assessment.dataset=$state.record;$assessment.execution=$executionRecord;$assessment.originalNative=$native.record;$assessment.readerPackage=$state.readerPackage;$assessment.actualHostProducer=$state.source.assessment;$assessment.matrixProjection=$state.source.projection;$assessment.nativeProcessesStarted=0
foreach($row in @($script:ArBindings.Values)){$null=Ar-Bound $row 268435456 $true}
$assessment.bindings=@($script:ArBindings.Values|Sort-Object path)
if($ReadOnly){$record=Ar-Record (Join-Path $OutputDirectory 'assessment.json');Ar-Assert ($record.sha256 -ceq $ExpectedAdmissionSha256) 'APPEND_READ_PRIOR_ADMISSION_PIN';$prior=Ar-Json $record.path;Ar-Assert ($prior.originalNative.sha256 -ceq $assessment.originalNative.sha256 -and $prior.dataset.sha256 -ceq $assessment.dataset.sha256 -and $prior.execution.sha256 -ceq $assessment.execution.sha256 -and $prior.wire.sha256 -ceq $assessment.wire.sha256) 'APPEND_READ_PRIOR_ADMISSION';return $assessment}
$output=Ar-NewDirectory $OutputDirectory;Ar-Save (Join-Path $output 'assessment.json') $assessment
Ar-Record (Join-Path $output 'assessment.json')|ConvertTo-Json -Compress
