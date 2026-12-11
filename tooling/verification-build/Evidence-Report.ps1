param(
    [Parameter(Mandatory)][string]$Preparation,
    [Parameter(Mandatory)][string]$SocketDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [switch]$Execute
)
. (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')
. (Join-Path $PSScriptRoot 'Evidence-ReporterGuard.ps1')
. (Join-Path $script:VerificationProject 'tooling/verification-runner/ArgumentFile.ps1')
$prepared=Get-Content -LiteralPath $Preparation -Raw|ConvertFrom-Json -AsHashtable
if($prepared.schema -cne 'packaged-evidence-report-preparation-v1' -or !$prepared.passed -or $prepared.nativeProcessesStarted -ne 0 -or $prepared.workloadsReplayed -ne 0 -or $prepared.coverageCredit -ne 0){throw 'Explicit evidence reporter preparation is required.'}
$bindings=@((Get-BuildRecord $Preparation),$prepared.collection,$prepared.tools,$prepared.vendorIdentity,$prepared.vendorIntellijReceipt,$prepared.vendorJacocoReceipt,$prepared.java,$prepared.javac,$prepared.scopeAdaptation.source,$prepared.scopeAdaptation.original,$prepared.initScript)+@($prepared.bindings)
$tools=Get-Content -LiteralPath $prepared.tools.path -Raw|ConvertFrom-Json -AsHashtable
$bindings+=@($tools.intellijLibraries)+@($tools.jacocoLibraries)
$reuse=$null
if($prepared.ContainsKey('reusedNativePrefix') -and $null -ne $prepared.reusedNativePrefix){
    Assert-EvidenceRecord $prepared.reusedNativePrefix
    $reuse=Get-Content -LiteralPath $prepared.reusedNativePrefix.path -Raw|ConvertFrom-Json -AsHashtable
    if($reuse.schema -cne 'packaged-evidence-successful-reporter-prefix-v1' -or !$reuse.passed -or $reuse.nativeJobsReused -ne 2 -or $reuse.originalParentExit -ne 1 -or $reuse.originalParentProcessReceiptPresent -or $reuse.originalPreparationValue.collection.sha256 -cne $prepared.collection.sha256 -or $reuse.originalPreparationValue.scopeAdaptation.source.sha256 -cne $prepared.scopeAdaptation.source.sha256){throw 'Successful prefix admission differs from the current native reporter inputs.'}
}
function Assert-EvidenceReportInputs {
    foreach($record in $bindings){Assert-EvidenceRecord $record}
    if($null -ne $reuse){
        Assert-EvidenceRecord $prepared.reusedNativePrefix
        foreach($record in @($reuse.bindings)+@($reuse.qaResources)+@($reuse.originalPreparation,$reuse.qaCompile,$reuse.intellijNative,$reuse.intellijXml,$reuse.intellijSummary,$reuse.intellijLog,$reuse.intellijArgumentFile)){
            $actual=Get-Item -LiteralPath $record.path
            if($actual.PSIsContainer -or $actual.Length -ne $record.bytes -or (Get-FileHash -LiteralPath $actual.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $record.sha256){throw 'Successful native prefix changed after its IO admission.'}
        }
    }
    $null=Get-EvidenceCollection $prepared.collection.path $prepared.collectionController
    $original=[IO.File]::ReadAllText($prepared.scopeAdaptation.original.path)
    $adapted=[IO.File]::ReadAllText($prepared.scopeAdaptation.source.path)
    if($prepared.scopeAdaptation.changes -ne 1 -or !$prepared.scopeAdaptation.inverseRestoresOriginal -or $prepared.scopeAdaptation.algorithmChanged -or $adapted.Replace($prepared.scopeAdaptation.replacement,$prepared.scopeAdaptation.old) -cne $original){throw 'Evidence native integrity scope adaptation changed its algorithm.'}
}
Assert-EvidenceReportInputs
$admitted=Get-EvidenceCollection $prepared.collection.path $prepared.collectionController
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(Test-Path -LiteralPath $output){throw 'Preserve previous evidence reporting output.'}
if(!$SocketDirectory -or ![IO.Path]::IsPathFullyQualified($SocketDirectory) -or $SocketDirectory -match '\s' -or !(Test-Path -LiteralPath $SocketDirectory -PathType Container)){throw 'Select an existing explicit absolute short socket directory.'}
[void][IO.Directory]::CreateDirectory($output)
Write-BuildJson "$output/preexecution.json" @{schema='packaged-evidence-report-freeze-v1';preparation=(Get-BuildRecord $Preparation);bindings=$bindings;collectionState=$admitted.state;newWorkloads=0;reportsUseActual92AarClasses=$true;primaryClassificationsImported=$false}
if(!$Execute){Write-BuildJson "$output/result.json" @{schema='packaged-evidence-report-preflight-v1';passed=$true;nativeProcessesStarted=0;newWorkloads=0;coverageCredit=0};Write-Output 'EVIDENCE_REPORT_PREFLIGHT_IO_PASS_NO_NATIVE_STARTED';return}
$env:JAVA_HOME=Split-Path -Parent (Split-Path -Parent $prepared.java.path)
$env:JAVA_TOOL_OPTIONS='-Djdk.net.unixdomain.tmpdir='+$SocketDirectory
$runtime=@($admitted.manifest.runtimeClasspath)
$intellijCp=($runtime+@($tools.intellijLibraries|ForEach-Object path)) -join [IO.Path]::PathSeparator
$qaOutput=if($null -ne $reuse){$reuse.qaDirectory}else{Join-Path $output 'qa-classes'}
if($null -eq $reuse){[void][IO.Directory]::CreateDirectory($qaOutput)}
$nativeCp=(@($qaOutput)+$runtime+@($tools.intellijLibraries|ForEach-Object path)+@($tools.jacocoLibraries|ForEach-Object path)) -join [IO.Path]::PathSeparator
$compileArguments=@('-J-Xmx256m','-Xlint:all','-Werror','--release','27','-cp',$nativeCp,'-d',$qaOutput,$prepared.scopeAdaptation.source.path)
$compile=if($null -ne $reuse){Get-Content -LiteralPath $reuse.qaCompile.path -Raw|ConvertFrom-Json -AsHashtable}else{Invoke-VerificationChild $prepared.javac.path $compileArguments "$output/qa-compile" 120}
if(!$compile.passed){throw 'Actual scope-specific native integrity compiler failed.'}
$qaResources=@(Get-ChildItem -LiteralPath $qaOutput -Recurse -File)
if($qaResources.Count -ne 2 -or @($qaResources|Where-Object {$_.Name -cnotin @('NativeChecks.class','NativeChecks$Operation.class')}).Count -ne 0){throw 'Native integrity compiled class closure differs.'}
Assert-EvidenceReportInputs
$processes=[Collections.Generic.List[object]]::new();$processes.Add($(if($null -ne $reuse){$reuse.qaCompile}else{Get-BuildRecord "$output/qa-compile/result.json"}))
$classifications=[Collections.Generic.List[object]]::new();$controls=[Collections.Generic.List[object]]::new()
$intellijDirectory=Join-Path $output 'INTELLIJ';[void][IO.Directory]::CreateDirectory($intellijDirectory)
$xml=if($null -ne $reuse){$reuse.intellijXml.path}else{Join-Path $intellijDirectory 'evidence.xml'};$summary=if($null -ne $reuse){$reuse.intellijSummary.path}else{Join-Path $intellijDirectory 'evidence.properties'}
$arguments=@('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',$intellijCp,'kotlinxmlsigner.verification.coverage.CoverageReportMain',$admitted.value.identity.path,$xml,$summary)+@($admitted.value.intellij|ForEach-Object {$_.receipt.path})
if($null -ne $reuse){
    $native=Get-Content -LiteralPath $reuse.intellijNative.path -Raw|ConvertFrom-Json -AsHashtable
    $intellijProcess=$reuse.intellijNative
}else{
    $argumentFile=Write-JdkArgumentFile $arguments "$intellijDirectory/report.args"
    $native=Invoke-VerificationChild $prepared.java.path @('@'+$argumentFile.path) "$intellijDirectory/java" 300
    $intellijProcess=Get-BuildRecord "$intellijDirectory/java/result.json"
}
if(!$native.exited -or $native.timedOut -or $native.warnings.Count -ne 0 -or $native.nativeExit -notin @(0,1)){throw 'Evidence IntelliJ reporter process failed unexpectedly.'}
$log=Join-Path $intellijDirectory 'diagnostic.log';[IO.File]::WriteAllText($log,$native.stdout+$native.stderr,[Text.UTF8Encoding]::new($false))
$classification=Get-EvidenceReporterClassification 'INTELLIJ' $admitted.value.identity.path $xml $log $SocketDirectory $native.nativeExit $summary
Write-BuildJson "$intellijDirectory/classification.json" $classification
$classifications.Add(@{engine='INTELLIJ';kind='evidence';value=$classification;classification=(Get-BuildRecord "$intellijDirectory/classification.json");identity=$admitted.value.identity;xml=(Get-BuildRecord $xml);summary=(Get-BuildRecord $summary);process=$intellijProcess;diagnostic=(Get-BuildRecord $log);nativeProcessReused=($null -ne $reuse)})
$processes.Add($intellijProcess)
Assert-EvidenceReportInputs
$jacocoDirectory=Join-Path $output 'JACOCO';[void][IO.Directory]::CreateDirectory($jacocoDirectory)
$properties=[ordered]@{classRoot=$admitted.identity.classRoot;sourceRoot=$admitted.identity.sourceRoot;xml=(Join-Path $jacocoDirectory 'evidence.xml');html=(Join-Path $jacocoDirectory 'unused-html')}
for($index=0;$index -lt 8;$index++){$properties['trace'+$index]=$admitted.value.jacoco[$index].trace.path}
foreach($value in $properties.Values){if($value -cmatch '[\r\n]'){throw 'Unexpected multiline reporter input path.'}}
$propertiesFile=Join-Path $jacocoDirectory 'inputs.properties'
[IO.File]::WriteAllText($propertiesFile,((@($properties.GetEnumerator()|ForEach-Object {$_.Key+'='+$_.Value.Replace([char]92,[char]47)}) -join "`n")+"`n"),[Text.UTF8Encoding]::new($false))
$gradleArguments=@(':evidence-verification:readPackagedEvidenceJacoco','--init-script',$prepared.initScript.path,('-PevidenceReadbackProperties='+$propertiesFile),'--offline','--no-daemon','--no-build-cache','--max-workers=1','--console=plain','--warning-mode=fail','--dependency-verification=strict')
$gradleArgumentsPath=Join-Path $jacocoDirectory 'arguments.json';Write-BuildJson $gradleArgumentsPath $gradleArguments
$pwsh=(Get-Process -Id $PID).Path
$gradle=Invoke-VerificationChild $pwsh @('-NoLogo','-NoProfile','-File',"$PSScriptRoot/Gradle-Child.ps1",'-ArgumentsFile',$gradleArgumentsPath) "$jacocoDirectory/gradle" 600
if(!$gradle.passed){throw 'Actual report-only evidence JaCoCo task failed.'}
$taskLines=@($gradle.stdout -split '\r?\n'|Where-Object {$_ -cmatch '^> Task :evidence-verification:readPackagedEvidenceJacoco(?: |$)'})
if($taskLines.Count -ne 1 -or $taskLines[0] -cmatch ' (?:UP-TO-DATE|SKIPPED|NO-SOURCE|FROM-CACHE|FAILED)$' -or $gradle.stdout -cmatch '(?m)^> Task :evidence-verification:run[A-Z].*Contracts'){throw 'Report-only JaCoCo task did not execute exactly once or replayed a workload.'}
$log=Join-Path $jacocoDirectory 'diagnostic.log';[IO.File]::WriteAllText($log,$gradle.stdout+$gradle.stderr,[Text.UTF8Encoding]::new($false))
$classification=Get-EvidenceReporterClassification 'JACOCO' $admitted.value.identity.path $properties.xml $log $SocketDirectory $gradle.nativeExit ''
Write-BuildJson "$jacocoDirectory/classification.json" $classification
$classifications.Add(@{engine='JACOCO';kind='evidence';value=$classification;classification=(Get-BuildRecord "$jacocoDirectory/classification.json");identity=$admitted.value.identity;xml=(Get-BuildRecord $properties.xml);process=(Get-BuildRecord "$jacocoDirectory/gradle/result.json");diagnostic=(Get-BuildRecord $log);nativeProcessReused=$false})
$processes.Add((Get-BuildRecord "$jacocoDirectory/gradle/result.json"))
Assert-EvidenceReportInputs
foreach($engine in @('INTELLIJ','JACOCO')){
    $directory=Join-Path $output "native-controls/$engine";[void][IO.Directory]::CreateDirectory($directory)
    $receipt=if($engine -ceq 'INTELLIJ'){$admitted.value.intellij[0].receipt.path}else{$admitted.value.jacoco[0].receipt.path}
    $vendorReceipt=if($engine -ceq 'INTELLIJ'){$prepared.vendorIntellijReceipt.path}else{$prepared.vendorJacocoReceipt.path}
    $xml=(@($classifications|Where-Object engine -CEQ $engine)[0]).xml.path
    $arguments=@('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',$nativeCp,'kxscoverageqa.NativeChecks',$engine,$admitted.value.identity.path,$prepared.vendorIdentity.path,$receipt,$vendorReceipt,$xml,(Join-Path $directory 'work'))
    $argumentFile=Write-JdkArgumentFile $arguments "$directory/native.args"
    $native=Invoke-VerificationChild $prepared.java.path @('@'+$argumentFile.path) "$directory/java" 300
    if(!$native.passed){throw 'Actual evidence native integrity controls failed.'}
    $result=$native.stdout|ConvertFrom-Json -AsHashtable
    if(!$result.completed -or !$result.allPassed -or $result.engine -cne $engine -or $result.matrix -cne 'coverage-native-integrity-both-v1' -or $result.count -ne 16){throw 'Evidence native integrity matrix/count differs.'}
    $controls.Add(@{engine=$engine;count=16;scope='EVIDENCE92_PLUS_INDEPENDENT_CURRENT_VENDOR_PAYLOAD_CONTROL';process=(Get-BuildRecord "$directory/java/result.json")})
    $processes.Add((Get-BuildRecord "$directory/java/result.json"))
    Assert-EvidenceReportInputs
}
$directory=Join-Path $output 'shared-controls';[void][IO.Directory]::CreateDirectory($directory)
$arguments=@('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',$intellijCp,'kotlinxmlsigner.verification.coverage.CoverageIntegrityControls',$admitted.value.identity.path,$prepared.vendorIdentity.path,$admitted.value.intellij[0].receipt.path,$prepared.vendorIntellijReceipt.path,(Join-Path $directory 'work'))
$argumentFile=Write-JdkArgumentFile $arguments "$directory/shared.args"
$native=Invoke-VerificationChild $prepared.java.path @('@'+$argumentFile.path) "$directory/java" 300
if(!$native.passed){throw 'Unchanged shared evidence integrity controls failed.'}
$result=$native.stdout|ConvertFrom-Json -AsHashtable
if(!$result.completed -or !$result.allPassed -or $result.matrix -cne 'coverage-integrity-v2' -or $result.total -ne 16 -or $result.expectedNativeDiagnostics -ne 1 -or [IO.File]::ReadAllLines("$directory/work/controls.txt").Count -ne 16){throw 'Unchanged shared evidence integrity matrix/count differs.'}
$controls.Add(@{engine='INTELLIJ';matrix='coverage-integrity-v2';count=16;process=(Get-BuildRecord "$directory/java/result.json")});$processes.Add((Get-BuildRecord "$directory/java/result.json"))
Assert-EvidenceReportInputs
$primaryPass=(@($classifications|Where-Object engine -CEQ 'INTELLIJ')[0]).value.moduleQualified
Write-BuildJson "$output/result.json" @{schema='packaged-evidence-native-reporting-result-v1';completed=$true;measurementValid=$true;primaryModulesPassed=$primaryPass;classifications=$classifications.ToArray();nativeControls=$controls.ToArray();processes=$processes.ToArray();newNativeProcesses=if($null -ne $reuse){4}else{6};reusedNativeProcesses=if($null -ne $reuse){2}else{0};reusedNativePrefix=$prepared.reusedNativePrefix;originalPrefixParentExit=if($null -ne $reuse){1}else{$null};originalPrefixParentProcessReceiptPresent=$false;ownedClasses=92;sourceFiles=41;callerSources=63;newWorkloads=0;privateCoverageResultsTransferred=$false;collection=$prepared.collection;collectionController=$admitted.controller;preparation=(Get-BuildRecord $Preparation);qaScopeAdaptation=$prepared.scopeAdaptation;qaResources=@($qaResources|ForEach-Object {Get-BuildRecord $_.FullName});allLibraryCapabilitiesPassed=$false;releaseQualified=$false;aggregateGate='SEPARATE_CORE306_PATCH8_EVIDENCE92_REQUIRED'}
if(!$primaryPass){throw 'Valid evidence primary coverage measurement failed95%/90%.'}
Write-Output 'EVIDENCE_NATIVE92_PRIMARY_PASS_JACOCO_PRESERVED_QA16_PER_ENGINE_SHARED16_NO_WORKLOAD_REPLAY'
