param(
    [Parameter(Mandatory)][string]$OriginalBuildScript,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedOriginalBuildScriptSha256,
    [Parameter(Mandatory)][string]$CallerManifest,
    [Parameter(Mandatory)][string]$CompileReceipt,
    [Parameter(Mandatory)][string]$PrimaryReceipt,
    [Parameter(Mandatory)][string]$OriginBinding,
    [Parameter(Mandatory)][string]$FailedControllerDirectory,
    [Parameter(Mandatory)][string]$AttemptDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')
$manifest=Get-EvidenceInputs $CallerManifest
$original=Get-BuildRecord $OriginalBuildScript
if($original.sha256 -cne $ExpectedOriginalBuildScriptSha256){throw 'Expected original collector recipe differs.'}
$controller=Get-Content -LiteralPath "$FailedControllerDirectory/result.json" -Raw|ConvertFrom-Json -AsHashtable
$launch=Get-Content -LiteralPath "$FailedControllerDirectory/launch.json" -Raw|ConvertFrom-Json -AsHashtable
$stdout=[IO.File]::ReadAllText("$FailedControllerDirectory/stdout.log");$stderr=[IO.File]::ReadAllText("$FailedControllerDirectory/stderr.log")
if($controller.nativeExit -ne 1 -or !$controller.exited -or $controller.timedOut -or $controller.warnings.Count -ne 0 -or $controller.pid -ne $launch.pid -or $controller.stdout -cne $stdout -or $controller.stderr -cne $stderr -or $stderr -cnotmatch '> Actual92 AAR resources/hash/origins differ[.]' -or @($stdout -split '\r?\n'|Where-Object {$_ -cmatch '^> Task :evidence-verification:run[A-Z].*Contracts(?:IntelliJ)?(?: |$)'}).Count -ne 1 -or $stdout -cnotmatch '> Task :evidence-verification:runIntegrationContracts FAILED'){throw 'Original controller did not fail exclusively at the admitted origin newline comparison.'}
$trace=Get-BuildRecord "$AttemptDirectory/jacoco/runIntegrationContracts.exec"
$report=Get-BuildRecord "$AttemptDirectory/reports/contracts/runIntegrationContracts.json"
$log=Get-BuildRecord "$AttemptDirectory/reports/jacoco/runIntegrationContracts.log"
$observed=Get-BuildRecord "$AttemptDirectory/resources/jacoco/runIntegrationContracts.tsv"
if(@(Get-ChildItem -LiteralPath $AttemptDirectory -Recurse -File).Count -ne 4){throw 'Original failed attempt contains unexpected extra collector output.'}
$origin=Get-Content -LiteralPath $OriginBinding -Raw|ConvertFrom-Json -AsHashtable
Assert-EvidenceRecord $origin.resourceManifest
$expectedLines=[IO.File]::ReadAllLines($origin.resourceManifest.path);$actualLines=[IO.File]::ReadAllLines($observed.path)
if($expectedLines.Count -ne 92 -or $actualLines.Count -ne 92){throw 'Original actual92 resource scope differs.'}
for($index=0;$index -lt 92;$index++){if($expectedLines[$index] -cne $actualLines[$index]){throw 'Actual AAR resource tuple differs; newline admission is inapplicable.'}}
if($observed.sha256 -ceq $origin.resourceManifest.sha256){throw 'This admission requires the actual original newline-only disagreement.'}
$registry=Get-Content -LiteralPath $manifest.registry.path -Raw|ConvertFrom-Json -AsHashtable
$group=@($registry.groups|Where-Object matrix -CEQ 'timestamp-request-integration-v1')[0]
$contract=Get-Content -LiteralPath (Join-Path $script:VerificationProject $group.contract.path) -Raw|ConvertFrom-Json -AsHashtable
$result=Get-Content -LiteralPath $report.path -Raw|ConvertFrom-Json -AsHashtable
if(!$result.completed -or !$result.allPassed -or $result.matrix -cne $group.matrix -or $result.matrixSha256 -cne $group.reportedMatrixSha256 -or $result.cases.Count -ne 27){throw 'Original real27 corpus result is incomplete.'}
for($index=0;$index -lt 27;$index++){foreach($key in @('id','status','observation')){if($result.cases[$index][$key] -cne $contract.expectedRows[$index][$key]){throw 'Original real27 exact corpus result differs.'}}}
$taskLog=[IO.File]::ReadAllText($log.path)
if(!$taskLog.StartsWith("nativeExit=0`n",[StringComparison]::Ordinal) -or @(Get-EnabledToolWarnings $taskLog).Count -ne 0){throw 'Original actual JavaExec result did not pass cleanly.'}
$value=@{identity=$manifest.identity;artifact=$manifest.productArtifact;callerManifest=(Get-BuildRecord $CallerManifest);compileReceipt=(Get-BuildRecord $CompileReceipt);primaryReceipt=(Get-BuildRecord $PrimaryReceipt);originBinding=(Get-BuildRecord $OriginBinding)}
$identity=Read-EvidenceProperties $manifest.identity.path
$state=Get-EvidenceCollectionState $manifest $value $identity
$state.buildScriptSha256=$original.sha256
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(Test-Path -LiteralPath $output){throw 'Preserve the previous newline reconciliation.'}
[void][IO.Directory]::CreateDirectory($output)
[IO.File]::Copy($OriginalBuildScript,"$output/original-collector.gradle.kts",$false)
$receiptPath="$AttemptDirectory/jacoco/receipts/evidence-runIntegrationContracts.properties"
if(Test-Path -LiteralPath $receiptPath){throw 'Never overwrite an original/derived collector receipt.'}
$ids=[string[]]@($group.ids);[Array]::Sort($ids,[StringComparer]::Ordinal);$joined=$ids -join ',';$idsHash=Get-EvidenceTextHash $joined
$fields=[Collections.Generic.SortedDictionary[string,string]]::new([StringComparer]::Ordinal)
foreach($key in @('schema','corpus','identity','data','dataSha256','log','logSha256','report','reportSha256','engine','nativeExit','corpusIds','caseCount','expectedIdsSha256','observedIdsSha256','runtimeResource','runtimeResourceSha256','matrixSha256')){$fields.Add($key,'')}
$fields.schema='coverage-receipt-v1';$fields.corpus=$group.matrix;$fields.identity=$manifest.identity.sha256;$fields.engine='jacoco';$fields.nativeExit='0';$fields.corpusIds=$joined;$fields.caseCount='27';$fields.expectedIdsSha256=$idsHash;$fields.observedIdsSha256=$idsHash;$fields.matrixSha256=$group.reportedMatrixSha256
foreach($pair in @(@('data',$trace),@('log',$log),@('report',$report),@('runtimeResource',$observed))){$fields[$pair[0]]=if($pair[0] -ceq 'runtimeResource'){$pair[1].path}else{$pair[1].path.Replace([char]92,[char]47)};$fields[$pair[0]+'Sha256']=$pair[1].sha256}
foreach($key in $state.Keys){$fields.Add('before.'+$key,[string]$state[$key]);$fields.Add('after.'+$key,[string]$state[$key])}
[void][IO.Directory]::CreateDirectory((Split-Path -Parent $receiptPath))
[IO.File]::WriteAllText($receiptPath,((@($fields.GetEnumerator()|ForEach-Object {$_.Key+'='+$_.Value}) -join "`n")+"`n"),[Text.UTF8Encoding]::new($false))
$admission=@{schema='evidence-collector-origin-lines-io-admission-v1';passed=$true;task='runIntegrationContracts';engine='jacoco';matrix=$group.matrix;cases=27;resources=92;orderedOrdinalTuplesEqual=$true;trimsApplied=$false;uriNormalizationApplied=$false;newNativeProcesses=0;originalControllerExit=1;originalController=(Get-BuildRecord "$FailedControllerDirectory/result.json");originalLaunch=(Get-BuildRecord "$FailedControllerDirectory/launch.json");originalStdout=(Get-BuildRecord "$FailedControllerDirectory/stdout.log");originalStderr=(Get-BuildRecord "$FailedControllerDirectory/stderr.log");originalRecipe=(Get-BuildRecord "$output/original-collector.gradle.kts");expectedOrigin=$origin.resourceManifest;observedOrigin=$observed;trace=$trace;report=$report;log=$log;derivedReceipt=(Get-BuildRecord $receiptPath);state=$state;originalTaskReceiptExisted=$false;receiptProvenance='IO_DERIVED_FROM_REAL_NATIVE0_LOG_AND_DETERMINISTIC_ORIGINAL_RECIPE_STATE_NOT_A_NEW_NATIVE_PROCESS_RECEIPT';beforeStateProvenance='RECONSTRUCTED_FROM_ORIGINAL_RECIPE_AND_UNCHANGED_ADMITTED_INPUT_BYTES_AFTER_ITS_PREFLIGHT_SUCCEEDED';afterStateProvenance='CURRENT_IO_READBACK_SAME_ADMITTED_INPUT_BYTES';failurePreserved='RAW_CRLF_VERSUS_LF_TSV_BYTE_COMPARISON_ONLY'}
Write-BuildJson "$output/admission.json" $admission
Write-Output 'EVIDENCE_ORIGINAL27_NATIVE0_ORIGIN92_LINES_IO_ADMITTED_NO_WORKLOAD_REPLAY'
