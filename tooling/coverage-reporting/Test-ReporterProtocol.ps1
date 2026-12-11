param(
    [Parameter(Mandatory)][string]$IdentityDirectory,
    [Parameter(Mandatory)][string]$OwnershipInputs,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$SocketDirectory
)
. (Join-Path $PSScriptRoot 'Common.ps1')
Initialize-ReportingContext $IdentityDirectory $OwnershipInputs
$taskRoot=$PSScriptRoot
$taskWork=[IO.Path]::GetFullPath($OutputDirectory)
Require (!(Test-Path -LiteralPath $taskWork)) 'Fresh protocol controls required.'
$taskCases=(Json (Join-Path $taskRoot 'reporter-protocol-matrix-v1.json')).cases
Require ($taskCases.Count -eq 17) 'Reporter protocol matrix count differs.'
[IO.Directory]::CreateDirectory($taskWork)|Out-Null
$taskResults=[Collections.Generic.List[object]]::new()
foreach($taskCase in $taskCases){
    $taskDirectory=Join-Path $taskWork $taskCase.id;[IO.Directory]::CreateDirectory($taskDirectory)|Out-Null
    $taskXml=Join-Path $taskDirectory 'native.xml';$taskSummary=Join-Path $taskDirectory 'native.properties';$taskLog=Join-Path $taskDirectory 'native.log'
    $taskBranch='<counter type="BRANCH" missed="10" covered="90"/>'
    if($taskCase.mutation -ceq 'MISSING_COUNTER'){$taskBranch=''}
    if($taskCase.mutation -ceq 'DUPLICATE_COUNTER'){$taskBranch+=$taskBranch}
    if($taskCase.mutation -cne 'MISSING_XML'){[IO.File]::WriteAllText($taskXml,('<report><counter type="LINE" missed="'+(100-$taskCase.lines)+'" covered="'+$taskCase.lines+'"/>'+$taskBranch+'</report>'),[Text.UTF8Encoding]::new($false))}
    $taskHash=if(Test-Path -LiteralPath $taskXml){(Get-FileHash -LiteralPath $taskXml).Hash.ToLowerInvariant()}else{'0'*64}
    $taskFields=[ordered]@{schema='coverage-summary-v1';kind='core';identitySha256=(Get-FileHash -LiteralPath $reportingIdentities.core).Hash.ToLowerInvariant();xmlSha256=$taskHash;lineCovered=[string]$taskCase.lines;lineTotal='100';branchCovered='90';branchTotal='100';linePass=([int]$taskCase.lines -ge 95).ToString().ToLowerInvariant();branchPass='true';requiredLinePercent='95';requiredBranchPercent='90'}
    if($taskCase.mutation -ceq 'WRONG_XML_HASH'){$taskFields.xmlSha256='0'*64}
    $taskText=($taskFields.Keys|ForEach-Object{$_+'='+$taskFields[$_]}) -join "`n"
    if($taskCase.mutation -ceq 'DUPLICATE_SUMMARY_KEY'){$taskText+="`nlinePass=true"}
    [IO.File]::WriteAllText($taskSummary,$taskText+"`n",[Text.UTF8Encoding]::new($false))
    $taskDiagnostic=''
    if($taskCase.exit -ne 0 -and $taskCase.engine -ceq 'INTELLIJ'){$taskDiagnostic='Exception in thread "main" java.lang.IllegalStateException: Coverage failed: lines '+$taskCase.lines+'/100, branches 90/100; require95%/90%.'+"`n"+"`tat kotlinxmlsigner.verification.coverage.CoverageReportMain.report(CoverageReportMain.kt:1)`n`tat kotlinxmlsigner.verification.coverage.CoverageReportMain.main(CoverageReportMain.kt:1)`n"}
    if($taskCase.mutation -ceq 'UNEXPECTED_EXCEPTION'){$taskDiagnostic='Exception in thread "main" java.lang.IllegalStateException: synthetic unrelated failure'}
    if($taskCase.mutation -ceq 'EXTRA_CAUSE'){$taskDiagnostic+='Caused by: synthetic unrelated cause'}
    if($taskCase.mutation -ceq 'WARNING'){$taskDiagnostic='WARNING: synthetic diagnostic'}
    [IO.File]::WriteAllText($taskLog,$taskDiagnostic,[Text.UTF8Encoding]::new($false))
    $taskAccepted=$true;$taskReason=''
    try {& (Join-Path $taskRoot 'ReporterGuard.ps1') -Engine $taskCase.engine -Kind core -IdentityDirectory $IdentityDirectory -OwnershipInputs $OwnershipInputs -SocketDirectory $SocketDirectory -XmlPath $taskXml -SummaryPath $taskSummary -LogPath $taskLog -NativeExit $taskCase.exit -NativeTaskSucceeded:($taskCase.mutation -cne 'TASK_FAILURE')}
    catch {$taskAccepted=$false;$taskReason=$_.Exception.Message}
    if($taskAccepted -ne $taskCase.accepted){throw ('Unexpected protocol classification: '+$taskCase.id+' '+$taskReason)}
    if(-not $taskAccepted -and -not $taskReason.StartsWith($taskCase.reason,[StringComparison]::Ordinal)){throw ('Wrong rejection category: '+$taskCase.id+' '+$taskReason)}
    $taskClassification=Get-Content -Raw -LiteralPath ([IO.Path]::ChangeExtension($taskXml,'reporter-classification.json'))|ConvertFrom-Json
    if($taskAccepted -and ($taskClassification.integrationAccepted -ne $true -or $taskClassification.thresholdPass -ne $taskCase.gate)){throw ('Expected gate state differs: '+$taskCase.id)}
    $taskResults.Add(@{id=$taskCase.id;status='PASS';accepted=$taskAccepted;reason=$taskReason;gate=if($taskAccepted){$taskClassification.thresholdPass}else{$null}})
}
@{schema='native-reporter-protocol-controls-v1';completed=$true;allPassed=$true;count=17;matrixSha256=(Get-FileHash -LiteralPath (Join-Path $taskRoot 'reporter-protocol-matrix-v1.json')).Hash.ToLowerInvariant();cases=$taskResults.ToArray();productCoverageClaims=0;JVMExecuted=$false}|ConvertTo-Json -Depth 10|Set-Content -LiteralPath (Join-Path $taskWork 'result.json') -Encoding utf8NoBOM
Write-Output 'Reporter protocol controls17 PASS by IO; synthetic fixtures are not product coverage.'
