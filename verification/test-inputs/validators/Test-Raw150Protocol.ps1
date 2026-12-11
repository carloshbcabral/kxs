param([Parameter(Mandatory)][string]$ProjectRoot,[Parameter(Mandatory)][string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Initialize.ps1') -ProjectRoot $ProjectRoot
$taskRoot=Join-Path $ProjectRoot 'verification/test-inputs/matrices'
$taskWork=Join-Path $OutputRoot 'raw150-protocol-controls-v3'
if(Test-Path -LiteralPath $taskWork){throw 'Fresh raw protocol controls required.'}
$taskCases=@(
    @{id='RW001';mutation='NONE';accepted=$true;nativeExit=1},
    @{id='RW002';mutation='EMPTY_STDERR';accepted=$false;nativeExit=1},
    @{id='RW003';mutation='OTHER_MESSAGE';accepted=$false;nativeExit=1},
    @{id='RW004';mutation='OTHER_FRAME';accepted=$false;nativeExit=1},
    @{id='RW005';mutation='EXTRA_CAUSE';accepted=$false;nativeExit=1},
    @{id='RW006';mutation='WARNING';accepted=$false;nativeExit=1},
    @{id='RW007';mutation='OTHER_EXCEPTION';accepted=$false;nativeExit=1},
    @{id='RW008';mutation='NONE';accepted=$false;nativeExit=0},
    @{id='RW009';mutation='HIDDEN_FAILURE';accepted=$false;nativeExit=1},
    @{id='RW010';mutation='MISSING_ROW';accepted=$false;nativeExit=1},
    @{id='RW011';mutation='ALL_PASSED';accepted=$false;nativeExit=1},
    @{id='RW012';mutation='WRONG_DIGEST';accepted=$false;nativeExit=1}
)
[IO.Directory]::CreateDirectory($taskWork)|Out-Null
$taskResults=[Collections.Generic.List[object]]::new()
foreach($taskEngine in @('INTELLIJ','JACOCO')){
    $taskGoldenRoot=Join-Path $OutputRoot ('reports/'+$taskEngine)
    $taskProcess=Get-Content -LiteralPath (Join-Path $OutputRoot ('processes/'+$taskEngine+'/raw150/java/result.json')) -Raw|ConvertFrom-Json; if($taskProcess.nativeExit -ne 1 -or !$taskProcess.exited -or $taskProcess.timedOut -or $taskProcess.warnings.Count){throw 'Fresh actual raw150 native1 is required; controls remain NEX before collection.'}
    $taskGolden=Get-Content -LiteralPath (Join-Path $taskGoldenRoot 'raw150.json') -Raw|ConvertFrom-Json
    $taskGoldenStderr=[IO.File]::ReadAllText((Join-Path $OutputRoot ('processes/'+$taskEngine+'/raw150/java/stderr.log')))
    foreach($taskCase in $taskCases){
    $taskDirectory=Join-Path $taskWork ($taskEngine+'-'+$taskCase.id);[IO.Directory]::CreateDirectory($taskDirectory)|Out-Null
    $taskValue=$taskGolden|ConvertTo-Json -Depth 40|ConvertFrom-Json
    $taskStderr=$taskGoldenStderr
    switch($taskCase.mutation){
        EMPTY_STDERR {$taskStderr=''}
        OTHER_MESSAGE {$taskStderr=$taskStderr.Replace('The raw parser matrix retains required failing cases.','synthetic unrelated failure')}
        OTHER_FRAME {$taskStderr=$taskStderr.Replace('RawParserObservations.main','DifferentEntry.main')}
        EXTRA_CAUSE {$taskStderr+="`nCaused by: synthetic unrelated cause"}
        WARNING {$taskStderr+="`nWARNING: synthetic native diagnostic"}
        OTHER_EXCEPTION {$taskStderr=$taskStderr.Replace('java.lang.IllegalStateException','java.lang.IllegalArgumentException')}
        HIDDEN_FAILURE {@($taskValue.cases|Where-Object status -CEQ 'FAIL')[0].status='PASS'}
        MISSING_ROW {$taskValue.cases=@($taskValue.cases|Select-Object -SkipLast 1)}
        ALL_PASSED {$taskValue.allPassed=$true}
        WRONG_DIGEST {$taskValue.observationSha256='0'*64}
    }
    $taskReport=Join-Path $taskDirectory 'report.json';$taskError=Join-Path $taskDirectory 'stderr.log'
    $taskValue|ConvertTo-Json -Depth 40|Set-Content -LiteralPath $taskReport -Encoding utf8NoBOM
    [IO.File]::WriteAllText($taskError,$taskStderr,[Text.UTF8Encoding]::new($false))
    $taskAccepted=$true;$taskReason=''
    try{$specification=@($verificationRegistry.groups|Where-Object group -CEQ 'raw150')[0];ValidateReport $specification $taskValue $taskCase.nativeExit $taskStderr}catch{$taskAccepted=$false;$taskReason=$_.Exception.Message}
    if($taskAccepted -ne $taskCase.accepted){throw ('Raw terminal protocol result differs: '+$taskEngine+'/'+$taskCase.id+' '+$taskReason)}
    $taskResults.Add(@{engine=$taskEngine;id=$taskCase.id;status='PASS';accepted=$taskAccepted;observedReason=$taskReason})
}}
@{schema='raw150-terminal-protocol-controls-v3';completed=$true;allPassed=$true;casesPerEngine=12;engines=2;validatorInvocations=24;matrixSha256=(Get-FileHash -LiteralPath (Join-Path $taskRoot 'raw150-protocol-matrix-v3.json')).Hash.ToLowerInvariant();cases=$taskResults.ToArray();JVMExecuted=$false;nativeTraceReuse=$false;productBehaviorExecuted=$false}|ConvertTo-Json -Depth 10|Set-Content -LiteralPath (Join-Path $OutputRoot 'raw150-protocol-controls-result-v3.json') -Encoding utf8NoBOM
Write-Output 'Raw150 terminal protocol12 controls PASS for each engine by IO; no JVM/trace reuse.'
