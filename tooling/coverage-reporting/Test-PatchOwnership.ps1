param(
    [Parameter(Mandatory)][string]$IdentityDirectory,
    [Parameter(Mandatory)][string]$OwnershipInputs,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. (Join-Path $PSScriptRoot 'Common.ps1')
Initialize-ReportingContext $IdentityDirectory $OwnershipInputs
$work=[IO.Path]::GetFullPath($OutputDirectory)
Require (!(Test-Path -LiteralPath $work)) 'Preserve patch ownership controls.'
[void][IO.Directory]::CreateDirectory($work)
$resultPath=Join-Path $work 'result.json'
$original=Properties $reportingIdentities.vendor
$matrix=@(
    @{id='PO001';mutation='NONE';expected=$true;reason=''},
    @{id='PO002';mutation='MISSING_CSV';expected=$false;reason='Patch ownership source-line CSV missing or changed.'},
    @{id='PO003';mutation='CHANGED_LINE';expected=$false;reason='Patch ownership source-line CSV missing or changed.'},
    @{id='PO004';mutation='DUPLICATE_LINE';expected=$false;reason='Patch ownership source-line CSV missing or changed.'},
    @{id='PO005';mutation='EXTRA_LINE';expected=$false;reason='Patch ownership source-line CSV missing or changed.'},
    @{id='PO006';mutation='WRONG_MAP_HASH';expected=$false;reason='Patch ownership map path/hash changed.'},
    @{id='PO007';mutation='WRONG_SOURCE_HASH';expected=$false;reason='Patch ownership source bytes changed.'},
    @{id='PO008';mutation='MISSING_SOURCE_ENTRY';expected=$false;reason='Patch ownership requires its one exact source.'}
)
$rows=[Collections.Generic.List[object]]::new()
foreach($engineLabel in @('INTELLIJ','JACOCO')) {
    foreach($case in $matrix) {
        $fields=[ordered]@{};foreach($key in $original.Keys){$fields[$key]=$original[$key]}
        switch($case.mutation) {
            MISSING_CSV {$fields.Remove('addedLines')}
            CHANGED_LINE {$lines=$fields.addedLines.Split(',');$lines[0]=([int]$lines[0]+1).ToString();$fields.addedLines=$lines -join ','}
            DUPLICATE_LINE {$lines=$fields.addedLines.Split(',');$lines[1]=$lines[0];$fields.addedLines=$lines -join ','}
            EXTRA_LINE {$fields.addedLines+=',1510'}
            WRONG_MAP_HASH {$fields.patchMapSha256='0'*64}
            WRONG_SOURCE_HASH {$key=@($fields.Keys|Where-Object {$_ -clike 'source.*'})[0];$fields[$key]='0'*64}
            MISSING_SOURCE_ENTRY {$key=@($fields.Keys|Where-Object {$_ -clike 'source.*'})[0];$fields.Remove($key)}
        }
        $accepted=$true;$reason=$null
        try{Assert-CurrentPatchOwnership $fields}catch{$accepted=$false;$reason=$_.Exception.Message}
        Require ($accepted -eq $case.expected -and ($accepted -or $reason -ceq $case.reason)) ('Patch ownership control differs: '+$engineLabel+'/'+$case.id+' '+$reason)
        $rows.Add(@{engineLabel=$engineLabel;id=$case.id;status='PASS';accepted=$accepted;actualReason=$reason})
    }
}
@{schema='current-patch-ownership-controls-v1';completed=$true;allPassed=$true;casesPerLabel=8;engineLabels=@('INTELLIJ','JACOCO');sameInputsAndExpectations=$true;sourceMaskLines=$collectionInputs.patchOwnership.sourceLineCount;matrix=$matrix;cases=$rows.ToArray();scope='SHARED_IDENTITY_CONTRACT_BY_IO; not execution of either engine';JVMExecuted=$false;counterOrCoverageCredit=0}|ConvertTo-Json -Depth 12|Set-Content -LiteralPath $resultPath -Encoding utf8NoBOM
Write-Output 'Patch ownership8 controls PASS for each engine label by IO; source scope/counters unchanged.'
