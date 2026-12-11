function Assert-AppendInputSelection($Inputs,$Manifest) {
    Require ($Manifest.schema -ceq 'multisignature-public-source-inputs-v1' -and $Manifest.sourceCount -eq 25 -and $Manifest.sources.Count -eq 25 -and $Manifest.friendCoreAllowed -is [bool] -and !$Manifest.friendCoreAllowed -and $Manifest.inputFiles.Count -eq 26) 'APPEND_INPUT_MANIFEST_SCOPE'
    $pool=@($Inputs.callerPools|Where-Object name -CEQ 'multisignature')
    Require ($pool.Count -eq 1) 'APPEND_INPUT_POOL'
    Require ($pool[0].friend -is [bool] -and !$pool[0].friend) 'APPEND_INPUT_FRIEND'
    SameIds @($Inputs.callerRuntimeProfiles.multisignature) @('multisignature') $true
    Require ($pool[0].sourceInputs.Count -eq 25) 'APPEND_INPUT_SOURCES'
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($row in $pool[0].sourceInputs){
        Require ($names.Add([IO.Path]::GetFullPath($row.path))) 'APPEND_INPUT_SOURCE_ALIAS'
        $matches=@($Manifest.sources|Where-Object {[IO.Path]::GetFullPath((Join-Path $Inputs.repositoryRoot $_.path)) -ceq [IO.Path]::GetFullPath($row.path)})
        Require ($matches.Count -eq 1 -and $matches[0].sha256 -ceq $row.sha256 -and $matches[0].bytes -eq $row.bytes) 'APPEND_INPUT_SOURCE_BYTES'
    }
    $owned=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($row in $Inputs.measuredClasses){$null=$owned.Add($row.relativePath)}
    foreach($row in $pool[0].resources){Require (!$owned.Contains($row.resource)) 'APPEND_INPUT_SHADOW'}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($row in $Manifest.inputFiles){
        Require ($row.path -is [string] -and $row.path.StartsWith('verification/test-inputs/multisignature/',[StringComparison]::Ordinal) -and '..' -cnotin $row.path.Split('/') -and !$row.path.Contains([char]92) -and !$row.path.Contains(':') -and $seen.Add($row.path)) 'APPEND_INPUT_ASSET_PATH'
        $path=Join-Path $Inputs.repositoryRoot $row.path
        Require ((Get-Item -LiteralPath $path).Length -eq $row.bytes -and (Hash $path) -ceq $row.sha256) 'APPEND_INPUT_ASSET_BYTES'
    }
}
function Get-AppendInputControlCases($Inputs,$Manifest) {
    $inputsJson=ConvertTo-Json -InputObject $Inputs -Depth 50;$manifestJson=ConvertTo-Json -InputObject $Manifest -Depth 50
    $matrix=@(
        @{id='AP001';mutation='POSITIVE';prefix=''},
        @{id='AP002';mutation='MISSING_POOL';prefix='APPEND_INPUT_POOL'},
        @{id='AP003';mutation='PROFILE';prefix='Missing, extra or duplicate IDs.'},
        @{id='AP004';mutation='FRIEND';prefix='APPEND_INPUT_FRIEND'},
        @{id='AP005';mutation='SOURCE';prefix='APPEND_INPUT_SOURCE_BYTES'},
        @{id='AP006';mutation='MISSING_ASSET';prefix='APPEND_INPUT_MANIFEST_SCOPE'},
        @{id='AP007';mutation='ASSET_HASH';prefix='APPEND_INPUT_ASSET_BYTES'},
        @{id='AP008';mutation='PRODUCT_SHADOW';prefix='APPEND_INPUT_SHADOW'}
    )
    foreach($case in $matrix){
        $value=$inputsJson|ConvertFrom-Json;$sources=$manifestJson|ConvertFrom-Json
        switch($case.mutation){
            POSITIVE {}
            MISSING_POOL {$value.callerPools=@($value.callerPools|Where-Object name -CNE 'multisignature')}
            PROFILE {$value.callerRuntimeProfiles.multisignature+=@('internal')}
            FRIEND {@($value.callerPools|Where-Object name -CEQ 'multisignature')[0].friend=$true}
            SOURCE {@($value.callerPools|Where-Object name -CEQ 'multisignature')[0].sourceInputs[0].sha256='0'*64}
            MISSING_ASSET {$sources.inputFiles=@($sources.inputFiles|Select-Object -SkipLast 1)}
            ASSET_HASH {$sources.inputFiles[0].sha256='0'*64}
            PRODUCT_SHADOW {@($value.callerPools|Where-Object name -CEQ 'multisignature')[0].resources+=@([pscustomobject]@{resource=$value.measuredClasses[0].relativePath;bytes=1;sha256='0'*64})}
            default {throw 'UNKNOWN_APPEND_INPUT_CONTROL'}
        }
        $reason=$null;try{Assert-AppendInputSelection $value $sources}catch{$reason=$_.Exception.Message}
        Require (($case.mutation -ceq 'POSITIVE' -and $null -eq $reason) -or ($case.mutation -cne 'POSITIVE' -and $null -ne $reason -and $reason.StartsWith($case.prefix,[StringComparison]::Ordinal))) ('APPEND_INPUT_CONTROL_FAILED '+$case.id+' '+$reason)
        [ordered]@{id=$case.id;mutation=$case.mutation;passed=$true;rejected=($case.mutation -cne 'POSITIVE');reason=$reason}
    }
}
function Read-AppendInputControls([string]$Path,[string]$ExpectedSha256,[string]$Inputs,[string]$ExpectedInputSha256) {
    $record=Get-InputControlRecord $Path;$inputRecord=Get-InputControlRecord $Inputs
    Require ($ExpectedSha256 -cmatch '^[a-f0-9]{64}$' -and $record.sha256 -ceq $ExpectedSha256 -and $inputRecord.sha256 -ceq $ExpectedInputSha256) 'APPEND_INPUT_CONTROL_PIN'
    $value=Json $record.path;$manifest=Json $Inputs
    Require ($value.schema -ceq 'append-supplemental-input-controls-v1' -and $value.passed -is [bool] -and $value.passed -and $value.count -eq 8 -and $value.cases.Count -eq 8 -and $value.nativeProcessesStarted -eq 0 -and $value.productCaseCredit -eq 0 -and $value.coverageCredit -eq 0 -and $value.inputs.sha256 -ceq $ExpectedInputSha256 -and $value.inputs.bytes -eq $inputRecord.bytes) 'APPEND_INPUT_CONTROL_SCOPE'
    $implementation=Get-InputControlRecord (Join-Path $PSScriptRoot 'Append-Inputs.ps1')
    Require ($value.implementation.sha256 -ceq $implementation.sha256 -and $value.implementation.bytes -eq $implementation.bytes) 'APPEND_INPUT_CONTROL_IMPLEMENTATION'
    $sources=Json (Join-Path $manifest.repositoryRoot 'verification/test-inputs/multisignature/source-manifest.json')
    $cases=@(Get-AppendInputControlCases $manifest $sources)
    Require ((ConvertTo-AppendStableJson @($value.cases)) -ceq (ConvertTo-AppendStableJson @($cases))) 'APPEND_INPUT_CONTROL_READONLY_REAPPLICATION'
    [pscustomobject]@{record=$record;count=8;implementation=$implementation;inputs=$inputRecord;nativeProcessesStarted=0;coverageCredit=0}
}
