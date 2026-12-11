# Input controls bind the completed IO test to its input hash and source implementation.
# This separate receipt avoids placing a self-reference into runner-inputs.json.
function Get-InputControlRecord([string]$Path) {
    if(![IO.Path]::IsPathFullyQualified($Path)){throw 'INPUT64_ABSOLUTE_RECORD_REQUIRED'}
    $file=Get-Item -LiteralPath $Path
    if($file -isnot [IO.FileInfo] -or $file.Length -le 0 -or $file.Length -gt 2097152){throw 'INPUT64_FILE_BOUND'}
    $node=$file;while($null -ne $node){if($node.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'INPUT64_REPARSE'};$node=if($node -is [IO.FileInfo]){$node.Directory}else{$node.Parent}}
    return [pscustomobject][ordered]@{path=$file.FullName;bytes=$file.Length;sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
}
function Read-VerificationInputControls([string]$Path,[string]$ExpectedSha256,[string]$Inputs,[string]$ExpectedInputSha256) {
    $record=Get-InputControlRecord $Path
    if($ExpectedSha256 -cnotmatch '^[a-f0-9]{64}$' -or $record.sha256 -cne $ExpectedSha256){throw 'INPUT64_RECEIPT_PIN'}
    $inputRecord=Get-InputControlRecord $Inputs
    if($inputRecord.sha256 -cne $ExpectedInputSha256){throw 'INPUT64_RUNNER_INPUT_PIN'}
    $value=Get-Content -LiteralPath $record.path -Raw|ConvertFrom-Json
    $manifest=Get-Content -LiteralPath $inputRecord.path -Raw|ConvertFrom-Json
    if($manifest.schema -cne 'verification-runner-inputs-v1'){throw 'INPUT64_RUNNER_INPUT_SCHEMA'}
    foreach($name in @('count','originalControls','primaryBindingControls','runtimeProfileControls','childrenStarted','productCaseCredit','coverageCredit')){if($value.$name -isnot [int] -and $value.$name -isnot [long]){throw 'INPUT64_TYPED_POPULATION'}}
    if($value.schema -cne 'portable-verification-input-controls-v1' -or $value.completed -isnot [bool] -or !$value.completed -or $value.passed -isnot [bool] -or !$value.passed -or $value.count -ne 64 -or $value.originalControls -ne 14 -or $value.primaryBindingControls -ne 24 -or $value.runtimeProfileControls -ne 26 -or $value.childrenStarted -ne 0 -or $value.productCaseCredit -ne 0 -or $value.coverageCredit -ne 0){throw 'INPUT64_SCOPE_OR_OUTCOME'}
    $rows=@($value.cases)
    if($rows.Count -ne 64){throw 'INPUT64_CLOSED_CASES'}
    for($n=0;$n -lt 64;$n++){if($rows[$n].id -cne ('PC{0:D3}' -f ($n+1)) -or $rows[$n].passed -isnot [bool] -or !$rows[$n].passed){throw 'INPUT64_CLOSED_CASES'}}
    foreach($pair in @(@($value.inputs,$inputRecord),@($value.implementation,(Get-InputControlRecord (Join-Path $manifest.repositoryRoot 'tooling/verification-runner/Test-Inputs.ps1'))))){
        $actual=Get-InputControlRecord $pair[0].path
        if($actual.sha256 -cne $pair[0].sha256 -or $actual.bytes -ne $pair[0].bytes -or $actual.sha256 -cne $pair[1].sha256 -or $actual.bytes -ne $pair[1].bytes -or ![string]::Equals($actual.path,$pair[1].path,[StringComparison]::OrdinalIgnoreCase)){throw 'INPUT64_IMPLEMENTATION_OR_INPUT_BINDING'}
    }
    $recipeRecord=Get-InputControlRecord $manifest.runnerRecipe.path
    if($recipeRecord.sha256 -cne $manifest.runnerRecipe.sha256 -or $recipeRecord.bytes -ne $manifest.runnerRecipe.bytes){throw 'INPUT64_RECIPE_BINDING'}
    $recipe=Get-Content -LiteralPath $recipeRecord.path -Raw|ConvertFrom-Json
    $entry=@($recipe.files|Where-Object path -CEQ 'Test-Inputs.ps1')
    if($entry.Count -ne 1 -or $entry[0].sha256 -cne $value.implementation.sha256 -or $entry[0].bytes -ne $value.implementation.bytes){throw 'INPUT64_CURRENT_IMPLEMENTATION_REQUIRED'}
    return [pscustomobject][ordered]@{record=$record;count=64;implementation=$value.implementation;inputs=$inputRecord;policy=(Get-InputControlRecord (Join-Path $PSScriptRoot 'Read-InputControls.ps1'));nativeProcessesStarted=0;coverageCredit=0}
}
