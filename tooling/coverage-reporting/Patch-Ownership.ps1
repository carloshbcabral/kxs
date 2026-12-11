# Input ownership validation only. Native XML, executable rows and counters are never rewritten.
function Assert-CurrentPatchOwnership([Collections.IDictionary]$IdentityFields) {
    $expected=$collectionInputs.patchOwnership
    Require ($IdentityFields.Contains('addedLines') -and $IdentityFields.addedLines -ceq $expected.csv) 'Patch ownership source-line CSV missing or changed.'
    Require ((Same-ReportingPath $IdentityFields.patchMap $expected.map.path) -and $IdentityFields.patchMapSha256 -ceq $expected.map.sha256 -and (Hash $IdentityFields.patchMap) -ceq $expected.map.sha256) 'Patch ownership map path/hash changed.'
    $map=Json $IdentityFields.patchMap
    Require ($map.completed -eq $true -and @($map.addedLines).Count -eq $expected.sourceLineCount -and (@($map.addedLines) -join ',') -ceq $expected.csv) 'Current patch map ownership changed.'
    $sourceKeys=@($IdentityFields.Keys|Where-Object {$_ -clike 'source.*'})
    Require ($sourceKeys.Count -eq 1) 'Patch ownership requires its one exact source.'
    $source=Join-Path $IdentityFields.sourceRoot $sourceKeys[0].Substring(7)
    Require ((Same-ReportingPath $source $expected.source.path) -and $IdentityFields[$sourceKeys[0]] -ceq $expected.source.sha256 -and $map.patchedSha256 -ceq $expected.source.sha256 -and (Hash $source) -ceq $expected.source.sha256) 'Patch ownership source bytes changed.'
    $sourceLines=[IO.File]::ReadAllLines($source)
    $seen=[Collections.Generic.HashSet[int]]::new()
    $previousLine=0
    foreach($line in $map.addedLines){Require ($line -is [long] -or $line -is [int]) 'Patch ownership line is not integral.';Require ($line -gt $previousLine -and $line -le $sourceLines.Count -and $seen.Add([int]$line)) 'Patch ownership lines invalid, duplicated or reordered.';$previousLine=$line}
}
