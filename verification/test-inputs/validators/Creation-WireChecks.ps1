function Check-PreservationWire($Runtime,[string]$Wire){
 $present=Test-Path -LiteralPath $Wire -PathType Leaf
 $lines=if($present){@([IO.File]::ReadAllText($Wire) -split '\r?\n'|Where-Object {$_ -cne ''})}else{@()}
 $rows=@($lines|Where-Object {$_ -cmatch '^CREATION72\tC[0-9]{3}\tPASS$'})
 $ids=@($rows|ForEach-Object {($_ -split "`t")[1]});$expected=@(1..72|ForEach-Object {'C{0:D3}' -f $_})
 $idsMatch=($ids -join ',') -ceq ($expected -join ',')
 $markers=@("CREATION72`tWRONG_KEY_PAIR`tPASS","CREATION72_MUTATIONS`t72`t72`t18`t54","CREATION72_COMPLETE`t72`t1`tFUNCTIONAL_DIAGNOSTIC_ONLY")
 $markersMatch=@($markers|Where-Object {$marker=$_;@($lines|Where-Object {$_ -ceq $marker}).Count -ne 1}).Count -eq 0
 $passed=$Runtime.nativeExit -eq 0 -and !$Runtime.timedOut -and $Runtime.warnings.Count -eq 0 -and $present -and $lines.Count -eq 75 -and $idsMatch -and $markersMatch
 @{passed=$passed;positiveRows=$rows.Count;orderedIdsMatch=$idsMatch;exactMarkersMatch=$markersMatch;mutationRows=144;wrongPairRows=1;wirePresent=$present}
}
function Check-BoundaryWire($Runtime,$ExpectedIds){
 $rows=@($Runtime.stdout -split '\r?\n'|Where-Object {$_ -cmatch '^CREATION_BOUNDARY\tCB[0-9]{3}\tPASS$'})
 $ids=@($rows|ForEach-Object {($_ -split "`t")[1]})
 $idsMatch=($ids -join ',') -ceq ($ExpectedIds -join ',')
 @{passed=($Runtime.nativeExit -eq 0 -and !$Runtime.timedOut -and $Runtime.warnings.Count -eq 0 -and $idsMatch -and $Runtime.stdout.Contains("CREATION_BOUNDARY_COMPLETE`t25`tFUNCTIONAL_DIAGNOSTIC_ONLY",[StringComparison]::Ordinal));rows=$rows.Count;orderedIdsMatch=$idsMatch}
}
function Check-KeyWire($Runtime,[string]$Wire,$Expected){
 $rows=if(Test-Path -LiteralPath $Wire){@([IO.File]::ReadAllLines($Wire))}else{@()}
 $failures=@($rows|Where-Object {($_ -split "`t")[-1] -cne 'true'})
 $factsMatch=$rows.Count -eq 3 -and $Expected.Count -eq 3
 if($factsMatch){foreach($index in 0..2){$fields=$rows[$index].Split("`t");if($fields.Count -ne 5 -or $fields[0] -cne $Expected[$index].id -or $fields[1] -cne $Expected[$index].expected -or $fields[2] -cne $Expected[$index].expected -or $fields[3] -cne '0' -or $fields[4] -cne 'true'){$factsMatch=$false}}}
 @{passed=($factsMatch -and $rows.Count -eq 3 -and !$Runtime.timedOut -and $Runtime.warnings.Count -eq 0 -and $failures.Count -eq 0 -and $Runtime.nativeExit -eq 0);rows=$rows;failedContracts=$failures.Count}
}
function Check-CumulativeWire($Runtime,[string]$Directory){
 $summaryPath=Join-Path $Directory 'summary.json';$wire=Join-Path $Directory 'observations.tsv'
 $summary=if(Test-Path -LiteralPath $summaryPath){Get-Content -LiteralPath $summaryPath -Raw|ConvertFrom-Json}else{$null}
 $wireValid=$false;$passing=0
 if($null -ne $summary -and (Test-Path -LiteralPath $wire)){
  $rows=@([IO.File]::ReadAllLines($wire));$expectedIds=@('KP-OBS001','KP004','KP005','KP006')
  if($rows.Count -ne 4 -or $summary.wireSha256 -cne (Get-HostHash $wire) -or $summary.measurementFreezeSha256 -cne (Get-HostHash (Join-Path $Directory 'measurement-freeze.json'))){throw 'Observed wire/count/measurement identity changed.'}
  foreach($index in 0..3){
   $fields=$rows[$index].Split("`t")
   if($fields.Count -ne 8 -or $fields[0] -cne $expectedIds[$index] -or $fields[2] -cnotmatch '^(CREATED|(?:XML|SIGNATURE|REFERENCE|RECEIPT|COVERAGE)\.[A-Z_]+)$' -or $fields[6] -cnotin @('true','false') -or $fields[7] -cnotin @('true','false')){throw 'Observed row shape differs.'}
   foreach($position in 3..5){if($fields[$position] -cnotmatch '^[0-9]+$'){throw 'Invalid getter count.'}}
   $positive=$index -in @(0,2);$expectedCode=if($positive){'CREATED'}else{'SIGNATURE.CANONICAL_BYTES_LIMIT'}
   if($fields[1] -cne $expectedCode){throw 'Expected outcome was changed in producer.'}
   $actualPass=if($positive){$fields[2] -ceq 'CREATED' -and [int]$fields[3] -gt 0 -and $fields[6] -ceq 'true'}else{$fields[2] -ceq $expectedCode -and ([long]$fields[3]+[long]$fields[4]+[long]$fields[5]) -eq 0}
   if($actualPass.ToString().ToLowerInvariant() -cne $fields[7]){throw 'Producer assertion claim differs from facts.'}
   if($actualPass){$passing++}
  }
  if($summary.allPassed -ne ($passing -eq 4)){throw 'Aggregate assertion claim differs.'};$wireValid=$true
 }
 $completed=$null -ne $summary -and $summary.completed -and $summary.count -eq 4 -and $wireValid
 @{passed=($completed -and $summary.allPassed -and $Runtime.nativeExit -eq 0 -and !$Runtime.timedOut -and $Runtime.warnings.Count -eq 0);observationCompleted=$completed;passedRows=$passing;wireValidated=$wireValid}
}
