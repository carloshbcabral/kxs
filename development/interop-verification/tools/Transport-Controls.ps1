function Test-CreationTransport($Native, $Inputs, $Matrix) {
function MutateField($Value, [int]$LineIndex, [int]$FieldIndex, [string]$Replacement) {
    $lines = @($Value.stdout -split '\r?\n' | Where-Object { $_ -ne '' })
    $fields = $lines[$LineIndex].Split("`t")
    $fields[$FieldIndex] = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Replacement))
    $lines[$LineIndex] = $fields -join "`t"
    $Value.stdout = ($lines -join "`n") + "`n"
}
$controlIds = @('missing-row', 'duplicate-id', 'unknown-id', 'wrong-xml-hash', 'wrong-key-hash', 'wrong-signature-outcome', 'wrong-canonical-mutation', 'missing-provider-marker', 'extra-warning', 'missing-warning', 'wrong-warning-digest', 'unknown-diagnostic-context')
$controls = @()
foreach ($id in $controlIds) {
    $mutant = $Native | ConvertTo-Json -Depth 30 | ConvertFrom-Json
    switch ($id) {
        'missing-row' { $lines = @($mutant.stdout -split '\r?\n' | Where-Object { $_ -ne '' }); $mutant.stdout = (@($lines[0]) + @($lines | Select-Object -Skip 2)) -join "`n" }
        'duplicate-id' { MutateField $mutant 4 0 'EI001' }
        'unknown-id' { MutateField $mutant 1 0 'EI999' }
        'wrong-xml-hash' { MutateField $mutant 1 8 ('0' * 64) }
        'wrong-key-hash' { MutateField $mutant 1 9 ('0' * 64) }
        'wrong-signature-outcome' { MutateField $mutant 1 2 'FALSE' }
        'wrong-canonical-mutation' { MutateField $mutant 2 10 ('0' * 64) }
        'missing-provider-marker' { $mutant.stdout = $mutant.stdout.Replace('PROVIDERS_UNCHANGED', '') }
        'extra-warning' { $mutant.stderr += "`nWARNING: Unexpected runtime diagnostic.`n" }
        'missing-warning' { $mutant.stderr = [regex]::new('(?m)^WARNING: [^\r\n]*\r?\n').Replace($mutant.stderr, '', 1) }
        'wrong-warning-digest' { $mutant.stderr = [regex]::new('(?m)^WARNING: Expected Digest: [^\r\n]*').Replace($mutant.stderr, ('WARNING: Expected Digest: ' + ('A' * 43) + '='), 1) }
        'unknown-diagnostic-context' { $mutant.stderr = $mutant.stderr.Replace("ORACLE_CASE_BEGIN`tEI001`tORIGINAL", "ORACLE_CASE_BEGIN`tEI999`tORIGINAL") }
    }
    $diagnostic = $null
    try {
        $observation = Assert-CreationObservation -Native $mutant -Inputs $inputs -Matrix $matrix
        Require $observation.allExpectedChecksPassed 'Native rows or mutation relationships failed expected criteria.'
    } catch { $diagnostic = $_.Exception.Message }
    Require ($null -ne $diagnostic) ('Transport mutant accepted: ' + $id)
    $controls += @{ id = $id; rejected = $true; diagnostic = $diagnostic; scope = 'IO_ONLY_SAME_RUNTIME_VALIDATOR' }
}
return $controls
}
