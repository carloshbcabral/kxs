function Assert-CreationObservation($Native, $Inputs, $Matrix) {
    function Check([bool]$Condition, [string]$Message) { if (!$Condition) { throw $Message } }
    $lines = @($Native.stdout -split '\r?\n' | Where-Object { $_ -ne '' })
    Check ($lines.Count -eq 362 -and $lines[0] -ceq 'PARSER_CONTROLS_PASS' -and $lines[-1] -ceq 'PROVIDERS_UNCHANGED') 'Missing native observations or process markers.'
    $rows = @()
    for ($index = 0; $index -lt 360; $index++) {
        $fixtureIndex = [Math]::Floor($index / 3)
        $scenarioIndex = $index % 3
        $case = $Matrix.cases[$fixtureIndex]
        $input = $Inputs.rows[$fixtureIndex]
        $expected = $case.scenarios[$scenarioIndex]
        [string[]]$fields = @($lines[$index + 1].Split("`t") | ForEach-Object { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_)) })
        Check ($fields.Count -eq 13) 'Unexpected native row field count.'
        Check ($fields[0] -ceq $case.id -and $fields[1] -ceq $expected.id -and $fields[8] -ceq $input.xml.sha256 -and $fields[9] -ceq $input.publicKey.sha256) 'Native row identity or original byte binding changed.'
        $matched = $fields[2] -ceq $expected.signature.ToString().ToUpperInvariant() -and $fields[4] -ceq $expected.references.ToString().ToUpperInvariant() -and $fields[6] -ceq $expected.full.ToString().ToUpperInvariant() -and $fields[3] -ceq '' -and $fields[5] -ceq '' -and $fields[7] -ceq '' -and $fields[12] -ceq 'NATIVE_OBSERVATION'
        $rows += @{ id = $fields[0]; scenario = $fields[1]; signature = @{ state = $fields[2]; exception = $fields[3] }; references = @{ state = $fields[4]; exception = $fields[5] }; full = @{ state = $fields[6]; exception = $fields[7] }; xmlSha256 = $fields[8]; publicKeySha256 = $fields[9]; canonicalSignedInfoSha256 = $fields[10]; rawSignatureSha256 = $fields[11]; phase = $fields[12]; matchesExpected = $matched }
    }
    $relations = @()
    for ($index = 0; $index -lt 120; $index++) {
        $original = $rows[$index * 3]
        $payload = $rows[$index * 3 + 1]
        $signedInfo = $rows[$index * 3 + 2]
        $matched = $original.canonicalSignedInfoSha256 -cmatch '^[a-f0-9]{64}$' -and $original.rawSignatureSha256 -cmatch '^[a-f0-9]{64}$' -and $payload.canonicalSignedInfoSha256 -ceq $original.canonicalSignedInfoSha256 -and $signedInfo.canonicalSignedInfoSha256 -cne $original.canonicalSignedInfoSha256 -and $payload.rawSignatureSha256 -ceq $original.rawSignatureSha256 -and $signedInfo.rawSignatureSha256 -ceq $original.rawSignatureSha256
        $relations += @{ id = $original.id; canonicalAndSignatureMutationRelationshipsMatch = $matched }
    }
    $warningRows = @()
    $current = $null
    $warnings = @()
    $headers = 0
    $position = 0
    foreach ($line in ($Native.stderr -split '\r?\n')) {
        if ($line -ceq '') { continue }
        if ($line.StartsWith('ORACLE_CASE_BEGIN' + "`t", [StringComparison]::Ordinal)) {
            Check ($null -eq $current -and $position -lt 360) 'Overlapping or extra native diagnostic context.'
            $fields = $line.Split("`t")
            $expectedRow = $rows[$position]
            Check ($fields.Count -eq 3 -and $fields[1] -ceq $expectedRow.id -and $fields[2] -ceq $expectedRow.scenario) 'Diagnostic context identity differs.'
            $current = $expectedRow
            $warnings = @()
            continue
        }
        if ($line.StartsWith('ORACLE_CASE_END' + "`t", [StringComparison]::Ordinal)) {
            Check ($null -ne $current) 'Native diagnostic end without context.'
            $fields = $line.Split("`t")
            Check ($fields.Count -eq 3 -and $fields[1] -ceq $current.id -and $fields[2] -ceq $current.scenario) 'Diagnostic context end differs.'
            $fixtureIndex = [Math]::Floor($position / 3)
            $input = $Inputs.rows[$fixtureIndex]
            switch ($current.scenario) {
                'ORIGINAL' { Check ($warnings.Count -eq 0) 'Original positive observation emitted a warning.' }
                'PAYLOAD_TAMPER' {
                    Check ($warnings.Count -eq 6) 'Expected exactly six native digest-mismatch diagnostics.'
                    $expectedUri = 'WARNING: Verification failed for URI "' + $input.referenceUri + '"'
                    $expectedDigest = 'WARNING: Expected Digest: ' + $input.expectedDigestBase64
                    Check ($warnings[0] -ceq $expectedUri -and $warnings[3] -ceq $expectedUri -and $warnings[1] -ceq $expectedDigest -and $warnings[4] -ceq $expectedDigest) 'Native negative diagnostic URI or expected digest differs.'
                    Check ($warnings[2] -ceq $warnings[5] -and $warnings[2] -cmatch '^WARNING: Actual Digest: ([A-Za-z0-9+/]{43}=)$') 'Native negative digest observations differ or are malformed.'
                    $actualDigest = $Matches[1]
                    Check ([Convert]::FromBase64String($actualDigest).Length -eq 32 -and $actualDigest -cne $input.expectedDigestBase64) 'Native negative actual digest did not differ.'
                }
                'SIGNED_INFO_TAMPER' { Check ($warnings.Count -eq 1 -and $warnings[0] -ceq 'WARNING: Signature verification failed.') 'Expected one exact native invalid-SignedInfo diagnostic.' }
                default { throw 'Unknown native diagnostic scenario.' }
            }
            $warningRows += @{ id = $current.id; scenario = $current.scenario; count = $warnings.Count; scope = 'EXPECTED_NEGATIVE_RUNTIME_DIAGNOSTICS_NOT_TOOL_WARNINGS'; lines = $warnings }
            $current = $null
            $position++
            continue
        }
        Check ($null -ne $current) 'Diagnostic outside the declared native observation.'
        if ($line -cmatch '^.+ org\.apache\.xml\.security\.signature\.(?:Reference verify|XMLSignature checkSignatureValue)$') { $headers++; continue }
        Check ($line.StartsWith('WARNING: ', [StringComparison]::Ordinal)) 'Unexpected native stderr diagnostic.'
        $warnings += $line
    }
    Check ($null -eq $current -and $position -eq 360 -and $headers -eq 840) 'Native diagnostic contexts or headers incomplete.'
    $warningCount = @($warningRows | ForEach-Object lines).Count
    Check ($warningCount -eq 840 -and $Native.warnings.Count -eq 840 -and $Native.enabledWarnings.Count -eq 840) 'Native negative diagnostics do not account for all enabled warnings.'
    $failed = @($rows | Where-Object { !$_.matchesExpected })
    $relationFailed = @($relations | Where-Object { !$_.canonicalAndSignatureMutationRelationshipsMatch })
    return @{ schema = 'independent-created-xml120-observation-readback-v1'; completed = $true; allExpectedChecksPassed = $failed.Count -eq 0 -and $relationFailed.Count -eq 0; fixtures = 120; observations = 360; EC = 108; RSA = 12; rows = $rows; mutationRelationships = $relations; failedRows = $failed; failedRelationships = $relationFailed; negativeRuntimeDiagnostics = $warningRows; expectedNegativeRuntimeDiagnosticCount = $warningCount; unexpectedEnabledWarnings = 0; originalPositiveWarnings = 0; parserControls = 2; providerIdentityAndOrderUnchanged = $true; keyInfoTrust = 'NOT_ASSESSED'; signerTrust = 'NOT_ASSESSED'; referenceProcessing = $true; productDependency = $false; friendFlags = 0; Android = 'NOT_ASSESSED'; coverage = 'NOT_ASSESSED'; releaseQualified = $false }
}
