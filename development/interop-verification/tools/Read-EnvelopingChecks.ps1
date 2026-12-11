Set-StrictMode -Version Latest
function Assert-EnvelopingCheck([bool]$Condition, [string]$Message) {
    if (!$Condition) { throw $Message }
}
function Get-EnvelopingAlgorithm([int]$CaptureIndex) {
    $recipe = [int][Math]::Floor($CaptureIndex / 2)
    if ($recipe -eq 0) { return 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' }
    $hash = @(256,384,512)[($recipe - 1) % 3]
    return 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha' + $hash
}
function Assert-EnvelopingObservation($Native, $Inputs, $Assessment, [string]$ObservationText, [string]$SocketDirectory) {
    Assert-EnvelopingCheck ($Native.nativeExit -eq 0 -and $Native.exited -is [bool] -and $Native.exited -and $Native.timedOut -is [bool] -and !$Native.timedOut -and $Native.passed -is [bool] -and !$Native.passed) 'The actual native0/generic-warning-failure outcome differs.'
    $marker = 'ENVELOPING_ORACLE_PASS_CAPTURES20_ROWS60_BOOLEANS180_PROVIDERS_UNCHANGED'
    Assert-EnvelopingCheck ($Native.stdout -cmatch ('^' + $marker + '\r?\n$')) 'The actual native completion/provider marker differs.'
    $properties = @('schema','passed','oracleRuntime','originalCaptures','rows','nativeBooleanChecks','originalPositiveRows','payloadTamperRows','signedInfoTamperRows','observationsSha256','providersUnchanged','nativeExceptionsAccepted','trustAssessed','coverageAssessed','androidOracleExecuted','releaseQualified')
    $actualProperties = @($Assessment.PSObject.Properties.Name)
    Assert-EnvelopingCheck ($actualProperties.Count -eq $properties.Count -and @($actualProperties | Where-Object { $_ -cnotin $properties }).Count -eq 0) 'Oracle assessment field membership differs.'
    Assert-EnvelopingCheck ($Assessment.schema -ceq 'kxs-independent-enveloping-oracle-assessment-v1' -and $Assessment.oracleRuntime -ceq 'HOST') 'Oracle assessment schema/scope differs.'
    foreach ($name in @('passed','providersUnchanged')) { Assert-EnvelopingCheck ($Assessment.$name -is [bool] -and $Assessment.$name) 'A required oracle assessment flag is false or untyped.' }
    foreach ($name in @('nativeExceptionsAccepted','trustAssessed','coverageAssessed','androidOracleExecuted','releaseQualified')) { Assert-EnvelopingCheck ($Assessment.$name -is [bool] -and !$Assessment.$name) 'An unsupported oracle claim is present.' }
    foreach ($name in @('originalCaptures','originalPositiveRows','payloadTamperRows','signedInfoTamperRows','rows','nativeBooleanChecks')) {
        $expected = switch ($name) { 'rows' {60}; 'nativeBooleanChecks' {180}; default {20} }
        Assert-EnvelopingCheck (($Assessment.$name -is [int] -or $Assessment.$name -is [long]) -and $Assessment.$name -eq $expected) 'Oracle assessment population differs.'
    }
    $observationHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($ObservationText))).ToLowerInvariant()
    Assert-EnvelopingCheck ($Assessment.observationsSha256 -cmatch '^[a-f0-9]{64}$' -and $Assessment.observationsSha256 -ceq $observationHash) 'Oracle observation hash differs.'
    $lines = @($ObservationText -split '\r?\n' | Where-Object { $_ -ne '' })
    Assert-EnvelopingCheck ($lines.Count -eq 60 -and $Inputs.Count -eq 20) 'Exactly sixty rows and twenty bound captures are required.'
    $scenarios = @('ORIGINAL','PAYLOAD_TAMPER','SIGNED_INFO_TAMPER')
    $rows = @()
    for ($position = 0; $position -lt 60; $position++) {
        $capture = [int][Math]::Floor($position / 3)
        $scenario = $position % 3
        $input = $Inputs[$capture]
        $id = 'EE{0:D3}' -f ($capture + 1)
        $fields = $lines[$position].Split("`t")
        $expected = switch ($scenario) { 0 {,@('true','true','true')}; 1 {,@('true','false','false')}; 2 {,@('false','true','false')} }
        Assert-EnvelopingCheck ($fields.Count -eq 8 -and $fields[0] -ceq $id -and $input.id -ceq $id -and $fields[1] -ceq $scenarios[$scenario]) 'Missing, duplicate, reordered or unknown oracle row.'
        Assert-EnvelopingCheck ($fields[2] -ceq $expected[0] -and $fields[3] -ceq $expected[1] -and $fields[4] -ceq $expected[2]) 'A native Boolean differs from the declared scenario.'
        Assert-EnvelopingCheck ($fields[5] -ceq (Get-EnvelopingAlgorithm $capture) -and $fields[6] -ceq $input.xml.sha256 -and $fields[7] -ceq $input.publicKey.sha256) 'Oracle algorithm or captured byte identity differs.'
        $rows += @{id=$id;scenario=$fields[1];signature=($fields[2] -ceq 'true');references=($fields[3] -ceq 'true');full=($fields[4] -ceq 'true');xmlSha256=$fields[6];publicKeySha256=$fields[7]}
    }
    $diagnosticLines = @($Native.stderr -split '\r?\n' | Where-Object { $_ -ne '' })
    Assert-EnvelopingCheck ($diagnosticLines.Count -gt 0 -and $diagnosticLines[0] -ceq ('Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=' + $SocketDirectory)) 'The single exact startup socket notification differs.'
    $current = $null; $position = 0; $headers = 0; $headerPending = $false
    $warnings = @(); $allWarnings = @(); $diagnostics = @()
    foreach ($line in @($diagnosticLines | Select-Object -Skip 1)) {
        if ($line.StartsWith('ORACLE_CASE_BEGIN' + "`t", [StringComparison]::Ordinal)) {
            Assert-EnvelopingCheck ($null -eq $current -and !$headerPending -and $position -lt 60) 'Overlapping or extra diagnostic context.'
            $fields = $line.Split("`t"); $current = $rows[$position]; $warnings = @()
            Assert-EnvelopingCheck ($fields.Count -eq 3 -and $fields[1] -ceq $current.id -and $fields[2] -ceq $current.scenario) 'Diagnostic context identity differs.'
            continue
        }
        if ($line.StartsWith('ORACLE_CASE_END' + "`t", [StringComparison]::Ordinal)) {
            Assert-EnvelopingCheck ($null -ne $current -and !$headerPending) 'Diagnostic end is unmatched or has an unpaired logger header.'
            $fields = $line.Split("`t")
            Assert-EnvelopingCheck ($fields.Count -eq 3 -and $fields[1] -ceq $current.id -and $fields[2] -ceq $current.scenario) 'Diagnostic context end differs.'
            $input = $Inputs[[int][Math]::Floor($position / 3)]
            switch ($current.scenario) {
                'ORIGINAL' { Assert-EnvelopingCheck ($warnings.Count -eq 0) 'A positive oracle case emitted a warning.' }
                'PAYLOAD_TAMPER' {
                    Assert-EnvelopingCheck ($warnings.Count -eq 6) 'Exactly six digest-mismatch warnings are required.'
                    $uri = 'WARNING: Verification failed for URI "#enveloping-object"'
                    $digest = 'WARNING: Expected Digest: ' + $input.expectedDigestBase64
                    Assert-EnvelopingCheck ($warnings[0] -ceq $uri -and $warnings[3] -ceq $uri -and $warnings[1] -ceq $digest -and $warnings[4] -ceq $digest) 'The negative URI or expected captured digest differs.'
                    Assert-EnvelopingCheck ($warnings[2] -ceq $warnings[5] -and $warnings[2] -cmatch '^WARNING: Actual Digest: ([A-Za-z0-9+/]{43}=)$') 'Actual digest warnings differ or are malformed.'
                    $actualDigest = $Matches[1]
                    Assert-EnvelopingCheck ([Convert]::FromBase64String($actualDigest).Length -eq 32 -and $actualDigest -cne $input.expectedDigestBase64) 'The actual negative digest did not differ.'
                }
                'SIGNED_INFO_TAMPER' { Assert-EnvelopingCheck ($warnings.Count -eq 1 -and $warnings[0] -ceq 'WARNING: Signature verification failed.') 'The exact SignedInfo failure warning is required.' }
                default { throw 'Unknown diagnostic scenario.' }
            }
            $diagnostics += @{id=$current.id;scenario=$current.scenario;count=$warnings.Count;lines=$warnings;classification='EXPECTED_NEGATIVE_RUNTIME_DIAGNOSTICS'}
            $current=$null; $position++; continue
        }
        Assert-EnvelopingCheck ($null -ne $current) 'A diagnostic is outside a declared context.'
        if ($line -cmatch '^.+ org\.apache\.xml\.security\.signature\.(Reference verify|XMLSignature checkSignatureValue)$') {
            $logger = $Matches[1]
            $expectedLogger = if ($current.scenario -ceq 'PAYLOAD_TAMPER') {'Reference verify'} else {'XMLSignature checkSignatureValue'}
            Assert-EnvelopingCheck (!$headerPending -and $current.scenario -cne 'ORIGINAL' -and $logger -ceq $expectedLogger) 'An unexpected, duplicate or positive-case logger header appeared.'
            $headers++; $headerPending=$true; continue
        }
        Assert-EnvelopingCheck ($headerPending -and $line.StartsWith('WARNING: ', [StringComparison]::Ordinal)) 'An unexpected or unpaired stderr line appeared.'
        $warnings += $line; $allWarnings += $line; $headerPending=$false
    }
    Assert-EnvelopingCheck ($null -eq $current -and !$headerPending -and $position -eq 60 -and $headers -eq 140 -and $allWarnings.Count -eq 140 -and $Native.warnings.Count -eq 140) 'All sixty contexts and140 paired headers/warnings must be present.'
    for ($index=0; $index -lt 140; $index++) { Assert-EnvelopingCheck ($Native.warnings[$index] -is [string] -and $Native.warnings[$index] -ceq $allWarnings[$index]) 'Stored generic warnings differ from the accounted native warnings.' }
    return @{schema='kxs-independent-enveloping-observation-readback-v1';passed=$true;rows=$rows;observations=60;nativeBooleanChecks=180;expectedNegativeDiagnostics=$diagnostics;expectedNegativeRuntimeDiagnosticCount=140;loggerHeaders=140;unexpectedEnabledWarnings=0;positiveWarnings=0;originalNativeExit=0;originalGenericPassed=$false;originalGenericOutcomeRewritten=$false;nativeProcessesStarted=0;trustAssessed=$false;coverageAssessed=$false;AndroidOracleExecuted=$false;releaseQualified=$false}
}
