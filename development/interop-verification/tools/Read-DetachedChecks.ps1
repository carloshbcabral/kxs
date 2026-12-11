Set-StrictMode -Version Latest
function Assert-DetachedCheck([bool]$Condition, [string]$Code) {
    if (!$Condition) { throw $Code }
}
function Get-DetachedModeSpec([string]$Mode) {
    Assert-DetachedCheck ($Mode -cin @('PORTABLE40','ANDROID_KEYSTORE1')) 'DETACHED_MODE_INVALID'
    $captures = if ($Mode -ceq 'PORTABLE40') { 40 } else { 1 }
    $ids = @(if ($Mode -ceq 'PORTABLE40') { 1..40 | ForEach-Object { 'DD{0:D3}' -f $_ } } else { 'DD192' })
    return @{ mode=$Mode; captures=$captures; ids=$ids; rows=3*$captures; booleans=9*$captures; warnings=7*$captures; deliveries=5*$captures }
}
function Get-DetachedRecipe([int]$Index, [string]$Mode, $PublicKeyHashes=$null) {
    Assert-DetachedCheck ($Mode -ceq 'ANDROID_KEYSTORE1' -or ($null -ne $PublicKeyHashes -and $PublicKeyHashes.Count -eq 7)) 'DETACHED_PREDECLARED_KEYS_REQUIRED'
    $spec = Get-DetachedModeSpec $Mode
    Assert-DetachedCheck ($Index -ge 0 -and $Index -lt $spec.captures) 'DETACHED_RECIPE_INDEX_INVALID'
    $recipe = if ($Mode -ceq 'PORTABLE40') { [int][Math]::Floor($Index / 4) } else { 0 }
    $payload = if ($Mode -ceq 'PORTABLE40') { $Index % 4 } else { 1 }
    $sizes = @(0,256,28,209)
    $hashes = @('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855','40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880','08b9aca6f6f46239a564847730c66e28cbda8568250ec0a7892b0fa863ea9f37','67688d8ac82a32a7010e55148e411cc6ba459d447c5b11651106b1b3c70b0d67')
    if ($recipe -eq 0) {
        $key = 'RSA'; $curve = 'NONE'; $width = 256
        $algorithm = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
        $keyHash = if ($Mode -ceq 'PORTABLE40') { $PublicKeyHashes['RSA_2048_01'] } else { $null }
    } else {
        $curveIndex = [int][Math]::Floor(($recipe-1) / 3)
        $key = 'EC'; $curve = @('secp256r1','secp384r1','secp521r1')[$curveIndex]
        $width = @(64,96,132)[$curveIndex]
        $algorithm = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha' + @(256,384,512)[($recipe-1)%3]
        $keyHash = $PublicKeyHashes[('EC_'+@(256,384,521)[$curveIndex]+'_01')]
    }
    return @{id=$spec.ids[$Index];resourceBytes=$sizes[$payload];resourceSha256=$hashes[$payload];signatureMethod=$algorithm;keyAlgorithm=$key;curve=$curve;signatureBytes=$width;publicKeySha256=$keyHash;uri='urn:kxs:detached:payload';uriSha256='efd98d043e9292e7952de6b2f699de67ba0712cedbf89c79244d5efe04b22ea6'}
}
function Get-DetachedTextHash([string]$Text) {
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.UTF8Encoding]::new($false,$true).GetBytes($Text))).ToLowerInvariant()
}
function Read-DetachedObservationRows($Inputs, [string]$Text, [string]$Mode, $PublicKeyHashes=$null) {
    $spec = Get-DetachedModeSpec $Mode
    Assert-DetachedCheck ($Inputs.Count -eq $spec.captures) 'DETACHED_INPUT_COUNT'
    Assert-DetachedCheck ($Text.Length -gt 0 -and $Text.EndsWith("`n",[StringComparison]::Ordinal)) 'DETACHED_ROW_NEWLINES'
    $crlf = $Text.Contains("`r`n")
    if ($crlf) {
        $withoutPairs = $Text.Replace("`r`n",'')
        Assert-DetachedCheck (!$withoutPairs.Contains("`r") -and !$withoutPairs.Contains("`n")) 'DETACHED_ROW_NEWLINES'
        $lines = @($Text.Substring(0,$Text.Length-2).Split("`r`n",[StringSplitOptions]::None))
    } else {
        Assert-DetachedCheck (!$Text.Contains("`r")) 'DETACHED_ROW_NEWLINES'
        $lines = @($Text.Substring(0,$Text.Length-1).Split("`n",[StringSplitOptions]::None))
    }
    Assert-DetachedCheck ($lines.Count -eq $spec.rows -and @($lines | Where-Object { $_ -ceq '' }).Count -eq 0) 'DETACHED_ROW_COUNT'
    $scenarios = @('ORIGINAL','PAYLOAD_TAMPER','SIGNED_INFO_TAMPER')
    $rows = @()
    for ($position=0; $position -lt $spec.rows; $position++) {
        $capture = [int][Math]::Floor($position / 3)
        $scenario = $position % 3
        $captureInput = $Inputs[$capture]
        $recipe = Get-DetachedRecipe $capture $Mode $PublicKeyHashes
        $fields = $lines[$position].Split("`t",[StringSplitOptions]::None)
        Assert-DetachedCheck ($fields.Count -eq 23 -and $fields[0] -ceq $recipe.id -and $captureInput.id -ceq $recipe.id -and $fields[1] -ceq $scenarios[$scenario]) 'DETACHED_ROW_IDENTITY'
        $expected = switch ($scenario) {0 {,@('true','true','true')};1 {,@('true','false','false')};2 {,@('false','true','false')}}
        Assert-DetachedCheck ($fields[2] -ceq $expected[0] -and $fields[3] -ceq $expected[1] -and $fields[4] -ceq $expected[2]) 'DETACHED_ROW_BOOLEAN'
        Assert-DetachedCheck ($fields[5] -ceq $recipe.signatureMethod -and $fields[6] -ceq $recipe.keyAlgorithm -and $fields[7] -ceq $recipe.curve -and $fields[8] -ceq [string]$recipe.resourceBytes -and $fields[9] -ceq $recipe.uri) 'DETACHED_ROW_RECIPE'
        Assert-DetachedCheck ($fields[10] -ceq $captureInput.xml.sha256 -and $fields[11] -ceq $captureInput.publicKey.sha256 -and $fields[12] -ceq $captureInput.resource.sha256 -and $fields[13] -ceq $captureInput.uri.sha256) 'DETACHED_CAPTURE_HASH'
        Assert-DetachedCheck ($fields[12] -ceq $recipe.resourceSha256 -and $fields[13] -ceq $recipe.uriSha256 -and $fields[14] -ceq $recipe.resourceSha256) 'DETACHED_DECLARED_DIGEST'
        $actualHash = if ($scenario -eq 1) { $captureInput.tamperedSha256 } else { $recipe.resourceSha256 }
        Assert-DetachedCheck ($fields[15] -ceq $actualHash) 'DETACHED_SCENARIO_DIGEST'
        Assert-DetachedCheck ($fields[16] -cmatch '^[a-f0-9]{64}$' -and $fields[17] -ceq $captureInput.signatureSha256) 'DETACHED_NATIVE_COMPONENT_HASH'
        $deliveries = if ($scenario -eq 2) {1} else {2}
        $bytes = if ($scenario -eq 1 -and $recipe.resourceBytes -eq 0) {1} else {$recipe.resourceBytes}
        $hashes = @((1..$deliveries) | ForEach-Object { $actualHash }) -join ','
        Assert-DetachedCheck ($fields[18] -ceq [string]$deliveries -and $fields[19] -ceq [string]$deliveries -and $fields[20] -ceq [string]([long]$bytes*$deliveries) -and $fields[21] -ceq $hashes -and $fields[22] -ceq '0') 'DETACHED_RESOLVER_RECEIPT'
        if ($scenario -eq 1) { Assert-DetachedCheck ($fields[16] -ceq $rows[$position-1].canonicalSha256) 'DETACHED_CANONICAL_RELATION' }
        if ($scenario -eq 2) { Assert-DetachedCheck ($fields[16] -cne $rows[$position-2].canonicalSha256) 'DETACHED_CANONICAL_RELATION' }
        $rows += @{id=$fields[0];scenario=$fields[1];signature=($fields[2] -ceq 'true');references=($fields[3] -ceq 'true');full=($fields[4] -ceq 'true');signatureMethod=$fields[5];xmlSha256=$fields[10];publicKeySha256=$fields[11];resourceSha256=$fields[12];uriSha256=$fields[13];canonicalSha256=$fields[16];signatureSha256=$fields[17];actualDigestSha256=$fields[15];resolverDeliveries=$deliveries}
    }
    return ,$rows
}
function Assert-DetachedDiagnostics($Native, $Inputs, $Rows, [string]$Mode, [string]$SocketDirectory) {
    $spec = Get-DetachedModeSpec $Mode
    Assert-DetachedCheck ($Native.stderr -is [string]) 'DETACHED_STDERR_TYPE'
    $diagnosticLines = @($Native.stderr -split '\r?\n')
    Assert-DetachedCheck ($diagnosticLines.Count -gt 1 -and $diagnosticLines[-1] -ceq '') 'DETACHED_STDERR_TERMINAL'
    $diagnosticLines = @($diagnosticLines | Select-Object -SkipLast 1)
    Assert-DetachedCheck (@($diagnosticLines | Where-Object { $_ -ceq '' -or $_.Contains("`r") }).Count -eq 0) 'DETACHED_STDERR_BLANK_OR_BARE_CR'
    Assert-DetachedCheck ($diagnosticLines.Count -gt 0 -and $diagnosticLines[0] -ceq ('Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir='+$SocketDirectory)) 'DETACHED_STARTUP_NOTICE'
    $current=$null; $position=0; $headers=0; $headerPending=$false
    $warnings=@(); $allWarnings=@(); $diagnostics=@()
    foreach ($line in @($diagnosticLines | Select-Object -Skip 1)) {
        if ($line.StartsWith('ORACLE_CASE_BEGIN'+"`t",[StringComparison]::Ordinal)) {
            Assert-DetachedCheck ($null -eq $current -and !$headerPending -and $position -lt $spec.rows) 'DETACHED_DIAGNOSTIC_CONTEXT'
            $fields=$line.Split("`t"); $current=$Rows[$position]; $warnings=@()
            Assert-DetachedCheck ($fields.Count -eq 3 -and $fields[1] -ceq $current.id -and $fields[2] -ceq $current.scenario) 'DETACHED_DIAGNOSTIC_CONTEXT_ID'
            continue
        }
        if ($line.StartsWith('ORACLE_CASE_END'+"`t",[StringComparison]::Ordinal)) {
            Assert-DetachedCheck ($null -ne $current -and !$headerPending) 'DETACHED_DIAGNOSTIC_END'
            $fields=$line.Split("`t")
            Assert-DetachedCheck ($fields.Count -eq 3 -and $fields[1] -ceq $current.id -and $fields[2] -ceq $current.scenario) 'DETACHED_DIAGNOSTIC_END_ID'
            $captureInput=$Inputs[[int][Math]::Floor($position / 3)]
            switch ($current.scenario) {
                'ORIGINAL' { Assert-DetachedCheck ($warnings.Count -eq 0) 'DETACHED_POSITIVE_WARNING' }
                'PAYLOAD_TAMPER' {
                    Assert-DetachedCheck ($warnings.Count -eq 6) 'DETACHED_DIGEST_WARNING_COUNT'
                    $uri='WARNING: Verification failed for URI "urn:kxs:detached:payload"'
                    $digest='WARNING: Expected Digest: '+$captureInput.expectedDigestBase64
                    Assert-DetachedCheck ($warnings[0] -ceq $uri -and $warnings[3] -ceq $uri) 'DETACHED_WARNING_URI'
                    Assert-DetachedCheck ($warnings[1] -ceq $digest -and $warnings[4] -ceq $digest) 'DETACHED_WARNING_EXPECTED_DIGEST'
                    Assert-DetachedCheck ($warnings[2] -ceq $warnings[5]) 'DETACHED_WARNING_REPEATED_ACTUAL_DIGEST'
                    Assert-DetachedCheck ($warnings[2] -ceq ('WARNING: Actual Digest: '+$captureInput.tamperedDigestBase64)) 'DETACHED_WARNING_ACTUAL_DIGEST'
                    Assert-DetachedCheck ($captureInput.expectedDigestBase64 -cne $captureInput.tamperedDigestBase64) 'DETACHED_WARNING_ACTUAL_DIGEST'
                }
                'SIGNED_INFO_TAMPER' { Assert-DetachedCheck ($warnings.Count -eq 1 -and $warnings[0] -ceq 'WARNING: Signature verification failed.') 'DETACHED_SIGNATURE_WARNING' }
                default { throw 'DETACHED_UNKNOWN_DIAGNOSTIC_SCENARIO' }
            }
            $diagnostics += @{id=$current.id;scenario=$current.scenario;count=$warnings.Count;lines=$warnings;classification='EXPECTED_NEGATIVE_RUNTIME_DIAGNOSTICS'}
            $current=$null; $position++; continue
        }
        Assert-DetachedCheck ($null -ne $current) 'DETACHED_DIAGNOSTIC_OUTSIDE_CONTEXT'
        if ($line -cmatch '^.+ org\.apache\.xml\.security\.signature\.(Reference verify|XMLSignature checkSignatureValue)$') {
            $logger=$Matches[1]
            $expectedLogger=if($current.scenario -ceq 'PAYLOAD_TAMPER'){'Reference verify'}else{'XMLSignature checkSignatureValue'}
            Assert-DetachedCheck (!$headerPending -and $current.scenario -cne 'ORIGINAL' -and $logger -ceq $expectedLogger) 'DETACHED_LOGGER_HEADER'
            $headers++; $headerPending=$true; continue
        }
        Assert-DetachedCheck ($headerPending -and $line.StartsWith('WARNING: ',[StringComparison]::Ordinal)) 'DETACHED_UNPAIRED_STDERR'
        $warnings+=$line; $allWarnings+=$line; $headerPending=$false
    }
    Assert-DetachedCheck ($null -eq $current -and !$headerPending -and $position -eq $spec.rows -and $headers -eq $spec.warnings -and $allWarnings.Count -eq $spec.warnings -and $Native.warnings.Count -eq $spec.warnings) 'DETACHED_DIAGNOSTIC_POPULATION'
    for ($index=0;$index -lt $spec.warnings;$index++) { Assert-DetachedCheck ($Native.warnings[$index] -is [string] -and $Native.warnings[$index] -ceq $allWarnings[$index]) 'DETACHED_GENERIC_WARNING_MEMBERSHIP' }
    return @{contexts=$position;headers=$headers;warnings=$allWarnings.Count;cases=$diagnostics}
}
function Assert-DetachedObservation($Native, $Inputs, $Assessment, [string]$ObservationText, [string]$SocketDirectory, [string]$Mode, [string]$DeclarationSha256='NOT_APPLICABLE_DEVICE_KEY', $PublicKeyHashes=$null) {
    $spec=Get-DetachedModeSpec $Mode
    Assert-DetachedCheck (($Native.nativeExit -is [int] -or $Native.nativeExit -is [long]) -and $Native.nativeExit -eq 0 -and $Native.exited -is [bool] -and $Native.exited -and $Native.timedOut -is [bool] -and !$Native.timedOut -and $Native.passed -is [bool] -and !$Native.passed) 'DETACHED_NATIVE_OUTCOME'
    $stdout="DETACHED_RESOLVER_CLOSED_CONTROLS_PASS_CASES5`nDETACHED_ORACLE_PASS_MODE_${Mode}_CAPTURES$($spec.captures)_ROWS$($spec.rows)_BOOLEANS$($spec.booleans)_PROVIDERS_UNCHANGED`n"
    Assert-DetachedCheck ($Native.stdout -is [string] -and ($Native.stdout -ceq $stdout -or $Native.stdout -ceq $stdout.Replace("`n","`r`n"))) 'DETACHED_COMPLETION_MARKERS'
    $properties=@('schema','publicFixtureDeclarationSha256','passed','mode','oracleRuntime','originalCaptures','rows','nativeBooleanChecks','originalPositiveRows','payloadTamperRows','signedInfoTamperRows','nativeInstancesPerRow','resourceDeliveries','closedResolverNegativeControls','closedResolverControlsQualifiedByThisProcess','expectedNegativeWarningLines','nativeDiagnosticsClassified','enclosingStrictReaderRequired','observationsSha256','providersUnchanged','customResolverRegistration','nativeExceptionsAccepted','trustAssessed','coverageAssessed','androidOracleExecuted','releaseQualified')
    $actualProperties=@($Assessment.PSObject.Properties.Name)
    Assert-DetachedCheck ($actualProperties.Count -eq $properties.Count -and @($actualProperties|Where-Object {$_ -cnotin $properties}).Count -eq 0) 'DETACHED_ASSESSMENT_FIELDS'
    Assert-DetachedCheck ($Assessment.schema -ceq 'kxs-independent-detached-oracle-assessment-v2' -and $Assessment.mode -ceq $Mode -and $Assessment.oracleRuntime -ceq 'HOST' -and $Assessment.customResolverRegistration -ceq 'PER_SIGNATURE_ONLY') 'DETACHED_ASSESSMENT_SCOPE'
    Assert-DetachedCheck ($Assessment.publicFixtureDeclarationSha256 -ceq $DeclarationSha256 -and ($Mode -ceq 'ANDROID_KEYSTORE1' -or $DeclarationSha256 -cmatch '^[a-f0-9]{64}$')) 'DETACHED_ASSESSMENT_PUBLIC_FIXTURE_PIN'
    foreach($name in @('passed','providersUnchanged','closedResolverControlsQualifiedByThisProcess','enclosingStrictReaderRequired')) {Assert-DetachedCheck ($Assessment.$name -is [bool] -and $Assessment.$name) 'DETACHED_ASSESSMENT_FLAGS'}
    foreach($name in @('nativeDiagnosticsClassified','nativeExceptionsAccepted','trustAssessed','coverageAssessed','androidOracleExecuted','releaseQualified')) {Assert-DetachedCheck ($Assessment.$name -is [bool] -and !$Assessment.$name) 'DETACHED_UNSUPPORTED_CLAIM'}
    $counts=@{originalCaptures=$spec.captures;rows=$spec.rows;nativeBooleanChecks=$spec.booleans;originalPositiveRows=$spec.captures;payloadTamperRows=$spec.captures;signedInfoTamperRows=$spec.captures;nativeInstancesPerRow=3;resourceDeliveries=$spec.deliveries;closedResolverNegativeControls=5;expectedNegativeWarningLines=$spec.warnings}
    foreach($name in $counts.Keys) {Assert-DetachedCheck (($Assessment.$name -is [int] -or $Assessment.$name -is [long]) -and $Assessment.$name -eq $counts[$name]) 'DETACHED_ASSESSMENT_COUNTS'}
    Assert-DetachedCheck ($Assessment.observationsSha256 -cmatch '^[a-f0-9]{64}$' -and $Assessment.observationsSha256 -ceq (Get-DetachedTextHash $ObservationText)) 'DETACHED_OBSERVATION_HASH'
    $rows=Read-DetachedObservationRows $Inputs $ObservationText $Mode $PublicKeyHashes
    $diagnostics=Assert-DetachedDiagnostics $Native $Inputs $rows $Mode $SocketDirectory
    return @{schema='kxs-independent-detached-observation-readback-v2';publicFixtureDeclarationSha256=$DeclarationSha256;passed=$true;mode=$Mode;rows=$rows;observations=$spec.rows;nativeBooleanChecks=$spec.booleans;resourceDeliveries=$spec.deliveries;loggerHeaders=$diagnostics.headers;expectedNegativeRuntimeDiagnosticCount=$diagnostics.warnings;expectedNegativeDiagnostics=$diagnostics.cases;unexpectedEnabledWarnings=0;positiveWarnings=0;originalNativeExit=0;originalGenericPassed=$false;originalGenericOutcomeRewritten=$false;nativeProcessesStarted=0;trustAssessed=$false;coverageAssessed=$false;AndroidOracleExecuted=$false;androidKeyOriginAttested=$false;releaseQualified=$false}
}
function Test-DetachedObservationControls($Native, $Inputs, $Assessment, [string]$ObservationText, [string]$SocketDirectory, [string]$Mode, [string]$DeclarationSha256='NOT_APPLICABLE_DEVICE_KEY', $PublicKeyHashes=$null) {
    $definitions=@(
        @{id='DR001';mutation='MISSING_ROW';expected='DETACHED_ROW_COUNT'},
        @{id='DR002';mutation='DUPLICATE_ROW';expected='DETACHED_ROW_IDENTITY'},
        @{id='DR003';mutation='UNKNOWN_ID';expected='DETACHED_ROW_IDENTITY'},
        @{id='DR004';mutation='CAPTURE_HASH';expected='DETACHED_CAPTURE_HASH'},
        @{id='DR005';mutation='BOOLEAN';expected='DETACHED_ROW_BOOLEAN'},
        @{id='DR006';mutation='EXTRA_WARNING';expected='DETACHED_DIGEST_WARNING_COUNT'},
        @{id='DR007';mutation='MISSING_WARNING';expected='DETACHED_DIGEST_WARNING_COUNT'},
        @{id='DR008';mutation='EXPECTED_DIGEST';expected='DETACHED_WARNING_EXPECTED_DIGEST'},
        @{id='DR009';mutation='UNKNOWN_CONTEXT';expected='DETACHED_DIAGNOSTIC_CONTEXT_ID'},
        @{id='DR010';mutation='PROVIDER_MARKER';expected='DETACHED_COMPLETION_MARKERS'},
        @{id='DR011';mutation='OBSERVATION_HASH';expected='DETACHED_OBSERVATION_HASH'},
        @{id='DR012';mutation='REPEATED_ACTUAL_DIGEST';expected='DETACHED_WARNING_REPEATED_ACTUAL_DIGEST'}
    )
    $controls=@()
    foreach($definition in $definitions) {
        $nativeCopy=$Native|ConvertTo-Json -Depth 100|ConvertFrom-Json
        $assessmentCopy=$Assessment|ConvertTo-Json -Depth 100|ConvertFrom-Json
        $text=$ObservationText
        $newline=if($text.Contains("`r`n")){"`r`n"}else{"`n"}
        $lines=@($text.Substring(0,$text.Length-$newline.Length).Split($newline,[StringSplitOptions]::None))
        $rowChanged=$false
        switch($definition.mutation) {
            MISSING_ROW {$lines=@($lines|Select-Object -SkipLast 1);$rowChanged=$true}
            DUPLICATE_ROW {$lines[1]=$lines[0];$rowChanged=$true}
            UNKNOWN_ID {$parts=$lines[0].Split("`t");$parts[0]='DD999';$lines[0]=$parts -join "`t";$rowChanged=$true}
            CAPTURE_HASH {$parts=$lines[0].Split("`t");$parts[10]='0'*64;$lines[0]=$parts -join "`t";$rowChanged=$true}
            BOOLEAN {$parts=$lines[0].Split("`t");$parts[2]='false';$lines[0]=$parts -join "`t";$rowChanged=$true}
            EXTRA_WARNING {
                $id=$Inputs[0].id;$end='ORACLE_CASE_END'+"`t"+$id+"`tPAYLOAD_TAMPER"
                $extra="synthetic org.apache.xml.security.signature.Reference verify`nWARNING: synthetic extra diagnostic`n"
                $nativeCopy.stderr=$nativeCopy.stderr.Replace($end,$extra+$end)
            }
            MISSING_WARNING {
                $pattern='(?m)^.+ org\.apache\.xml\.security\.signature\.Reference verify\r?\nWARNING: Actual Digest: [A-Za-z0-9+/]{43}=\r?\n'
                $regex=[regex]::new($pattern);Assert-DetachedCheck ($regex.Matches($nativeCopy.stderr).Count -gt 0) 'DETACHED_CONTROL_PRECONDITION'
                $nativeCopy.stderr=$regex.Replace($nativeCopy.stderr,'',1)
            }
            EXPECTED_DIGEST {$nativeCopy.stderr=$nativeCopy.stderr.Replace('WARNING: Expected Digest: '+$Inputs[0].expectedDigestBase64,'WARNING: Expected Digest: '+('A'*43)+'=')}
            UNKNOWN_CONTEXT {$first='ORACLE_CASE_BEGIN'+"`t"+$Inputs[0].id+"`tORIGINAL";$nativeCopy.stderr=$nativeCopy.stderr.Replace($first,'ORACLE_CASE_BEGIN'+"`tDD999`tORIGINAL")}
            PROVIDER_MARKER {$nativeCopy.stdout=$nativeCopy.stdout.Replace('_PROVIDERS_UNCHANGED','_PROVIDERS_CHANGED')}
            OBSERVATION_HASH {$assessmentCopy.observationsSha256='0'*64}
            REPEATED_ACTUAL_DIGEST {
                $pattern='(?m)^WARNING: Actual Digest: [A-Za-z0-9+/]{43}=$'
                $regex=[regex]::new($pattern);$matchedDiagnostics=@($regex.Matches($nativeCopy.stderr))
                if($matchedDiagnostics.Count -eq 0){$regex=[regex]::new('(?m)^WARNING: Actual Digest: [A-Za-z0-9+/]{43}=\r?$');$matchedDiagnostics=@($regex.Matches($nativeCopy.stderr))}
                Assert-DetachedCheck ($matchedDiagnostics.Count -ge 2) 'DETACHED_CONTROL_PRECONDITION'
                $target=$matchedDiagnostics[1];$replacement='WARNING: Actual Digest: '+('A'*43)+'='
                if($target.Value.EndsWith("`r",[StringComparison]::Ordinal)){$replacement+="`r"}
                $nativeCopy.stderr=$nativeCopy.stderr.Substring(0,$target.Index)+$replacement+$nativeCopy.stderr.Substring($target.Index+$target.Length)
            }
            default {throw 'DETACHED_CONTROL_UNKNOWN'}
        }
        if($rowChanged){$text=($lines -join $newline)+$newline;$assessmentCopy.observationsSha256=Get-DetachedTextHash $text}
        $diagnostic='';try{$null=Assert-DetachedObservation $nativeCopy $Inputs $assessmentCopy $text $SocketDirectory $Mode $DeclarationSha256 $PublicKeyHashes}catch{$diagnostic=$_.Exception.Message}
        Assert-DetachedCheck ($diagnostic -ceq $definition.expected) ('DETACHED_CONTROL_FAILED_'+$definition.id+'_'+$diagnostic)
        $controls+=@{id=$definition.id;mutation=$definition.mutation;passed=$true;expectedRejection=$definition.expected;actualRejection=$diagnostic;scope='IN_MEMORY_TYPED_ROWS_AND_DIAGNOSTICS_ONLY';nativeExecuted=$false;cryptoCaseCredit=0;originalFilesRewritten=$false}
    }
    Assert-DetachedCheck ($controls.Count -eq 12) 'DETACHED_CONTROL_COUNT'
    return ,$controls
}
