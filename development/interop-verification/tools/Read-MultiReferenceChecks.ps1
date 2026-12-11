Set-StrictMode -Version Latest
function Assert-MultiCheck([bool]$Condition,[string]$Code) { if (!$Condition) { throw $Code } }
function Get-MultiPlan([string]$Mode) {
    Assert-MultiCheck ($Mode -cin @('PORTABLE29','ANDROID_KEYSTORE1')) 'MULTI_READER_MODE'
    $ids=if($Mode -ceq 'PORTABLE29'){@(1..22|ForEach-Object {'A{0:D2}' -f $_})+@('E01','F08-1','F08-2','F09','F10','F11','F12')}else{@('K01')}
    foreach($id in $ids) {
        $targets=@(if($id -ceq 'A21'){@(0..15|ForEach-Object {'T{0:D2}' -f $_})}elseif($id -ceq 'A22'){@('A')}elseif($id.StartsWith('A',[StringComparison]::Ordinal) -and [int]$id.Substring(1)%2 -eq 0){@('B','A')}else{@('A','B')})
        $ordinal=if($id.StartsWith('A',[StringComparison]::Ordinal) -and $id -cnotin @('A21','A22')){[int][Math]::Floor(([int]$id.Substring(1)-1)/2)}else{0}
        $role=if($ordinal -eq 0){'RSA_2048_01'}else{'EC_'+@(256,384,521)[[int][Math]::Floor(($ordinal-1)/3)]+'_01'}
        $algorithm=if($ordinal -eq 0){'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'}else{'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha'+@(256,384,512)[($ordinal-1)%3]}
        $targetLines=@('same-document-multireference-targets-v1',('signatureAlgorithm'+[char]9+$algorithm))
        for($index=0;$index -lt $targets.Count;$index++) {
            $target=$targets[$index];$child=if($target -ceq 'A'){0}elseif($target -ceq 'B'){1}else{[int]$target.Substring(1)}
            $name=if($target.StartsWith('T',[StringComparison]::Ordinal)){'T'}else{$target}
            $targetLines+=(@([string]$index,('#'+$target),('0.'+$child),'urn:payload',$name,'urn:envelope','Body') -join [char]9)
        }
        $scenarios=@('ORIGINAL','FIRST_TARGET_TAMPER')+$(if($targets.Count -gt 1){@('LAST_TARGET_TAMPER')}else{@()})+@('SIGNED_INFO_TAMPER')
        [pscustomobject]@{id=$id;targets=@($targets);role=$role;algorithm=$algorithm;targetsText=($targetLines -join [char]10)+[char]10;scenarios=@($scenarios)}
    }
}
function Get-MultiLines([string]$Text,[string]$Code) {
    Assert-MultiCheck ($Text.EndsWith([string][char]10,[StringComparison]::Ordinal) -and !$Text.EndsWith(([string][char]10+[char]10),[StringComparison]::Ordinal)) $Code
    $uniform=$Text.Replace(([string][char]13+[char]10),[string][char]10)
    Assert-MultiCheck (!$uniform.Contains([char]13) -and (!$Text.Contains([char]13) -or !$Text.Replace(([string][char]13+[char]10),'').Contains([char]10))) $Code
    $lines=@($uniform.Substring(0,$uniform.Length-1).Split([char]10))
    Assert-MultiCheck (@($lines|Where-Object {$_ -ceq ''}).Count -eq 0) $Code
    return $lines
}
function Assert-MultiObservations($Native,$Inputs,$Assessment,[string]$ObservationText,[string]$Mode,[string]$DeclarationHash,[string]$SocketDirectory) {
    $plan=@(Get-MultiPlan $Mode)
    $count=$plan.Count;$references=0;$rowCount=0;$booleans=0;$diagnostics=0
    foreach($item in $plan){$references+=$item.targets.Count;$rowCount+=$item.scenarios.Count;$booleans+=($item.targets.Count+2)*$item.scenarios.Count;$diagnostics+=if($item.targets.Count -eq 1){7}else{13}}
    Assert-MultiCheck (($Native.nativeExit -is [int] -or $Native.nativeExit -is [long]) -and $Native.nativeExit -eq 0 -and $Native.exited -is [bool] -and $Native.exited -and $Native.timedOut -is [bool] -and !$Native.timedOut -and $Native.passed -is [bool] -and !$Native.passed) 'MULTI_READER_NATIVE_OUTCOME'
    $marker="MULTIREFERENCE_ORACLE_PASS_MODE_${Mode}_CAPTURES${count}_REFS${references}_ROWS${rowCount}_BOOLEANS${booleans}_PROVIDERS_UNCHANGED"
    Assert-MultiCheck ($Native.stdout -cmatch ('^'+[regex]::Escape($marker)+'\r?\n$')) 'MULTI_READER_STDOUT'
    $keys=@('schema','mode','captures','references','rows','booleanChecks','expectedDiagnostics','observationsSha256','publicDeclarationSha256','resolverControlRejections','providersUnchanged','nativeExceptionsAccepted','trustAssessed','coverageAssessed','androidOracleExecuted','releaseQualified')
    $actual=@($Assessment.PSObject.Properties.Name)
    Assert-MultiCheck ($actual.Count -eq $keys.Count -and @($actual|Where-Object {$_ -cnotin $keys}).Count -eq 0) 'MULTI_READER_ASSESSMENT_FIELDS'
    Assert-MultiCheck ($Assessment.schema -ceq 'kxs-independent-multireference-oracle-v1' -and $Assessment.mode -ceq $Mode -and $Assessment.publicDeclarationSha256 -ceq $DeclarationHash) 'MULTI_READER_ASSESSMENT_SCOPE'
    $populations=@{captures=$count;references=$references;rows=$rowCount;booleanChecks=$booleans;expectedDiagnostics=$diagnostics;resolverControlRejections=8}
    foreach($key in $populations.Keys){Assert-MultiCheck (($Assessment.$key -is [int] -or $Assessment.$key -is [long]) -and $Assessment.$key -eq $populations[$key]) 'MULTI_READER_ASSESSMENT_POPULATION'}
    Assert-MultiCheck ($Assessment.providersUnchanged -is [bool] -and $Assessment.providersUnchanged) 'MULTI_READER_PROVIDER_FLAG'
    foreach($key in @('nativeExceptionsAccepted','trustAssessed','coverageAssessed','androidOracleExecuted','releaseQualified')){Assert-MultiCheck ($Assessment.$key -is [bool] -and !$Assessment.$key) 'MULTI_READER_UNSUPPORTED_CLAIM'}
    $wireHash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($ObservationText))).ToLowerInvariant()
    Assert-MultiCheck ($Assessment.observationsSha256 -ceq $wireHash) 'MULTI_READER_WIRE_HASH'
    $lines=@(Get-MultiLines $ObservationText 'MULTI_READER_WIRE_LINES')
    Assert-MultiCheck ($lines.Count -eq $rowCount -and $Inputs.Count -eq $count) 'MULTI_READER_WIRE_POPULATION'
    $rows=@();$position=0
    for($capture=0;$capture -lt $count;$capture++) {
        $item=$plan[$capture];$input=$Inputs[$capture];$canonical=$null
        Assert-MultiCheck ($input.id -ceq $item.id -and $input.expectedDigests.Count -eq $item.targets.Count) 'MULTI_READER_INPUT_IDENTITY'
        foreach($scenario in $item.scenarios) {
            $fields=$lines[$position].Split([char]9);$position++
            Assert-MultiCheck ($fields.Count -eq 14 -and $fields[0] -ceq $item.id -and $fields[1] -ceq $scenario) 'MULTI_READER_ROW_IDENTITY'
            $ref=@();for($index=0;$index -lt $item.targets.Count;$index++){$ref+=if(($scenario -ceq 'FIRST_TARGET_TAMPER' -and $index -eq 0) -or ($scenario -ceq 'LAST_TARGET_TAMPER' -and $index -eq $item.targets.Count-1)){'false'}else{'true'}}
            $signature=if($scenario -ceq 'SIGNED_INFO_TAMPER'){'false'}else{'true'};$full=if($scenario -ceq 'ORIGINAL'){'true'}else{'false'}
            Assert-MultiCheck ($fields[2] -ceq $signature -and $fields[3] -ceq ($ref -join ',') -and $fields[4] -ceq $full) 'MULTI_READER_BOOLEAN_VECTOR'
            Assert-MultiCheck ($fields[5] -ceq $item.algorithm -and $fields[6] -ceq $input.xml.sha256 -and $fields[7] -ceq $input.publicKey.sha256 -and $fields[8] -ceq $input.targets.sha256 -and $fields[9] -ceq (@($item.targets|ForEach-Object {'#'+$_}) -join ',') -and $fields[10] -ceq ($input.expectedDigests -join ',') -and $fields[13] -ceq $input.signatureSha256) 'MULTI_READER_CAPTURE_BINDING'
            $digests=@($fields[11].Split(','))
            Assert-MultiCheck ($digests.Count -eq $ref.Count -and $fields[12] -cmatch '^[a-f0-9]{64}$') 'MULTI_READER_NATIVE_DIGEST_SHAPE'
            for($index=0;$index -lt $digests.Count;$index++){
                Assert-MultiCheck ($digests[$index] -cmatch '^[A-Za-z0-9+/]{43}=$' -and [Convert]::FromBase64String($digests[$index]).Length -eq 32 -and (($digests[$index] -ceq $input.expectedDigests[$index]) -eq ($ref[$index] -ceq 'true'))) 'MULTI_READER_DIGEST_CORRELATION'
            }
            if($scenario -ceq 'ORIGINAL'){$canonical=$fields[12]}elseif($scenario -ceq 'SIGNED_INFO_TAMPER'){Assert-MultiCheck ($fields[12] -cne $canonical) 'MULTI_READER_SIGNED_INFO_MUTATION'}else{Assert-MultiCheck ($fields[12] -ceq $canonical) 'MULTI_READER_PAYLOAD_MUTATION_BOUNDARY'}
            $rows+=@{id=$item.id;scenario=$scenario;input=$input;plan=$item;fields=$fields;actualDigests=$digests}
        }
    }
    $notice='Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir='+$SocketDirectory
    $noticeLf=$notice+[char]10;$noticeCrlf=$notice+[char]13+[char]10
    $startupCrlf=$Native.stderr.StartsWith($noticeCrlf,[StringComparison]::Ordinal)
    Assert-MultiCheck ($startupCrlf -or $Native.stderr.StartsWith($noticeLf,[StringComparison]::Ordinal)) 'MULTI_READER_SOCKET_NOTICE'
    $noticeBytes=if($startupCrlf){$noticeCrlf.Length}else{$noticeLf.Length}
    $remainder=$Native.stderr.Substring($noticeBytes)
    if($startupCrlf){Assert-MultiCheck ($remainder.Contains([char]13)) 'MULTI_READER_STDERR_LINES'}
    $stderr=@($notice)+@(Get-MultiLines $remainder 'MULTI_READER_STDERR_LINES')
    $current=$null;$position=0;$pending=$false;$warnings=@();$all=@();$headerCount=0
    foreach($line in @($stderr|Select-Object -Skip 1)) {
        if($line.StartsWith('ORACLE_CASE_BEGIN'+[char]9,[StringComparison]::Ordinal)){
            Assert-MultiCheck ($null -eq $current -and !$pending -and $position -lt $rows.Count) 'MULTI_READER_CONTEXT_BEGIN'
            $current=$rows[$position];$warnings=@()
            Assert-MultiCheck ($line -ceq ('ORACLE_CASE_BEGIN'+[char]9+$current.id+[char]9+$current.scenario)) 'MULTI_READER_CONTEXT_IDENTITY'
        }elseif($line.StartsWith('ORACLE_CASE_END'+[char]9,[StringComparison]::Ordinal)){
            Assert-MultiCheck ($null -ne $current -and !$pending -and $line -ceq ('ORACLE_CASE_END'+[char]9+$current.id+[char]9+$current.scenario)) 'MULTI_READER_CONTEXT_END'
            if($current.scenario -ceq 'ORIGINAL'){Assert-MultiCheck ($warnings.Count -eq 0) 'MULTI_READER_POSITIVE_WARNING'}elseif($current.scenario -ceq 'SIGNED_INFO_TAMPER'){
                Assert-MultiCheck ($warnings.Count -eq 1 -and $warnings[0] -ceq 'WARNING: Signature verification failed.') 'MULTI_READER_SIGNATURE_DIAGNOSTIC'
            }else{
                $index=if($current.scenario -ceq 'FIRST_TARGET_TAMPER'){0}else{$current.plan.targets.Count-1}
                $expected=@(('WARNING: Verification failed for URI "#'+$current.plan.targets[$index]+'"'),('WARNING: Expected Digest: '+$current.input.expectedDigests[$index]),('WARNING: Actual Digest: '+$current.actualDigests[$index]))
                Assert-MultiCheck ($warnings.Count -eq 6 -and ($warnings -join [char]10) -ceq (($expected+$expected) -join [char]10)) 'MULTI_READER_REFERENCE_DIAGNOSTIC'
            }
            $current=$null;$position++
        }elseif($line -cmatch '^.+ org\.apache\.xml\.security\.signature\.(Reference verify|XMLSignature checkSignatureValue)$'){
            $logger=$Matches[1]
            Assert-MultiCheck ($null -ne $current -and !$pending -and $current.scenario -cne 'ORIGINAL' -and $logger -ceq $(if($current.scenario -ceq 'SIGNED_INFO_TAMPER'){'XMLSignature checkSignatureValue'}else{'Reference verify'})) 'MULTI_READER_LOGGER_CONTEXT'
            $pending=$true;$headerCount++
        }else{
            Assert-MultiCheck ($null -ne $current -and $pending -and $line.StartsWith('WARNING: ',[StringComparison]::Ordinal)) 'MULTI_READER_UNEXPECTED_STDERR'
            $warnings+=$line;$all+=$line;$pending=$false
        }
    }
    Assert-MultiCheck ($null -eq $current -and !$pending -and $position -eq $rows.Count -and $all.Count -eq $diagnostics -and $headerCount -eq $diagnostics -and $Native.warnings.Count -eq $diagnostics) 'MULTI_READER_DIAGNOSTIC_POPULATION'
    for($index=0;$index -lt $all.Count;$index++){Assert-MultiCheck ($Native.warnings[$index] -is [string] -and $Native.warnings[$index] -ceq $all[$index]) 'MULTI_READER_RAW_WARNING_BINDING'}
    return @{schema='private-independent-multireference-readback-v1';passed=$true;mode=$Mode;captures=$count;references=$references;rows=$rowCount;booleanChecks=$booleans;expectedNegativeWarnings=$diagnostics;positiveWarnings=0;originalNativeExit=0;originalGenericPassed=$false;originalGenericOutcomeRewritten=$false;newNativeProcesses=0;trustAssessed=$false;coverageAssessed=$false;androidKeyOriginAssessed=$false;releaseQualified=$false}
}
