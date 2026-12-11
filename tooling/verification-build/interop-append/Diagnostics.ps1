Set-StrictMode -Version Latest
function Assert-AppendDiagnostic([bool]$Condition,[string]$Code){if(!$Condition){throw $Code}}
function Get-AppendDiagnosticLines([string]$Text){
    Assert-AppendDiagnostic ($Text.EndsWith([string][char]10,[StringComparison]::Ordinal) -and !$Text.EndsWith("`n`n",[StringComparison]::Ordinal)) 'APPEND_RAW_LINES'
    $uniform=$Text.Replace("`r`n","`n")
    Assert-AppendDiagnostic (!$uniform.Contains([char]13)) 'APPEND_RAW_LINES'
    $lines=@($uniform.Substring(0,$uniform.Length-1).Split([char]10))
    Assert-AppendDiagnostic (@($lines|Where-Object {$_ -ceq ''}).Count -eq 0) 'APPEND_RAW_LINES'
    return $lines
}
function Assert-AppendRawDiagnostics($Native,[object[]]$Rows,[string]$SocketDirectory,[int]$ExpectedWarnings){
    Assert-AppendDiagnostic (($Native.nativeExit -is [int] -or $Native.nativeExit -is [long]) -and $Native.nativeExit -eq 0 -and $Native.exited -is [bool] -and $Native.exited -and $Native.timedOut -is [bool] -and !$Native.timedOut -and $Native.passed -is [bool] -and !$Native.passed) 'APPEND_RAW_NATIVE_OUTCOME'
    Assert-AppendDiagnostic ($Native.stdout -cmatch '^APPEND_ORACLE_EXPECTED_MATRIX_PASS\r?\n$') 'APPEND_RAW_STDOUT'
    $notice='Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir='+$SocketDirectory
    $startupCrlf=$Native.stderr.StartsWith(($notice+"`r`n"),[StringComparison]::Ordinal)
    Assert-AppendDiagnostic ($startupCrlf -or $Native.stderr.StartsWith(($notice+"`n"),[StringComparison]::Ordinal)) 'APPEND_RAW_SOCKET'
    $noticeLength=$notice.Length+$(if($startupCrlf){2}else{1})
    $remainder=$Native.stderr.Substring($noticeLength)
    $lines=@(Get-AppendDiagnosticLines $remainder)
    $current=$null;$rowPosition=0;$pending=$false;$warnings=@();$all=@();$headers=0
    foreach($line in $lines){
        if($line.StartsWith("ORACLE_CASE_BEGIN`t",[StringComparison]::Ordinal)){
            Assert-AppendDiagnostic ($null -eq $current -and !$pending -and $rowPosition -lt $Rows.Count) 'APPEND_RAW_CONTEXT_BEGIN'
            $current=$Rows[$rowPosition];$warnings=@()
            Assert-AppendDiagnostic ($line -ceq ("ORACLE_CASE_BEGIN`t"+$current.id+"`t"+$current.scenario+"`t"+$current.signatureIndex)) 'APPEND_RAW_CONTEXT_ID'
        }elseif($line.StartsWith("ORACLE_CASE_END`t",[StringComparison]::Ordinal)){
            Assert-AppendDiagnostic ($null -ne $current -and !$pending -and $line -ceq ("ORACLE_CASE_END`t"+$current.id+"`t"+$current.scenario+"`t"+$current.signatureIndex)) 'APPEND_RAW_CONTEXT_END'
            $expected=@()
            for($reference=0;$reference -lt $current.referenceResults.Count;$reference++){
                if(!$current.referenceResults[$reference]){
                    $expected+=@(('WARNING: Verification failed for URI "'+$current.uris[$reference]+'"'),('WARNING: Expected Digest: '+$current.expectedDigests[$reference]),('WARNING: Actual Digest: '+$current.actualDigests[$reference]))
                }
            }
            if(!$current.signatureValid){$expected+=@('WARNING: Signature verification failed.')}
            else{$expected=@($expected+$expected)}
            Assert-AppendDiagnostic ($warnings.Count -eq $expected.Count -and ($warnings -join [char]10) -ceq ($expected -join [char]10)) 'APPEND_RAW_WARNING_VECTOR'
            $current=$null;$rowPosition++
        }elseif($line -cmatch '^.+ org\.apache\.xml\.security\.signature\.(Reference verify|XMLSignature checkSignatureValue)$'){
            $logger=$Matches[1]
            Assert-AppendDiagnostic ($null -ne $current -and !$pending) 'APPEND_RAW_LOGGER_CONTEXT'
            $expectedLogger=if($current.signatureValid){'Reference verify'}else{'XMLSignature checkSignatureValue'}
            Assert-AppendDiagnostic ($logger -ceq $expectedLogger) 'APPEND_RAW_LOGGER_KIND'
            $headers++;$pending=$true
        }else{
            Assert-AppendDiagnostic ($null -ne $current -and $pending -and $line.StartsWith('WARNING: ',[StringComparison]::Ordinal)) 'APPEND_RAW_UNEXPECTED_STDERR'
            $warnings+=$line;$all+=$line;$pending=$false
        }
    }
    Assert-AppendDiagnostic ($null -eq $current -and !$pending -and $rowPosition -eq $Rows.Count -and $all.Count -eq $ExpectedWarnings -and $headers -eq $ExpectedWarnings -and $Native.warnings.Count -eq $ExpectedWarnings) 'APPEND_RAW_WARNING_COUNT'
    for($index=0;$index -lt $all.Count;$index++){
        Assert-AppendDiagnostic ($Native.warnings[$index] -is [string] -and $Native.warnings[$index] -ceq $all[$index]) 'APPEND_RAW_WARNING_BINDING'
    }
    return @{scope='RAW_DIAGNOSTIC_COMPONENT_ONLY_NOT_FORMAL_ADMISSION';originalNativeExit=0;originalGenericPassed=$false;genericOutcomeRewritten=$false;classifiedWarnings=$all.Count;newNativeProcesses=0}
}
