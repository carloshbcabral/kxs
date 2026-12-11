# Evidence-only reporter classification. Core/patch ownership rules remain in their existing gate.
function Get-EvidenceNativeSummary([string]$XmlPath,[string]$Identity) {
    $file=Get-Item -LiteralPath $XmlPath
    if($file.Length -lt 1 -or $file.Length -gt 64000000){throw 'Missing/oversized native evidence XML.'}
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Ignore;$settings.XmlResolver=$null
    $reader=[Xml.XmlReader]::Create($file.FullName,$settings);$document=[Xml.XmlDocument]::new();$document.XmlResolver=$null
    try{$document.Load($reader)}finally{$reader.Dispose()}
    if($document.PSBase.DocumentElement.PSBase.LocalName -cne 'report' -or $document.PSBase.DocumentElement.PSBase.NamespaceURI -cne ''){throw 'Unexpected native evidence XML root.'}
    $classes=@($document.SelectNodes('/report/package/class'))
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $ownership=Read-EvidenceProperties $Identity
    if($ownership.schema -cne 'coverage-identity-v1' -or $ownership.kind -cne 'evidence'){throw 'Native evidence ownership kind differs.'}
    $owned=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($key in $ownership.Keys){if($key.StartsWith('class.',[StringComparison]::Ordinal)){$null=$owned.Add($key.Substring(6))}}
    foreach($class in $classes){
        $name=$class.PSBase.GetAttribute('name')
        if(!$name.StartsWith('kotlinxmlsigner/evidence/',[StringComparison]::Ordinal) -or !$owned.Contains($name+'.class') -or !$names.Add($name)){throw 'Native evidence report includes foreign/duplicate classes.'}
    }
    if($names.Count -eq 0){throw 'Native evidence report has no owned class.'}
    $values=[ordered]@{}
    foreach($type in @('LINE','BRANCH')){
        $rows=@($document.SelectNodes('/report/counter[@type="'+$type+'"]'))
        if($rows.Count -ne 1){throw 'Missing/duplicate native evidence counter.'}
        foreach($attribute in @('covered','missed')){if($rows[0].PSBase.GetAttribute($attribute) -cnotmatch '^(0|[1-9][0-9]*)$'){throw 'Invalid native evidence counter.'}}
        $covered=[long]$rows[0].PSBase.GetAttribute('covered');$missed=[long]$rows[0].PSBase.GetAttribute('missed')
        if($covered -lt 0 -or $missed -lt 0 -or [bigint]$covered+$missed -gt [long]::MaxValue -or $covered+$missed -le 0){throw 'Empty/overflowing native evidence counter.'}
        $prefix=$type.ToLowerInvariant();$values[$prefix+'Covered']=$covered;$values[$prefix+'Total']=$covered+$missed
    }
    $values.linePass=([bigint]$values.lineCovered*100 -ge [bigint]$values.lineTotal*95)
    $values.branchPass=([bigint]$values.branchCovered*100 -ge [bigint]$values.branchTotal*90)
    $values.reportedClasses=$names.Count
    return $values
}
function Get-EvidenceReporterClassification([string]$Engine,[string]$Identity,[string]$Xml,[string]$Log,[string]$SocketDirectory,[int]$NativeExit,[string]$Summary,[switch]$GradleLog) {
    if($Engine -cnotin @('INTELLIJ','JACOCO')){throw 'Unknown evidence reporter engine.'}
    $counters=Get-EvidenceNativeSummary $Xml $Identity
    $pass=$counters.linePass -and $counters.branchPass
    $option='Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir='+$SocketDirectory
    $rawLines=[IO.File]::ReadAllLines($Log)
    if($GradleLog){
        if($rawLines.Count -lt 2 -or $rawLines[0] -cne "nativeExit=$NativeExit"){throw 'Gradle native evidence exit header differs.'}
        $rawLines=@($rawLines|Select-Object -Skip 1)
    }
    $lines=@($rawLines|Where-Object {$_ -ne '' -and $_ -cne $option})
    $text=$lines -join "`n"
    if(@(Get-EnabledToolWarnings $text).Count -ne 0 -or $text -match '(?im)Some classes do not match with execution data|Execution data for class .+ does not match|For report generation the same class files must be used|pom metadata warnings|Picked up (?:JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS|_JAVA_OPTIONS):'){throw 'Unclassified native evidence reporter diagnostic.'}
    if($Engine -ceq 'INTELLIJ'){
        $fields=Read-EvidenceProperties $Summary
        $expected=@('schema','kind','identitySha256','xmlSha256','lineCovered','lineTotal','branchCovered','branchTotal','requiredLinePercent','requiredBranchPercent','linePass','branchPass')
        if($fields.Count -ne $expected.Count -or @($fields.Keys|Where-Object {$_ -cnotin $expected}).Count -ne 0 -or $fields.schema -cne 'coverage-summary-v1' -or $fields.kind -cne 'evidence' -or $fields.identitySha256 -cne (Get-BuildRecord $Identity).sha256 -or $fields.xmlSha256 -cne (Get-BuildRecord $Xml).sha256){throw 'Evidence native summary schema/identity/XML binding differs.'}
        foreach($key in @('lineCovered','lineTotal','branchCovered','branchTotal')){if($fields[$key] -cne [string]$counters[$key]){throw 'Native evidence summary/XML counter disagreement.'}}
        if($fields.requiredLinePercent -cne '95' -or $fields.requiredBranchPercent -cne '90' -or $fields.linePass -cne $counters.linePass.ToString().ToLowerInvariant() -or $fields.branchPass -cne $counters.branchPass.ToString().ToLowerInvariant()){throw 'Evidence native summary thresholds disagree.'}
        if($NativeExit -eq 0){if(!$pass -or $lines.Count -ne 0){throw 'Evidence native0 requires numeric pass and no unexpected diagnostic.'}}
        elseif($NativeExit -eq 1){
            $message='Exception in thread "main" java.lang.IllegalStateException: Coverage failed: lines '+$counters.lineCovered+'/'+$counters.lineTotal+', branches '+$counters.branchCovered+'/'+$counters.branchTotal+'; require95%/90%.'
            if($pass -or $lines.Count -ne 3 -or $lines[0] -cne $message -or $lines[1] -cnotmatch '^\s*at kotlinxmlsigner\.verification\.coverage\.CoverageReportMain\.report\(CoverageReportMain\.kt:[1-9][0-9]*\)$' -or $lines[2] -cnotmatch '^\s*at kotlinxmlsigner\.verification\.coverage\.CoverageReportMain\.main\(CoverageReportMain\.kt:[1-9][0-9]*\)$'){throw 'Evidence native1 is not the exact numeric threshold failure.'}
        }else{throw 'Unexpected evidence IntelliJ reporter exit.'}
        $status=if($pass){'VALID_NATIVE0_GATES_PASS'}else{'VALID_EXPECTED_NATIVE1_GATES_FAIL'}
    }else{
        if($NativeExit -ne 0){throw 'Evidence JaCoCo requires actual native task success.'}
        $status=if($pass){'VALID_NATIVE_TASK_GATES_PASS'}else{'VALID_NATIVE_TASK_GATES_FAIL'}
    }
    return @{schema='native-reporter-classification-v1';engine=$Engine;kind='evidence';integrationAccepted=$true;measurementValid=$true;status=$status;nativeExit=if($Engine -ceq 'INTELLIJ'){$NativeExit}else{$null};thresholdPass=$pass;moduleQualified=$pass;identitySha256=(Get-BuildRecord $Identity).sha256;xmlSha256=(Get-BuildRecord $Xml).sha256;counterNormalization=$false;lineCovered=$counters.lineCovered;lineTotal=$counters.lineTotal;branchCovered=$counters.branchCovered;branchTotal=$counters.branchTotal;reportedClasses=$counters.reportedClasses}
}
