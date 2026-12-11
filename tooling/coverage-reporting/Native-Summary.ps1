function NativeSummary([string]$XmlPath,[ValidateSet('core','vendor')][string]$Kind,[ValidateSet('INTELLIJ','JACOCO')][string]$Engine) {
    $taskSettings=[Xml.XmlReaderSettings]::new(); $taskSettings.DtdProcessing=[Xml.DtdProcessing]::Ignore; $taskSettings.XmlResolver=$null
    $taskReader=[Xml.XmlReader]::Create($XmlPath,$taskSettings);$taskDocument=[Xml.XmlDocument]::new();$taskDocument.XmlResolver=$null
    try {$taskDocument.Load($taskReader)} finally {$taskReader.Dispose()}
    Require ($taskDocument.DocumentElement.LocalName -ceq 'report') 'Native report root differs.'
    $taskTotals=[ordered]@{}
    if ($Kind -ceq 'vendor') {
        $taskFields=[ordered]@{}; foreach($taskLine in [IO.File]::ReadAllLines($reportingIdentities.vendor)) {$taskAt=$taskLine.IndexOf('=');$taskFields[$taskLine.Substring(0,$taskAt)]=$taskLine.Substring($taskAt+1)}
        $taskLines=@($taskFields.addedLines.Split(',')|ForEach-Object {[int]$_})
        Assert-CurrentPatchOwnership $taskFields
        $taskRows=@($taskDocument.SelectNodes('/report/package[@name="nl/adaptivity/xmlutil/core"]/sourcefile[@name="KtXmlReader.kt"]/line')|Where-Object {[int]$_.nr -in $taskLines})
        Require ($taskRows.Count -eq 51 -and @($taskRows|ForEach-Object nr|Sort-Object -Unique).Count -eq 51) 'Native patch ownership is not51 unique executable lines.'
        $taskTotals.lineCovered=[long]@($taskRows|Where-Object {[long]$_.ci -gt 0}).Count;$taskTotals.lineTotal=[long]51
        $taskTotals.branchCovered=[long]($taskRows|Measure-Object cb -Sum).Sum;$taskTotals.branchTotal=$taskTotals.branchCovered+[long]($taskRows|Measure-Object mb -Sum).Sum
    } else {
        foreach($taskType in @('LINE','BRANCH')) {$taskCounters=@($taskDocument.SelectNodes('/report/counter[@type="'+$taskType+'"]'));Require ($taskCounters.Count -eq 1) 'Missing/duplicate native root counter.';$taskCovered=[long]$taskCounters[0].covered;$taskMissed=[long]$taskCounters[0].missed;Require ($taskCovered -ge 0 -and $taskMissed -ge 0 -and $taskCovered+$taskMissed -gt 0) 'Empty/invalid native counter.';$taskPrefix=$taskType.ToLowerInvariant();$taskTotals[($taskPrefix+'Covered')]=$taskCovered;$taskTotals[($taskPrefix+'Total')]=$taskCovered+$taskMissed}
    }
    $taskTotals.linePass=([bigint]$taskTotals.lineCovered*100 -ge [bigint]$taskTotals.lineTotal*95)
    $taskTotals.branchPass=([bigint]$taskTotals.branchCovered*100 -ge [bigint]$taskTotals.branchTotal*90)
    [ordered]@{schema='native-coverage-summary-v1';engine=$Engine;kind=$Kind;xmlSha256=(Hash $XmlPath);lineCovered=$taskTotals.lineCovered;lineTotal=$taskTotals.lineTotal;branchCovered=$taskTotals.branchCovered;branchTotal=$taskTotals.branchTotal;linePass=$taskTotals.linePass;branchPass=$taskTotals.branchPass;normalization=$false;executionState='ACTUAL_NATIVE_REPORT'}
}
