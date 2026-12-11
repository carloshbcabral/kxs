param([Parameter(Mandatory)][string]$OutputDirectory)
. (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')
. (Join-Path $PSScriptRoot 'Evidence-ReporterGuard.ps1')
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(Test-Path -LiteralPath $output){throw 'Preserve the previous evidence reporter IO controls.'}
[void][IO.Directory]::CreateDirectory($output)
$identity=Join-Path $output 'synthetic.identity';[IO.File]::WriteAllText($identity,"schema=coverage-identity-v1`nkind=evidence`n")
$good='<report name="Synthetic native report" LocalName="attribute-does-not-select-the-element"><package name="kotlinxmlsigner/evidence"><class name="kotlinxmlsigner/evidence/Synthetic"/></package><counter type="LINE" missed="0" covered="10"/><counter type="BRANCH" missed="0" covered="10"/></report>'
$rows=[Collections.Generic.List[object]]::new()
$cases=@('valid-pass','valid-numeric-miss','missing-xml','duplicate-line','empty-line','negative-counter','foreign-class','duplicate-class','wrong-root','warning','wrong-socket-option','nonnumeric-counter','missing-branch','unexpected-native-exit')
foreach($engine in @('INTELLIJ','JACOCO')){foreach($case in $cases){
    $directory=Join-Path $output "$engine/$case";[void][IO.Directory]::CreateDirectory($directory)
    $xml=Join-Path $directory 'native.xml';$summary=Join-Path $directory 'summary.properties';$log=Join-Path $directory 'diagnostic.log'
    $content=$good;$diagnostic='';$nativeExit=0;$lineCovered=10;$lineTotal=10;$linePass=$true
    switch -CaseSensitive ($case){
        'valid-numeric-miss' {$content=$good.Replace('type="LINE" missed="0" covered="10"','type="LINE" missed="1" covered="9"');$lineCovered=9;$linePass=$false;if($engine -ceq 'INTELLIJ'){$nativeExit=1;$diagnostic="Exception in thread `"main`" java.lang.IllegalStateException: Coverage failed: lines 9/10, branches 10/10; require95%/90%.`n`tat kotlinxmlsigner.verification.coverage.CoverageReportMain.report(CoverageReportMain.kt:10)`n`tat kotlinxmlsigner.verification.coverage.CoverageReportMain.main(CoverageReportMain.kt:20)`n"}}
        'duplicate-line' {$content=$good.Replace('</report>','<counter type="LINE" missed="0" covered="10"/></report>')}
        'empty-line' {$content=$good.Replace('type="LINE" missed="0" covered="10"','type="LINE" missed="0" covered="0"')}
        'negative-counter' {$content=$good.Replace('missed="0"','missed="-1"')}
        'foreign-class' {$content=$good.Replace('kotlinxmlsigner/evidence/Synthetic','foreign/Synthetic')}
        'duplicate-class' {$content=$good.Replace('</package>','<class name="kotlinxmlsigner/evidence/Synthetic"/></package>')}
        'wrong-root' {$content=$good.Replace('<report name=','<wrong name=').Replace('</report>','</wrong>')}
        'warning' {$diagnostic='WARNING: synthetic blocking warning'}
        'wrong-socket-option' {$diagnostic='Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=/wrong'}
        'nonnumeric-counter' {$content=$good.Replace('covered="10"','covered="ten"')}
        'missing-branch' {$content=$good.Replace('<counter type="BRANCH" missed="0" covered="10"/>','')}
        'unexpected-native-exit' {$nativeExit=2}
    }
    if($case -cne 'missing-xml'){[IO.File]::WriteAllText($xml,$content)}
    [IO.File]::WriteAllText($log,$diagnostic)
    $fields=@('schema=coverage-summary-v1','kind=evidence',('identitySha256='+(Get-BuildRecord $identity).sha256),('xmlSha256='+$(if(Test-Path -LiteralPath $xml){(Get-BuildRecord $xml).sha256}else{'missing'})),('lineCovered='+$lineCovered),('lineTotal='+$lineTotal),'branchCovered=10','branchTotal=10','requiredLinePercent=95','requiredBranchPercent=90',('linePass='+$linePass.ToString().ToLowerInvariant()),'branchPass=true')
    [IO.File]::WriteAllText($summary,($fields -join "`n")+"`n")
    $accepted=$false;$classified=$null
    try{$classified=Get-EvidenceReporterClassification $engine $identity $xml $log '/synthetic-socket' $nativeExit $summary;$accepted=$true}catch [System.Management.Automation.RuntimeException]{$reason=$_.Exception.Message}
    $expected=$case -cin @('valid-pass','valid-numeric-miss')
    if($accepted -ne $expected -or ($accepted -and $classified.thresholdPass -ne ($case -ceq 'valid-pass'))){throw ('Evidence reporter IO control failed: '+$engine+'/'+$case)}
    $rows.Add(@{engine=$engine;case=$case;expectedAccepted=$expected;actualAccepted=$accepted;passed=$true})
}}
Write-BuildJson "$output/result.json" @{schema='evidence-reporter-common-io-controls-v1';passed=$true;casesPerEngine=14;engines=@('INTELLIJ','JACOCO');cases=$rows.ToArray();synthetic=$true;nativeProcessesStarted=0;coverageCredit=0}
Write-Output 'EVIDENCE_REPORTER_COMMON14_PER_ENGINE_IO_PASS_NO_NATIVE_STARTED'
