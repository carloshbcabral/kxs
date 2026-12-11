param([Parameter(Mandatory)][string]$OriginalPreparation,[Parameter(Mandatory)][string]$AttemptDirectory,[Parameter(Mandatory)][string]$OutputDirectory)
. (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')
$original=Get-Content -LiteralPath $OriginalPreparation -Raw|ConvertFrom-Json -AsHashtable
if($original.schema -cne 'packaged-evidence-report-preparation-v1' -or !$original.passed){throw 'Original frozen reporter preparation required.'}
$null=Get-EvidenceCollection $original.collection.path $original.collectionController
$bindings=[Collections.Generic.List[object]]::new()
foreach($record in @($original.bindings)){
    $name=[IO.Path]::GetFileName($record.path)
    if($name -cin @('Evidence-PrepareReport.ps1','Evidence-Report.ps1','Evidence-ReporterGuard.ps1')){
        $archive=Get-BuildRecord (Join-Path $AttemptDirectory "IO-source-beforeimages/$name")
        if($archive.sha256 -cne $record.sha256 -or $archive.bytes -ne $record.bytes){throw 'Original reporter source beforeimage differs from its frozen preparation.'}
        $bindings.Add($archive)
    }else{Assert-EvidenceRecord $record;$bindings.Add($record)}
}
foreach($child in @('qa-compile','INTELLIJ/java')){
    $result=Get-Content -LiteralPath "$AttemptDirectory/$child/result.json" -Raw|ConvertFrom-Json -AsHashtable
    $launch=Get-Content -LiteralPath "$AttemptDirectory/$child/launch.json" -Raw|ConvertFrom-Json -AsHashtable
    if(!$result.passed -or $result.nativeExit -ne 0 -or !$result.exited -or $result.timedOut -or $result.warnings.Count -ne 0 -or $result.pid -ne $launch.pid -or $result.stdout -cne [IO.File]::ReadAllText("$AttemptDirectory/$child/stdout.log") -or $result.stderr -cne [IO.File]::ReadAllText("$AttemptDirectory/$child/stderr.log")){throw 'Reused native compiler/reporter prefix did not pass.'}
    Assert-EvidenceRecord $launch.executable
    foreach($name in @('result.json','launch.json','stdout.log','stderr.log')){
        $path="$AttemptDirectory/$child/$name";$file=Get-Item -LiteralPath $path
        # Native stdout can be intentionally empty; retain its hash and size explicitly.
        $bindings.Add(@{path=$file.FullName;bytes=$file.Length;sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()})
    }
}
$classes=@(Get-ChildItem -LiteralPath "$AttemptDirectory/qa-classes" -Recurse -File)
if($classes.Count -ne 2 -or @($classes|Where-Object {$_.Name -cnotin @('NativeChecks.class','NativeChecks$Operation.class')}).Count -ne 0){throw 'Reused native integrity class closure differs.'}
$summary=Read-EvidenceProperties "$AttemptDirectory/INTELLIJ/evidence.properties"
if($summary.kind -cne 'evidence' -or $summary.schema -cne 'coverage-summary-v1' -or $summary.identitySha256 -cne (Get-Content -LiteralPath $original.collection.path -Raw|ConvertFrom-Json -AsHashtable).identity.sha256 -or $summary.xmlSha256 -cne (Get-BuildRecord "$AttemptDirectory/INTELLIJ/evidence.xml").sha256){throw 'Reused actual IntelliJ report identity/XML binding differs.'}
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(Test-Path -LiteralPath $output){throw 'Preserve the previous native-prefix IO admission.'}
$value=@{schema='packaged-evidence-successful-reporter-prefix-v1';passed=$true;originalPreparation=(Get-BuildRecord $OriginalPreparation);originalPreparationValue=$original;sourceBeforeimages=@($bindings|Where-Object {$_.path.Contains('/IO-source-beforeimages/',[StringComparison]::Ordinal) -or $_.path.Contains('\IO-source-beforeimages\',[StringComparison]::Ordinal)});bindings=$bindings.ToArray();qaDirectory=[IO.Path]::GetFullPath("$AttemptDirectory/qa-classes");qaResources=@($classes|ForEach-Object {Get-BuildRecord $_.FullName});qaCompile=(Get-BuildRecord "$AttemptDirectory/qa-compile/result.json");intellijNative=(Get-BuildRecord "$AttemptDirectory/INTELLIJ/java/result.json");intellijXml=(Get-BuildRecord "$AttemptDirectory/INTELLIJ/evidence.xml");intellijSummary=(Get-BuildRecord "$AttemptDirectory/INTELLIJ/evidence.properties");intellijLog=(Get-BuildRecord "$AttemptDirectory/INTELLIJ/diagnostic.log");intellijArgumentFile=(Get-BuildRecord "$AttemptDirectory/INTELLIJ/report.args");newNativeProcesses=0;nativeJobsReused=2;originalParentExit=1;originalParentProcessReceiptPresent=$false;originalParentFailure='POWERSHELL_XML_ADAPTER_REPORT_NAME_ATTRIBUTE_SHADOWED_ELEMENT_NAME';nativeReporterResultRewritten=$false;numericCountersImportedFromHistoricalResults=$false}
Write-BuildJson "$output/admission.json" $value
Write-Output 'EVIDENCE_QA_COMPILER_AND_INTELLIJ_NATIVE0_PREFIX_IO_ADMITTED_NO_REPLAY'
