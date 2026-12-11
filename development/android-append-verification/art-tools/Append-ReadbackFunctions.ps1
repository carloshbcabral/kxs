. "$PSScriptRoot/Append-TransportFunctions.ps1"
function Assert-AppendSavedReadback($ReadbackRecord,$Lineage,$Context,[string]$Cell,[string]$ApkSha256){
    ASdkCheck $ReadbackRecord
    $readback=Read-AppendArtJson $ReadbackRecord.path
    Ar-Require ($readback.schema -ceq 'append-android-native-report-v1' -and (Ar-True $readback.passed) -and $readback.cell -ceq $Cell -and $readback.nativeParentPid -eq $Lineage.parentPid -and $readback.nativeParentStartTicksUtc -eq $Lineage.parentStartTicks) 'APPEND_CELL_NATIVE_READBACK'
    foreach($record in @($readback.reports,$readback.observations,$readback.keyUsage,$readback.portableArchive,$readback.opaqueArchive,$readback.nativeStdout)+@($readback.generatedFiles)+@($readback.nativeLineage)){ASdkCheck $record}
    $report=Read-AppendArtJson $readback.reports.path
    $native=Read-AppendNativeBundle $Lineage.receipts.instrument.stdout
    $left=Bytes-AppendJson $report;$right=Bytes-AppendJson $native
    Ar-Require ($left -is [byte[]] -and $right -is [byte[]] -and $left.Length -eq $right.Length -and [Linq.Enumerable]::SequenceEqual[byte]($left,$right)) 'APPEND_CELL_NATIVE_REPORT_CHANGED'
    $admitted=Assert-AppendAndroidReportData $report $Context $Cell $ApkSha256
    Ar-Require ([IO.File]::ReadAllText($readback.observations.path) -ceq $admitted.wire -and [IO.File]::ReadAllText($readback.keyUsage.path) -ceq $admitted.usage) 'APPEND_CELL_WIRE_OR_USAGE_CHANGED'
    foreach($kind in @('portable','opaque')){
        $captureRoot=Join-Path (Split-Path -Parent $ReadbackRecord.path) $kind
        $actual=@(Get-ChildItem -LiteralPath $captureRoot -Recurse -File)
        $expected=$admitted[$kind]
        Ar-Require ($actual.Count -eq $expected.Count) 'APPEND_CELL_CAPTURE_POPULATION'
        foreach($entry in $expected.GetEnumerator()){$path=ASdkContained (Join-Path $captureRoot $entry.Key) $captureRoot 'APPEND_CELL_CAPTURE_ESCAPE';$actualBytes=[IO.File]::ReadAllBytes($path);Ar-Require ($actualBytes.Length -eq $entry.Value.Length -and [Linq.Enumerable]::SequenceEqual[byte]([byte[]]$entry.Value,$actualBytes)) 'APPEND_CELL_CAPTURE_CHANGED'}
        $archiveBytes=[Convert]::FromBase64String($report.generatedArtifacts[$kind].zipBase64)
        $savedArchiveBytes=[IO.File]::ReadAllBytes($readback[($kind+'Archive')].path)
        Ar-Require ($archiveBytes.Length -eq $savedArchiveBytes.Length -and [Linq.Enumerable]::SequenceEqual[byte]($archiveBytes,$savedArchiveBytes)) 'APPEND_CELL_ARCHIVE_CHANGED'
    }
    $expectedFiles=@(foreach($kind in @('portable','opaque')){foreach($name in $admitted[$kind].Keys){[IO.Path]::GetFullPath((Join-Path (Join-Path (Split-Path -Parent $ReadbackRecord.path) $kind) $name))}})
    Ar-Require ($readback.generatedFiles.Count -eq 72 -and (($readback.generatedFiles.path|Sort-Object)-join '|') -ceq (($expectedFiles|Sort-Object)-join '|')) 'APPEND_CELL_GENERATED_FILE_DECLARATION'
    @{readback=$readback;report=$report;admitted=$admitted;canonicalByteArrayType=$left.GetType().FullName;canonicalByteLength=$left.Length;actualSuccessfulOuterParentAssessed=$false;nativeOutcomeRewritten=$false}
}
function Assert-AppendCellPostprocessing($ReadbackRecord,$Lineage,$Context,[string]$Cell,[string]$ApkSha256,$TransportRecord){
    $saved=Assert-AppendSavedReadback $ReadbackRecord $Lineage $Context $Cell $ApkSha256
    ASdkCheck $TransportRecord;$transport=Read-AppendArtJson $TransportRecord.path
    Ar-Require ($transport.schema -ceq 'append-android-transport-controls-v1' -and (Ar-True $transport.passed) -and $transport.cell -ceq $Cell -and $transport.count -eq 14 -and $transport.cases.Count -eq 14) 'APPEND_CELL_TRANSPORT_CONTROLS'
    $repeat=@(Test-AppendTransportSet $saved.report $Context $Cell $ApkSha256)
    $left=Bytes-AppendJson $repeat;$right=Bytes-AppendJson $transport.cases
    Ar-Require ($left -is [byte[]] -and $right -is [byte[]] -and $left.Length -eq $right.Length -and [Linq.Enumerable]::SequenceEqual[byte]($left,$right)) 'APPEND_CELL_TRANSPORT_REPLAY'
    @{saved=$saved;transport=$transport;transportRecord=$TransportRecord;transportNegatives=$repeat.Count;successfulOuterParentAssessed=$false}
}
