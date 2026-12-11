# IO-only admission of actual matched-collector public captures. No native process is started.
. (Join-Path $PSScriptRoot 'Interop-CollectionAdmission.ps1')
function Assert-InteropHostCapture([string]$ProducerReceipt, $Files) {
    $producer = Get-Content -LiteralPath $ProducerReceipt -Raw | ConvertFrom-Json -AsHashtable -DateKind String
    $base = Split-Path -Parent ([IO.Path]::GetFullPath($ProducerReceipt))
    Require ($producer.schema -ceq 'kxs-independent-interop-host-collection-capture-v1' -and $producer.engine -cin @('INTELLIJ','JACOCO') -and $producer.files.Count -eq 240 -and !$producer.signingRecreated) 'Unknown actual host capture adapter receipt.'
    $records = @(foreach ($name in @('collectionAssessment','runnerInputs','nativeResult','launch','stdout','stderr','captureIndex','engineReport','productArtifact','sourceManifest','adapter')) { Resolve-Bound $producer[$name] $base })
    $byName = @{}
    foreach ($name in @('collectionAssessment','runnerInputs','nativeResult','launch','stdout','stderr','captureIndex','engineReport','productArtifact','sourceManifest','adapter')) { $byName[$name] = Resolve-Bound $producer[$name] $base }
    Require ($byName.adapter.sha256 -ceq (Hash $PSCommandPath)) 'Actual host capture adapter changed.'
    $assessment = Get-Content -LiteralPath $byName.collectionAssessment.path -Raw | ConvertFrom-Json -AsHashtable -DateKind String
    $mode = Assert-InteropCollectionModeValues $producer $assessment
    $records += Record (Join-Path $PSScriptRoot 'Interop-CollectionAdmission.ps1')
    if ($mode -ceq 'Normal') {
        $normal = Get-InteropOwnedCollectionRecords $byName.collectionAssessment.path $byName.runnerInputs.path
        Require ($normal.parentNativeExit -eq 0 -and $normal.fullCollectionRevalidated -and !$normal.archivedSourcesUsed) 'Actual normal Full parent/collection did not pass.'
        $records += @($normal.records)
    }
    if ($producer.ContainsKey('supersedes')) {
        Require ($mode -ceq 'IO') 'Source before-images are inapplicable to normal cold admission.'
        $prior = $producer.supersedes
        foreach ($name in @('index','producer','adapterSource')) { $records += Resolve-Bound $prior[$name] $base }
        $oldIndex = Read-Json $prior.index.path
        $oldProducer = Read-Json $prior.producer.path
        Require ($oldIndex.provenance.producerReceipt.sha256 -ceq $prior.producer.sha256 -and $oldProducer.adapter.sha256 -ceq $prior.adapterSource.sha256 -and $oldProducer.adapter.bytes -eq $prior.adapterSource.bytes -and $oldProducer.collectionAssessment.sha256 -ceq $producer.collectionAssessment.sha256 -and $oldProducer.originalControllerExit -eq 1 -and $oldProducer.nativeResult.sha256 -ceq $producer.nativeResult.sha256 -and $oldProducer.files.Count -eq 240) 'Explicit legacy source before-image/provenance differs.'
        foreach ($file in $producer.files) {
            $old = @($oldProducer.files | Where-Object name -CEQ $file.name)
            Require ($old.Count -eq 1 -and $old[0].sha256 -ceq $file.sha256 -and $old[0].bytes -eq $file.bytes -and $old[0].path -ceq $file.path) 'Legacy source-only successor changed an original captured file.'
        }
    }
    $observed = @($assessment.processes | Where-Object { $_.engine -ceq $producer.engine -and $_.group -ceq 'ecdsa-engine167' })
    Require ($observed.Count -eq 1 -and $observed[0].processReceipt.sha256 -ceq $byName.nativeResult.sha256 -and $observed[0].launch.sha256 -ceq $byName.launch.sha256) 'Actual engine process differs from its independent collection readback.'
    $native = Read-Json $byName.nativeResult.path
    $launch = Get-Content -LiteralPath $byName.launch.path -Raw | ConvertFrom-Json -AsHashtable -DateKind String
    $launchTicks = [DateTimeOffset]::Parse($launch.startedUtc,[Globalization.CultureInfo]::InvariantCulture).UtcTicks
    $identity = [string]$launch.pid + '@' + [string]$launchTicks
    Require ($native.nativeExit -eq 0 -and $native.exited -and !$native.timedOut -and $native.warnings.Count -eq 0 -and $native.pid -eq $launch.pid -and $observed[0].processIdentity -ceq $identity) 'Actual host process identity/exit/warnings differ.'
    Require ($native.stdout -ceq [IO.File]::ReadAllText($byName.stdout.path) -and $native.stderr -ceq [IO.File]::ReadAllText($byName.stderr.path)) 'Actual host native log bytes differ.'
    $inputs = Read-Json $byName.runnerInputs.path
    Require ($assessment.inputs.sha256 -ceq $byName.runnerInputs.sha256 -and $inputs.productJar.sha256 -ceq $byName.productArtifact.sha256) 'Capture input/product artifact binding differs.'
    foreach ($name in @('artifacts','callers')) { $records += Resolve-Bound $inputs.producerManifests[$name] (Split-Path -Parent $byName.runnerInputs.path) }
    $report = Read-Json $byName.engineReport.path
    Require ($report.schema -ceq 'ecdsa-engine-probe-v1' -and $report.count -eq 167 -and $report.passed -eq 166 -and $report.notExecuted -eq 1 -and !$report.completed -and !$report.allPassed -and !$report.releaseQualified -and $report.providerIdentityAndOrderUnchanged -and $report.trust -ceq 'NOT_ASSESSED') 'The host 166 PASS plus EI167 NEX boundary differs.'
    Require ($report.cases.Count -eq 167 -and $report.cases[166].id -ceq 'EI167' -and $report.cases[166].status -ceq 'NEX') 'Host Keystore NEX was reclassified.'
    $capture = Read-Json $byName.captureIndex.path
    Require ($capture.schema -ceq 'dev10-paired-engine-common-keys-actual-outputs-v1' -and $capture.engine -ceq $producer.engine -and $capture.cases -eq 120 -and $capture.generatedFiles -eq 240 -and $capture.captures.Count -eq 120 -and $capture.commonInputsAndCriteria -and !$capture.providerOrRngGlobalChanges -and $capture.independentFullXmlInterop -ceq 'SEPARATE_GATE') 'Actual product capture scope differs.'
    foreach ($record in @($capture.fixtureManifest,$capture.actualUsage)) {
        Require ((Hash $record.path) -ceq $record.sha256) 'Actual common public capture provenance changed.'
        $records += Record $record.path
    }
    $measured = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($file in $assessment.files) { Require ($measured.TryAdd($file.path,$file)) 'Duplicate file in actual collection readback.' }
    foreach ($record in @($byName.captureIndex,$byName.engineReport,$byName.nativeResult,$byName.stdout,$byName.stderr,$byName.launch)) {
        Require ($measured.ContainsKey($record.path) -and $measured[$record.path].sha256 -ceq $record.sha256) 'Capture transport not bound by actual collection assessment.'
    }
    Require ($Files.Count -eq 240) 'Exactly 240 original public files required.'
    for ($index=0; $index -lt 120; $index++) {
        $id = 'EI' + ($index+1).ToString('D3')
        $entry = $capture.captures[$index]
        Require ($entry.id -ceq $id -and $report.cases[$index].id -ceq $id -and $report.cases[$index].status -ceq 'PASS') 'Original capture/order/required public case failed.'
        foreach ($name in @('document.xml','public-key.x509')) {
            $original = if ($name -ceq 'document.xml') { $entry.xml } else { $entry.publicKey }
            $row = @($Files | Where-Object name -CEQ ($id+'/'+$name))
            $declared = @($producer.files | Where-Object name -CEQ ($id+'/'+$name))
            Require ($row.Count -eq 1 -and $declared.Count -eq 1 -and $row[0].path -ceq $original.path -and $row[0].sha256 -ceq $original.sha256 -and $row[0].sha256 -ceq $declared[0].sha256 -and $row[0].bytes -eq $declared[0].bytes) 'Public original file differs from actual capture.'
            $live = Resolve-Bound $row[0] $base
            Require ($measured.ContainsKey($live.path) -and $measured[$live.path].sha256 -ceq $live.sha256) 'Original bytes were not admitted by actual collection readback.'
            $records += $live
        }
    }
    @{ records = $records; processIdentity = $identity; collectionMode = $mode; originalControllerExit = $assessment.originalControllerExit; originalControllerExitRewritten = $false; nativeReplay = $false; hostNotExecutedCase = 'EI167'; oracleExecution = 'NEX' }
}
