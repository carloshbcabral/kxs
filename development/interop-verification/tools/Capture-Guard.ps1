. "$PSScriptRoot/Common.ps1"
function Assert-Capture($Index, [string]$Base) {
    Require ($Index.schema -ceq 'kxs-independent-interop-capture-index-v1' -and $Index.origin -cin @('HOST','ANDROID')) 'Unknown capture index.'
    Require ($Index.id -cmatch '^[a-z0-9][a-z0-9._-]{0,79}$' -and $Index.files.Count -eq 240) 'Invalid dataset identity or public artifact count.'
    $records = @()
    if ($Index.origin -ceq 'ANDROID') {
        $cell = $Index.provenance.cell
        Require ($cell -cin @('api30-debug','api30-r8','api37-debug','api37-r8')) 'Unknown Android cell.'
        $resultFile = Resolve-Bound $Index.provenance.cellResult $Base
        $directory = Split-Path -Parent $resultFile.path
        $result = Read-Json $resultFile.path
        Require ($result.passed -and $result.actualAndroidExecution -and $result.ownerBeforeAndAfter -and $result.cell -ceq $cell) 'Actual successful Android cell required.'
        Require ($result.transportControls.allRejected -and $result.transportControls.negativeCount -eq 12) 'Android transport controls missing.'
        $bindingsFile = Resolve-Bound $Index.provenance.inputBindings $Base
        Require ($bindingsFile.path -ceq "$directory\input-bindings.json" -or $bindingsFile.path -ceq "$directory/input-bindings.json") 'Wrong cell input bindings.'
        $bindings = Read-Json $bindingsFile.path
        $prepared = Resolve-Bound $bindings.prepared $directory
        $apk = Resolve-Bound $bindings.apk $directory
        $records += @($resultFile,$bindingsFile,$prepared,$apk)
        foreach ($name in @('owner','packaging','sdk')) { $records += Resolve-Bound $bindings[$name] $directory }
        $nativeStdout = $null
        foreach ($name in @('before-state','before-api','before-abi','before-avd','install','instrument','after-state','after-api','after-abi','after-avd')) {
            $terminalPath = "$directory/$name/terminal.json"
            $terminal = Read-Json $terminalPath
            Require ($terminal.schema -ceq 'kxs-owned-process-v1' -and $terminal.passed -and $terminal.nativeExit -eq 0 -and !$terminal.timedOut -and $terminal.warnings.Count -eq 0 -and $terminal.unexpectedStderr.Count -eq 0 -and $terminal.pid -gt 0 -and $terminal.processStartTicksUtc -gt 0) 'A native Android child failed or is incomplete.'
            $so = Resolve-Bound $terminal.stdout $directory
            $se = Resolve-Bound $terminal.stderr $directory
            $records += @((Record $terminalPath),$so,$se)
            if ($name -ceq 'instrument') { $nativeStdout = $so }
        }
        $text = [IO.File]::ReadAllText($nativeStdout.path)
        Require ([regex]::Matches($text,'(?m)^INSTRUMENTATION_CODE: .*\r?$').Count -eq 1 -and $text -cmatch '(?m)^INSTRUMENTATION_CODE: -1\r?$') 'Actual instrumentation success required.'
        $allowedNames = @('sharedEngineReport','engineReport','codecReport','keystoreReport','deviceReport','providerReport','generatedArtifacts')
        foreach ($field in [regex]::Matches($text,'(?m)^INSTRUMENTATION_RESULT: ([A-Za-z][A-Za-z0-9]*)=(.*)\r?$')) {
            Require ($field.Groups[1].Value -cin $allowedNames -or ($field.Groups[1].Value -ceq 'stream' -and $field.Groups[2].Value.TrimEnd([char]13).Length -eq 0)) 'Unknown or failed Android native field.'
        }
        $reportFile = Resolve-Bound $Index.provenance.reports $Base
        $zipFile = Resolve-Bound $Index.provenance.zip $Base
        $reports = Read-Json $reportFile.path
        foreach ($name in @('sharedEngineReport','engineReport','codecReport','keystoreReport','deviceReport','providerReport','generatedArtifacts')) {
            $matches = [regex]::Matches($text,'(?m)^INSTRUMENTATION_RESULT: '+[regex]::Escape($name)+'=(.*)\r?$')
            Require ($matches.Count -eq 1) 'Missing or duplicate native Android report.'
            $parsed = $matches[0].Groups[1].Value.TrimEnd([char]13) | ConvertFrom-Json -AsHashtable
            Require (($parsed | ConvertTo-Json -Depth 90 -Compress) -ceq ($reports[$name] | ConvertTo-Json -Depth 90 -Compress)) 'Report differs from actual native stdout.'
        }
        $validator = [IO.Path]::GetFullPath('../../android-verification/tools/Validate-Report.ps1',$PSScriptRoot)
        $assessment = (& $validator -PreparedInputs $prepared.path -ReportPath $reportFile.path -Cell $cell -ExpectedApkSha256 $apk.sha256 | Out-String) | ConvertFrom-Json -AsHashtable
        Require ($assessment.passed -and $assessment.generatedPublicArtifacts -eq 240 -and $zipFile.sha256 -ceq $reports.generatedArtifacts.sha256) 'Complete Android report/ZIP validation failed.'
        $records += @($nativeStdout,$reportFile,$zipFile,(Record $validator))
        Require ($reports.generatedArtifacts.entries.Count -eq 240) 'Android public file manifest differs.'
        foreach ($file in $Index.files) {
            $entry = @($reports.generatedArtifacts.entries | Where-Object name -CEQ $file.name)
            Require ($entry.Count -eq 1 -and $entry[0].sha256 -ceq $file.sha256 -and $entry[0].bytes -eq $file.bytes) 'Index differs from native ZIP manifest.'
        }
        $scope = 'HOST_ORACLE_OVER_BYTES_CAPTURED_FROM_ACTUAL_ANDROID'
    } else {
        $producerFile = Resolve-Bound $Index.provenance.producerReceipt $Base
        $producer = Read-Json $producerFile.path
        if ($producer.schema -ceq 'kxs-independent-interop-host-collection-capture-v1') {
            . "$InteropRoot/../../tooling/verification-build/Interop-HostCapture.ps1"
            $validated = Assert-InteropHostCapture $producerFile.path $Index.files
            $records += @($producerFile) + @($validated.records)
        } else {
        Require ($producer.schema -ceq 'kxs-independent-interop-host-capture-v1' -and $producer.passed -and $producer.actualExecution -and !$producer.signingRecreated -and $producer.files.Count -eq 240) 'Fresh host producer receipt required.'
        $terminalFile = Resolve-Bound $producer.nativeTerminal (Split-Path -Parent $producerFile.path)
        $terminal = Read-Json $terminalFile.path
        Require ($terminal.schema -ceq 'kxs-owned-process-v1' -and $terminal.passed -and $terminal.nativeExit -eq 0 -and !$terminal.timedOut -and $terminal.warnings.Count -eq 0 -and $terminal.unexpectedStderr.Count -eq 0 -and $terminal.pid -gt 0 -and $terminal.processStartTicksUtc -gt 0) 'Host producer native terminal failed.'
        $records += @($producerFile,$terminalFile)
        foreach ($record in @($terminal.stdout,$terminal.stderr)) { $records += Resolve-Bound $record (Split-Path -Parent $terminalFile.path) }
        foreach ($record in @($producer.productArtifact,$producer.sourceManifest)) { $records += Resolve-Bound $record (Split-Path -Parent $producerFile.path) }
        foreach ($file in $Index.files) {
            $entry = @($producer.files | Where-Object name -CEQ $file.name)
            Require ($entry.Count -eq 1 -and $entry[0].sha256 -ceq $file.sha256 -and $entry[0].bytes -eq $file.bytes) 'Index differs from actual host producer manifest.'
        }
        }
        $scope = 'HOST_ORACLE_OVER_BYTES_CAPTURED_FROM_ACTUAL_HOST_PRODUCER'
    }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($file in $Index.files) {
        Require ($file.name -cmatch '^EI(00[1-9]|0[1-9][0-9]|1[01][0-9]|120)/(document\.xml|public-key\.x509)$' -and $seen.Add($file.name)) 'Unexpected or duplicate captured file.'
        $bound = Resolve-Bound $file $Base
        Require ($bound.bytes -gt 0 -and $bound.bytes -le 65536) 'Public artifact exceeds capture bound.'
        $records += $bound
    }
    @{ records = $records; scope = $scope }
}
