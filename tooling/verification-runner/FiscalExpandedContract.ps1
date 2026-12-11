function Assert-FiscalExpandedSpec($Spec, $Binding, [string]$ProductJarSha256) {
    if ($Binding.schema -cne 'private-fiscal-expanded-collector-binding-v1' -or
        $Binding.productJar.sha256 -cne $ProductJarSha256 -or
        $Spec.group -cne 'fiscalExpanded225' -or
        $Spec.matrix -cne 'fiscal-expanded225-v1' -or
        $Spec.entrypoint -cne 'coverage.publicfiscal.ExpandedFiscalCoverageMain' -or
        $Spec.pool -cne 'internal' -or $Spec.callerRuntimeProfile -cne 'legacy' -or
        $Spec.argumentMode -cne 'PINNED_FISCAL_INPUTS_AND_OWNED_OUTPUT_DIRECTORIES' -or
        $Spec.collectionProtocol -cne 'FISCAL_EXPANDED_ORDERED_NATIVE_ROWS' -or
        $Spec.expectedNativeExit -ne 0 -or $Spec.expectedAllPassed -isnot [bool] -or
        !$Spec.expectedAllPassed -or $Spec.arguments.Count -ne 0 -or
        $Spec.matrixSha256 -cne $Binding.matrix.sha256 -or
        $Spec.populations.Count -ne 1 -or $Spec.populations[0].label -cne 'cases' -or
        $Spec.populations[0].count -ne 225 -or $Spec.populations[0].ids.Count -ne 225 -or
        $Binding.rows.Count -ne 225) {
        throw 'Fiscal expanded collector contract differs.'
    }
    for ($index = 0; $index -lt $Binding.rows.Count; $index++) {
        $row = $Binding.rows[$index]
        if ($row.id -cne ('FE{0:D3}' -f ($index + 1)) -or
            $row.id -cne $Spec.populations[0].ids[$index] -or
            [string]::IsNullOrWhiteSpace($row.stdout) -or $row.stdout.IndexOfAny([char[]]"`r`n") -ge 0) {
            throw 'Fiscal expanded case identifier or expected observation differs.'
        }
    }
}

function Get-FiscalExpandedArguments($Binding, [string]$CollectorDirectory) {
    $scratch = Join-Path $CollectorDirectory 'fiscal-work'
    return @($Binding.fixtures.store.path, $Binding.fixtures.storeControl.path,
        (Join-Path $scratch 'output'), (Join-Path $scratch 'batches'),
        (Join-Path $scratch 'requests'), $Binding.fixtures.ordinaryBaseline)
}

function New-FiscalExpandedOutput([string]$CollectorDirectory) {
    $scratch = Join-Path $CollectorDirectory 'fiscal-work'
    if (Test-Path -LiteralPath $scratch) { throw 'Preserve earlier fiscal output.' }
    foreach ($directory in 'output', 'batches', 'requests') {
        [void][IO.Directory]::CreateDirectory((Join-Path $scratch $directory))
    }
}

function Read-FiscalExpandedOutput([string]$ScratchRoot) {
    $scratch = [IO.Path]::GetFullPath($ScratchRoot)
    $expected = @('batches/batch-1.xml', 'batches/batch-2.xml', 'batches/batch-20.xml',
        'output/batch-alpha.xml', 'output/model-55.xml', 'output/model-65.xml',
        'requests/cancel-55.xml', 'requests/cancel-65.xml', 'requests/inut-55.xml', 'requests/inut-65.xml')
    $root = Get-Item -LiteralPath $scratch -Force
    if ($root.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Fiscal output root cannot use a reparse point.'
    }
    $actual = @(Get-ChildItem -LiteralPath $scratch -Recurse -Force)
    if (@($actual | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) {
        throw 'Fiscal output cannot use a reparse point.'
    }
    $directories = @($actual | Where-Object PSIsContainer | ForEach-Object Name | Sort-Object -CaseSensitive)
    if (($directories -join '|') -cne 'batches|output|requests') {
        throw 'Fiscal output directory membership differs.'
    }
    $files = @($actual | Where-Object { !$_.PSIsContainer } | ForEach-Object {
        [pscustomobject]@{
            relative = [IO.Path]::GetRelativePath($scratch, $_.FullName).Replace([char]92, [char]47)
            path = $_.FullName
            bytes = $_.Length
            sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    } | Sort-Object -CaseSensitive relative)
    if (($files.relative -join '|') -cne ($expected -join '|') -or
        @($files | Where-Object bytes -LE 0).Count) {
        throw 'Fiscal output file membership differs.'
    }
    return $files
}

function Read-FiscalExpandedReport($Spec, $Binding, $Native, [string]$SocketDirectory) {
    $lf = [string][char]10
    $crlf = [string][char]13 + $lf
    $launcher = 'Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=' + $SocketDirectory
    if ($Native.nativeExit -ne 0 -or $Native.stdout -isnot [string] -or
        $Native.stderr -cnotin @('', ($launcher + $lf), ($launcher + $crlf)) -or
        $Native.stdout.Replace($crlf, $lf) -cne (($Binding.rows.stdout -join $lf) + $lf)) {
        throw 'Fiscal expanded native observations differ.'
    }
    return [ordered]@{
        schema = 'fiscal-expanded-derived-report-v1'; matrix = $Spec.matrix; matrixSha256 = $Spec.matrixSha256
        completed = $true; allPassed = $true
        cases = @($Binding.rows | ForEach-Object { [ordered]@{id = $_.id; status = 'PASS'; observation = $_.stdout} })
    }
}
function Read-FiscalExpandedBinding($Record, [string]$RepositoryRoot) {
    Assert-FileRecord $Record
    $binding = Json $Record.path
    if ($binding.schema -cne 'private-fiscal-expanded-collector-binding-v1' -or
        $binding.fixtures.invoiceXML.Count -ne 4 -or $binding.callers.Count -ne 15) {
        throw 'Fiscal expanded binding scope differs.'
    }
    $root = [IO.Path]::GetFullPath($RepositoryRoot).TrimEnd([char]92, [char]47) + [IO.Path]::DirectorySeparatorChar
    $records = @($Record, $binding.matrix, $binding.sourceReceipt, $binding.fixtures.manifest,
        $binding.fixtures.store, $binding.fixtures.storeControl, $binding.fixtures.siblingPublicCertificate) +
        @($binding.fixtures.invoiceXML)
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($pin in $records) {
        if (![IO.Path]::IsPathFullyQualified($pin.path) -or
            (Get-Item -LiteralPath $pin.path -Force).PSIsContainer) {
            throw 'Fiscal external input must be an explicit file.'
        }
        $path = [IO.Path]::GetFullPath($pin.path)
        if ($path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or !$seen.Add($path)) {
            throw 'Fiscal external input contains a repository or duplicate path.'
        }
        $node = Get-Item -LiteralPath $path -Force
        while ($null -ne $node) {
            if ($node.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Fiscal external input cannot use a reparse point.'
            }
            $node = if ($node -is [IO.FileInfo]) { $node.Directory } else { $node.Parent }
        }
        Assert-FileRecord $pin
    }
    $matrix = Json $binding.matrix.path
    if (($matrix.expanded.rows | ConvertTo-Json -Depth 8 -Compress) -cne
        ($binding.rows | ConvertTo-Json -Depth 8 -Compress)) {
        throw 'Fiscal binding rows differ from the frozen native observations.'
    }
    $baseline = [IO.Path]::GetFullPath($binding.fixtures.ordinaryBaseline)
    $baselineInvoices = @($binding.fixtures.invoiceXML | ForEach-Object {
        [IO.Path]::GetRelativePath($baseline, $_.path).Replace([char]92, [char]47)
    } | Sort-Object -CaseSensitive)
    if (($baselineInvoices -join '|') -cne 'input/model-55.xml|input/model-65.xml|output/model-55.xml|output/model-65.xml') {
        throw 'Fiscal baseline document arguments differ from the pinned inputs.'
    }
    return @{ binding = $binding; files = $records }
}
