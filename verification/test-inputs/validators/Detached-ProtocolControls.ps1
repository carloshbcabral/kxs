# The same mutations run on both actual engine captures. Read-only admission
# reopens preserved copies and checks their exact bytes; it never launches code.
function Get-DetachedMutationFiles($Bound, [string]$Mutation) {
    $files = [ordered]@{}
    foreach ($file in $Bound.files) { $files.Add($file.relativePath, [IO.File]::ReadAllBytes($file.path)) }
    $utf8 = [Text.UTF8Encoding]::new($false)
    $wire = [IO.File]::ReadAllLines((Join-Path $Bound.wireDirectory 'observations.tsv'))
    $writeWire = $false
    switch ($Mutation) {
        MISSING_ROW { $wire = @($wire | Select-Object -SkipLast 1); $writeWire = $true }
        DUPLICATE_ROW { $wire[1] = $wire[0]; $writeWire = $true }
        COLUMNS { $wire[0] += "`textra"; $writeWire = $true }
        KEYSTORE_PROMOTED { $wire[191] = $wire[191].Replace("`tNOT_EXECUTED`tNEX_ANDROID_KEYSTORE`t", "`tPASS`tANDROID_KEYSTORE_DETACHED_VALID`t"); $writeWire = $true }
        OPERATIONS { $fields = $wire[0].Split([char]9); $fields[3] = '3'; $wire[0] = $fields -join "`t"; $writeWire = $true }
        CALLBACKS { $fields = $wire[0].Split([char]9); $fields[4] = '0'; $wire[0] = $fields -join "`t"; $writeWire = $true }
        DELIVERIES { $fields = $wire[0].Split([char]9); $fields[5] = '0'; $wire[0] = $fields -join "`t"; $writeWire = $true }
        COMPOUND_DETAILS { $fields = $wire[159].Split([char]9); $fields[6] = 'SIGNATURE.RESOURCE_DIGEST_BYTES_LIMIT|SIGNATURE.CANONICAL_BYTES_LIMIT'; $wire[159] = $fields -join "`t"; $writeWire = $true }
        SUMMARY { $files['summary.txt'] = $utf8.GetBytes($utf8.GetString($files['summary.txt']).Replace('executed=191', 'executed=192')) }
        KEY_MANIFEST {
            $usage = [IO.File]::ReadAllLines((Join-Path $Bound.wireDirectory 'paired-key-usage.tsv')); $usage[0] = 'manifestSha256' + "`t" + ('0' * 64)
            $files['paired-key-usage.tsv'] = $utf8.GetBytes(($usage -join "`n") + "`n")
        }
        KEY_ORDER {
            $usage = [IO.File]::ReadAllLines((Join-Path $Bound.wireDirectory 'paired-key-usage.tsv')); $usage[1], $usage[2] = $usage[2], $usage[1]
            $files['paired-key-usage.tsv'] = $utf8.GetBytes(($usage -join "`n") + "`n")
        }
        MISSING_CAPTURE { $files.Remove('portable/DD001/resource.bin') }
        EXTRA_CAPTURE { $files.Add('portable/DD040/extra.bin', [byte[]]@(1)) }
        WRONG_KEY { $files['portable/DD005/public-key.x509'] = $files['portable/DD001/public-key.x509'] }
        ALGORITHM { $files['portable/DD005/document.xml'] = $utf8.GetBytes($utf8.GetString($files['portable/DD005/document.xml']).Replace('ecdsa-sha256', 'rsa-sha256')) }
        UNSAFE_XML { $files['portable/DD005/document.xml'] = $utf8.GetBytes('<!DOCTYPE Signature [<!ENTITY prohibited "synthetic">]>' + $utf8.GetString($files['portable/DD005/document.xml'])) }
        RESOURCE_BYTES { $files['portable/DD001/resource.bin'] = [byte[]]@(1) }
        EXACT_URI { $files['portable/DD001/reference-uri.txt'] = $utf8.GetBytes('urn:kxs:detached:payloa%64') }
        TRANSFORMS { $files['portable/DD001/document.xml'] = $utf8.GetBytes($utf8.GetString($files['portable/DD001/document.xml']).Replace('<kxsds:DigestMethod ', '<kxsds:Transforms></kxsds:Transforms><kxsds:DigestMethod ')) }
        INCLUSIVE_NAMESPACES { $files['portable/DD001/document.xml'] = $utf8.GetBytes($utf8.GetString($files['portable/DD001/document.xml']).Replace('</kxsds:CanonicalizationMethod>', '<e:InclusiveNamespaces xmlns:e="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList=""></e:InclusiveNamespaces></kxsds:CanonicalizationMethod>')) }
        DIGEST { $files['portable/DD001/document.xml'] = $utf8.GetBytes($utf8.GetString($files['portable/DD001/document.xml']).Replace('47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')) }
        default { throw 'Unknown detached wire mutation.' }
    }
    if ($writeWire) { $files['observations.tsv'] = $utf8.GetBytes(($wire -join "`n") + "`n") }
    return $files
}

function Assert-DetachedMutationFiles([string]$Directory, $Expected) {
    Require (Test-Path -LiteralPath $Directory -PathType Container) 'Preserved detached mutation wire is missing.'
    $ancestor = [IO.DirectoryInfo]::new([IO.Path]::GetFullPath($Directory))
    while ($null -ne $ancestor) { Require (!($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Detached mutation has a reparse ancestor.'; $ancestor = $ancestor.Parent }
    $entries = @(Get-ChildItem -LiteralPath $Directory -Recurse -Force)
    Require (@($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -eq 0) 'Detached mutation contains a redirected entry.'
    $files = @($entries | Where-Object { !$_.PSIsContainer })
    SameIds @($files | ForEach-Object { [IO.Path]::GetRelativePath($Directory, $_.FullName).Replace('\', '/') }) @($Expected.Keys) $false
    SameIds @($entries | Where-Object PSIsContainer | ForEach-Object { [IO.Path]::GetRelativePath($Directory, $_.FullName).Replace('\', '/') }) (@('portable') + @(1..40 | ForEach-Object { 'portable/DD{0:D3}' -f $_ })) $false
    foreach ($file in $files) {
        $name = [IO.Path]::GetRelativePath($Directory, $file.FullName).Replace('\', '/')
        $expectedHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$Expected[$name])).ToLowerInvariant()
        Require ($file.Length -eq $Expected[$name].Length -and (Hash $file.FullName) -ceq $expectedHash) 'Detached preserved mutation bytes differ from the exact declared control.'
    }
}

function Get-DetachedProtocolControlResults([string]$OutputRoot, [string]$ControlRoot, [string]$PairedFixtureAssessment, [bool]$PrepareWireCopies) {
    $specs = @($verificationRegistry.groups | Where-Object group -CEQ 'detached192')
    Require ($specs.Count -eq 1) 'Detached closed registry group is absent or duplicated.'
    $spec = $specs[0]
    $results = [Collections.Generic.List[object]]::new()
    function Check-DetachedControl([string]$Label, [string]$Id, [bool]$ExpectedAccepted, [string]$ExpectedReason, [scriptblock]$Action) {
        $reason = $null
        try { $null = & $Action } catch { $reason = $_.Exception.Message }
        Require (($null -eq $reason) -eq $ExpectedAccepted) ('Unexpected detached protocol classification: ' + $Label + '/' + $Id + ': ' + $reason)
        if (!$ExpectedAccepted) { Require ($reason.StartsWith($ExpectedReason, [StringComparison]::Ordinal)) ('Unexpected detached rejection reason: ' + $Label + '/' + $Id + ': ' + $reason) }
        $results.Add([pscustomobject][ordered]@{ label = $Label; id = $Id; expectedAccepted = $ExpectedAccepted; actualAccepted = ($null -eq $reason); diagnostic = $reason; productCaseCredit = 0; coverageCredit = 0 })
    }
    $reportCases = @('ACCEPT','MISSING_ID','DUPLICATE_ID','KEYSTORE_PROMOTED','ALL_PASSED','COMPLETED','ANDROID_PROMOTED','WIRE_HASH','BUDGET_OBSERVATION','CANCELLATION_OBSERVATION','OPERATIONS','CALLBACKS','DELIVERIES','RESOURCE_HASH','EXACT_URI')
    $wireCases = @(
        @{ name = 'MISSING_ROW'; reason = 'Detached exact192 actual wire rows required.' },
        @{ name = 'DUPLICATE_ROW'; reason = 'Detached actual ID/status/observation/operation/callback/delivery differs.' },
        @{ name = 'COLUMNS'; reason = 'Detached actual wire must have exactly seven columns.' },
        @{ name = 'KEYSTORE_PROMOTED'; reason = 'Detached actual ID/status/observation/operation/callback/delivery differs.' },
        @{ name = 'OPERATIONS'; reason = 'Detached actual ID/status/observation/operation/callback/delivery differs.' },
        @{ name = 'CALLBACKS'; reason = 'Detached actual ID/status/observation/operation/callback/delivery differs.' },
        @{ name = 'DELIVERIES'; reason = 'Detached actual ID/status/observation/operation/callback/delivery differs.' },
        @{ name = 'COMPOUND_DETAILS'; reason = 'Detached compound or Main/cancellation witness differs.' },
        @{ name = 'SUMMARY'; reason = 'Detached host summary differs.' },
        @{ name = 'KEY_MANIFEST'; reason = 'Detached actual key manifest use differs.' },
        @{ name = 'KEY_ORDER'; reason = 'Detached actual key-use order differs.' },
        @{ name = 'MISSING_CAPTURE'; reason = 'Missing, extra or duplicate IDs.' },
        @{ name = 'EXTRA_CAPTURE'; reason = 'Missing, extra or duplicate IDs.' },
        @{ name = 'WRONG_KEY'; reason = 'Detached captured public key differs from its declared recipe.' },
        @{ name = 'ALGORITHM'; reason = 'Detached captured algorithm or canonicalization parameters differ.' },
        @{ name = 'UNSAFE_XML'; reason = 'Detached captured signature XML is unsafe or malformed.' },
        @{ name = 'RESOURCE_BYTES'; reason = 'Detached captured opaque bytes differ from the predeclared body.' },
        @{ name = 'EXACT_URI'; reason = 'Detached captured exact lexical URI differs.' },
        @{ name = 'TRANSFORMS'; reason = 'Detached captured raw reference profile differs.' },
        @{ name = 'INCLUSIVE_NAMESPACES'; reason = 'Detached captured algorithm or canonicalization parameters differ.' },
        @{ name = 'DIGEST'; reason = 'Detached captured digest does not bind the opaque resource bytes.' }
    )
    foreach ($engine in @('INTELLIJ', 'JACOCO')) {
        $source = Join-Path $OutputRoot "reports/$engine/detached192.json"
        $original = [IO.File]::ReadAllText($source)
        $bound = $original | ConvertFrom-Json
        Validate-DetachedReport $spec $bound
        $sourceHashes = @($bound.files | ForEach-Object { @{ path = $_.path; sha256 = Hash $_.path } })
        foreach ($mutation in $reportCases) {
            $value = $original | ConvertFrom-Json
            switch ($mutation) {
                MISSING_ID { $value.cases = @($value.cases | Select-Object -SkipLast 1) }
                DUPLICATE_ID { $value.cases[1].id = $value.cases[0].id }
                KEYSTORE_PROMOTED { $value.cases[191].status = 'PASS' }
                ALL_PASSED { $value.allPassed = $true }
                COMPLETED { $value.completed = $true }
                ANDROID_PROMOTED { $value.android = 'PASS' }
                WIRE_HASH { $value.files[0].sha256 = '0' * 64 }
                BUDGET_OBSERVATION { $value.cases[159].observation = 'SIGNATURE.VALUE_LIMIT' }
                CANCELLATION_OBSERVATION { $value.cases[190].observation = 'CANCELLED_NO_RESULT' }
                OPERATIONS { $value.cases[0].operations++ }
                CALLBACKS { $value.cases[0].resolverCalls = 0 }
                DELIVERIES { $value.cases[0].deliveries = 0 }
                RESOURCE_HASH { $value.captures[0].resource.sha256 = '0' * 64 }
                EXACT_URI { $value.captures[0].referenceUri = 'urn:kxs:detached:payloa%64' }
            }
            Check-DetachedControl $engine ('INDEX_' + $mutation) ($mutation -ceq 'ACCEPT') 'Detached derived wire index differs from the original typed wire.' { Validate-DetachedReport $spec $value }
        }
        foreach ($mutation in $wireCases) {
            $directory = Join-Path $ControlRoot ($engine + '/' + $mutation.name)
            $expectedFiles = Get-DetachedMutationFiles $bound $mutation.name
            if ($PrepareWireCopies) {
                Require (!(Test-Path -LiteralPath $directory)) 'Preserve the existing detached mutation wire.'
                [void][IO.Directory]::CreateDirectory($directory)
                foreach ($name in $expectedFiles.Keys) {
                    $destination = Join-Path $directory $name
                    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $destination))
                    $stream = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                    try { $stream.Write([byte[]]$expectedFiles[$name]) } finally { $stream.Dispose() }
                }
            }
            Assert-DetachedMutationFiles $directory $expectedFiles
            Check-DetachedControl $engine ('WIRE_' + $mutation.name) $false $mutation.reason { Read-DetachedWire $spec $directory $PairedFixtureAssessment }
        }
        foreach ($file in $sourceHashes) { Require ((Hash $file.path) -ceq $file.sha256) 'Original detached artifacts changed during IO controls.' }
    }
    $left = Json (Join-Path $OutputRoot 'reports/INTELLIJ/detached192.json')
    $rightJson = [IO.File]::ReadAllText((Join-Path $OutputRoot 'reports/JACOCO/detached192.json'))
    foreach ($mutation in @('ACCEPT','RSA_BYTES','SEMANTIC_OUTPUT','KEY','USAGE','CASE_ORDER','RESOURCE','URI')) {
        $right = $rightJson | ConvertFrom-Json
        switch ($mutation) {
            RSA_BYTES { $right.captures[0].xml.sha256 = '0' * 64 }
            SEMANTIC_OUTPUT { $right.captures[4].semanticXmlSha256 = '0' * 64 }
            KEY { $right.captures[4].publicKey.sha256 = '0' * 64 }
            USAGE { $right.actualUsage.sha256 = '0' * 64 }
            CASE_ORDER { $right.captures[1].id = $right.captures[0].id }
            RESOURCE { $right.captures[0].resource.sha256 = '0' * 64 }
            URI { $right.captures[0].referenceUri = 'urn:kxs:detached:payloa%64' }
        }
        $reason = switch ($mutation) { RSA_BYTES { 'Detached deterministic RSA output differs.' }; USAGE { 'Detached paired fixture/key-use contract differs.' }; default { 'Detached paired recipe/key/opaque-resource/URI/semantic output differs.' } }
        Check-DetachedControl 'PAIRED_ENGINES' ('PARITY_' + $mutation) ($mutation -ceq 'ACCEPT') $reason { Compare-DetachedCaptureValues $left $right }
    }
    Require ($reportCases.Count -eq 15 -and $wireCases.Count -eq 21 -and $results.Count -eq 80) 'Exact80 detached protocol controls required.'
    return $results.ToArray()
}

function Assert-DetachedProtocolControls([string]$OutputRoot, [string]$RunTag = 'initial') {
    Require ($RunTag -cmatch '^[a-z0-9-]+$') 'Invalid detached protocol run tag.'
    $resultPath = Join-Path $OutputRoot "detached-protocol-controls-result-$RunTag.json"
    $record = Get-DetachedRecord $resultPath 1048576
    $value = Json $resultPath
    Require ($value.schema -ceq 'dev12-detached-wire-protocol-controls-v1' -and $value.completed -is [bool] -and $value.completed -and $value.allPassed -is [bool] -and $value.allPassed -and $value.count -eq 80 -and $value.cases.Count -eq 80 -and $value.nativeExecuted -is [bool] -and !$value.nativeExecuted -and $value.productCaseCredit -eq 0 -and $value.coverageClaims -eq 0 -and $value.privateKeyFilesCopied -eq 0 -and $value.sourceOfWireCopies -ceq 'ACTUAL_CURRENT_NATIVE_COLLECTOR_OUTPUTS') 'Detached protocol control scope/state differs.'
    $actual = @(Get-DetachedProtocolControlResults $OutputRoot (Join-Path $OutputRoot "detached-protocol-controls-$RunTag") $collectionInputs.pairedFixture.assessment.path $false)
    Require ((ConvertTo-Json -InputObject @($value.cases) -Depth 20 -Compress) -ceq (ConvertTo-Json -InputObject @($actual) -Depth 20 -Compress)) 'Detached preserved protocol controls differ from readonly replay.'
    return @{ count = 80; passed = $true; result = $record; nativeExecuted = $false; wireMutationsReappliedReadOnly = $true }
}
