# Both collection and parent admission execute the same IO controls. The parent
# path reads preserved mutations and never recreates data or launches a process.
function Get-EnvelopingMutationFiles($Bound, [string]$Mutation) {
    $files = [ordered]@{}
    foreach ($file in $Bound.files) { $files.Add($file.relativePath, [IO.File]::ReadAllBytes($file.path)) }
    $utf8 = [Text.UTF8Encoding]::new($false)
    $wire = [IO.File]::ReadAllLines((Join-Path $Bound.wireDirectory 'observations.tsv'))
    $writeWire = $false
    switch ($Mutation) {
        MISSING_ROW { $wire = @($wire | Select-Object -SkipLast 1); $writeWire = $true }
        DUPLICATE_ROW { $wire[1] = $wire[0]; $writeWire = $true }
        BUDGET { $wire[75] = "EE076`tXML.INPUT_LIMIT"; $writeWire = $true }
        CANCELLATION { $wire[87] = "EE088`tCANCELLED_NO_RESULT"; $writeWire = $true }
        KEYSTORE_PROMOTED { $wire[91] = "EE092`tORIGINAL_VALID"; $writeWire = $true }
        SUMMARY { $files['summary.txt'] = $utf8.GetBytes($utf8.GetString($files['summary.txt']).Replace('executed=91', 'executed=92')) }
        KEY_MANIFEST {
            $usage = [IO.File]::ReadAllLines((Join-Path $Bound.wireDirectory 'paired-key-usage.tsv')); $usage[0] = 'manifestSha256' + "`t" + ('0' * 64)
            $files['paired-key-usage.tsv'] = $utf8.GetBytes(($usage -join [Environment]::NewLine) + [Environment]::NewLine)
        }
        KEY_ORDER {
            $usage = [IO.File]::ReadAllLines((Join-Path $Bound.wireDirectory 'paired-key-usage.tsv')); $usage[1], $usage[2] = $usage[2], $usage[1]
            $files['paired-key-usage.tsv'] = $utf8.GetBytes(($usage -join [Environment]::NewLine) + [Environment]::NewLine)
        }
        MISSING_CAPTURE { $files.Remove('EE020/public-key.x509') }
        EXTRA_CAPTURE { $files.Add('EE020/extra.xml', $files['EE020/document.xml']) }
        WRONG_KEY { $files['EE003/public-key.x509'] = $files['EE001/public-key.x509'] }
        ALGORITHM { $files['EE003/document.xml'] = $utf8.GetBytes($utf8.GetString($files['EE003/document.xml']).Replace('ecdsa-sha256', 'rsa-sha256')) }
        UNSAFE_XML { $files['EE003/document.xml'] = $utf8.GetBytes('<!DOCTYPE Signature [<!ENTITY prohibited "synthetic">]>' + $utf8.GetString($files['EE003/document.xml'])) }
        default { throw 'Unknown enveloping wire mutation.' }
    }
    if ($writeWire) { $files['observations.tsv'] = $utf8.GetBytes(($wire -join [Environment]::NewLine) + [Environment]::NewLine) }
    return $files
}

function Assert-EnvelopingMutationFiles([string]$Directory, $Expected) {
    Require (Test-Path -LiteralPath $Directory -PathType Container) 'Preserved enveloping mutation wire is missing.'
    $entries = @(Get-ChildItem -LiteralPath $Directory -Recurse -Force)
    Require (@($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -eq 0) 'Enveloping mutation contains a redirected entry.'
    $files = @($entries | Where-Object { !$_.PSIsContainer })
    SameIds @($files | ForEach-Object { [IO.Path]::GetRelativePath($Directory, $_.FullName).Replace('\', '/') }) @($Expected.Keys) $false
    SameIds @($entries | Where-Object PSIsContainer | ForEach-Object { [IO.Path]::GetRelativePath($Directory, $_.FullName).Replace('\', '/') }) @(1..20 | ForEach-Object { 'EE{0:D3}' -f $_ }) $false
    foreach ($file in $files) {
        $name = [IO.Path]::GetRelativePath($Directory, $file.FullName).Replace('\', '/')
        $expectedHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$Expected[$name])).ToLowerInvariant()
        Require ($file.Length -eq $Expected[$name].Length -and (Hash $file.FullName) -ceq $expectedHash) 'Enveloping preserved mutation bytes differ from the exact declared control.'
    }
}

function Get-EnvelopingProtocolControlResults([string]$OutputRoot, [string]$ControlRoot, [string]$PairedFixtureAssessment, [bool]$PrepareWireCopies) {
$specs = @($verificationRegistry.groups | Where-Object group -CEQ 'enveloping92')
Require ($specs.Count -eq 1) 'Enveloping closed registry group is absent or duplicated.'
$spec = $specs[0]
$results = [Collections.Generic.List[object]]::new()
function Check-EnvelopingControl([string]$Label, [string]$Id, [bool]$ExpectedAccepted, [string]$ExpectedReason, [scriptblock]$Action) {
    $reason = $null
    try { $null = & $Action } catch { $reason = $_.Exception.Message }
    Require (($null -eq $reason) -eq $ExpectedAccepted) ('Unexpected enveloping protocol classification: ' + $Label + '/' + $Id + ': ' + $reason)
    if (!$ExpectedAccepted) { Require ($reason.StartsWith($ExpectedReason, [StringComparison]::Ordinal)) ('Unexpected enveloping rejection reason: ' + $Label + '/' + $Id + ': ' + $reason) }
    $results.Add([pscustomobject][ordered]@{ label = $Label; id = $Id; expectedAccepted = $ExpectedAccepted; actualAccepted = ($null -eq $reason); diagnostic = $reason; productCaseCredit = 0; coverageCredit = 0 })
}
$reportCases = @('ACCEPT', 'MISSING_ID', 'DUPLICATE_ID', 'KEYSTORE_PROMOTED', 'ALL_PASSED', 'COMPLETED', 'ANDROID_PROMOTED', 'WIRE_HASH', 'BUDGET_OBSERVATION', 'CANCELLATION_OBSERVATION')
$wireCases = @(
    @{ name = 'MISSING_ROW'; reason = 'Enveloping exact92 actual wire rows required.' },
    @{ name = 'DUPLICATE_ROW'; reason = 'Enveloping actual ID/typed observation differs.' },
    @{ name = 'BUDGET'; reason = 'Enveloping actual ID/typed observation differs.' },
    @{ name = 'CANCELLATION'; reason = 'Enveloping actual ID/typed observation differs.' },
    @{ name = 'KEYSTORE_PROMOTED'; reason = 'Enveloping actual ID/typed observation differs.' },
    @{ name = 'SUMMARY'; reason = 'Enveloping host summary differs.' },
    @{ name = 'KEY_MANIFEST'; reason = 'Enveloping actual key manifest use differs.' },
    @{ name = 'KEY_ORDER'; reason = 'Enveloping actual key-use order differs.' },
    @{ name = 'MISSING_CAPTURE'; reason = 'Missing, extra or duplicate IDs.' },
    @{ name = 'EXTRA_CAPTURE'; reason = 'Missing, extra or duplicate IDs.' },
    @{ name = 'WRONG_KEY'; reason = 'Enveloping captured public key differs from its declared recipe.' },
    @{ name = 'ALGORITHM'; reason = 'Enveloping captured algorithm differs from its declared recipe.' },
    @{ name = 'UNSAFE_XML'; reason = 'Enveloping captured XML is unsafe or malformed.' }
)
foreach ($engine in @('INTELLIJ', 'JACOCO')) {
    $source = Join-Path $OutputRoot "reports/$engine/enveloping92.json"
    $original = [IO.File]::ReadAllText($source)
    $bound = $original | ConvertFrom-Json
    Validate-EnvelopingReport $spec $bound
    $sourceHashes = @($bound.files | ForEach-Object { @{ path = $_.path; sha256 = Hash $_.path } })
    foreach ($mutation in $reportCases) {
        $value = $original | ConvertFrom-Json
        switch ($mutation) {
            MISSING_ID { $value.cases = @($value.cases | Select-Object -SkipLast 1) }
            DUPLICATE_ID { $value.cases[1].id = $value.cases[0].id }
            KEYSTORE_PROMOTED { $value.cases[91].status = 'PASS' }
            ALL_PASSED { $value.allPassed = $true }
            COMPLETED { $value.completed = $true }
            ANDROID_PROMOTED { $value.android = 'PASS' }
            WIRE_HASH { $value.files[0].sha256 = '0' * 64 }
            BUDGET_OBSERVATION { $value.cases[75].observation = 'XML.INPUT_LIMIT' }
            CANCELLATION_OBSERVATION { $value.cases[87].observation = 'CANCELLED_NO_RESULT' }
        }
        Check-EnvelopingControl $engine ('INDEX_' + $mutation) ($mutation -ceq 'ACCEPT') 'Enveloping derived wire index differs from the original typed wire.' { Validate-EnvelopingReport $spec $value }
    }
    foreach ($mutation in $wireCases) {
        $directory = Join-Path $controlRoot ($engine + '/' + $mutation.name)
        $expectedFiles = Get-EnvelopingMutationFiles $bound $mutation.name
        if ($PrepareWireCopies) {
            Require (!(Test-Path -LiteralPath $directory)) 'Preserve the existing enveloping mutation wire.'
            [void][IO.Directory]::CreateDirectory($directory)
            foreach ($name in $expectedFiles.Keys) {
                $destination = Join-Path $directory $name
                [void][IO.Directory]::CreateDirectory((Split-Path -Parent $destination))
                $stream = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try { $stream.Write([byte[]]$expectedFiles[$name]) } finally { $stream.Dispose() }
            }
        }
        Assert-EnvelopingMutationFiles $directory $expectedFiles
        Check-EnvelopingControl $engine ('WIRE_' + $mutation.name) $false $mutation.reason { Read-EnvelopingWire $spec $directory $PairedFixtureAssessment }
    }
    foreach ($file in $sourceHashes) { Require ((Hash $file.path) -ceq $file.sha256) 'Original enveloping artifacts changed during IO controls.' }
}
$left = Json (Join-Path $OutputRoot 'reports/INTELLIJ/enveloping92.json')
$rightJson = [IO.File]::ReadAllText((Join-Path $OutputRoot 'reports/JACOCO/enveloping92.json'))
foreach ($mutation in @('ACCEPT', 'RSA_BYTES', 'SEMANTIC_OUTPUT', 'KEY', 'USAGE', 'CASE_ORDER')) {
    $right = $rightJson | ConvertFrom-Json
    switch ($mutation) {
        RSA_BYTES { $right.captures[0].xml.sha256 = '0' * 64 }
        SEMANTIC_OUTPUT { $right.captures[2].semanticXmlSha256 = '0' * 64 }
        KEY { $right.captures[2].publicKey.sha256 = '0' * 64 }
        USAGE { $right.actualUsage.sha256 = '0' * 64 }
        CASE_ORDER { $right.captures[1].id = $right.captures[0].id }
    }
    $reason = switch ($mutation) { RSA_BYTES { 'Enveloping deterministic RSA output differs.' }; USAGE { 'Enveloping paired fixture/key-use contract differs.' }; default { 'Enveloping paired recipe/key/semantic output differs.' } }
    Check-EnvelopingControl 'PAIRED_ENGINES' ('PARITY_' + $mutation) ($mutation -ceq 'ACCEPT') $reason { Compare-EnvelopingCaptureValues $left $right }
}
Require ($results.Count -eq 52) 'Exact52 enveloping protocol controls required.'
return $results.ToArray()
}
function Assert-EnvelopingProtocolControls([string]$OutputRoot, [string]$RunTag = 'initial') {
    Require ($RunTag -cmatch '^[a-z0-9-]+$') 'Invalid enveloping protocol run tag.'
    $resultPath = Join-Path $OutputRoot "enveloping-protocol-controls-result-$RunTag.json"
    $record = Get-EnvelopingRecord $resultPath 1048576
    $value = Json $resultPath
    Require ($value.schema -ceq 'dev11-enveloping-wire-protocol-controls-v1' -and $value.completed -is [bool] -and $value.completed -and $value.allPassed -is [bool] -and $value.allPassed -and $value.count -eq 52 -and $value.cases.Count -eq 52 -and $value.nativeExecuted -is [bool] -and !$value.nativeExecuted -and $value.productCaseCredit -eq 0 -and $value.coverageClaims -eq 0 -and $value.privateKeyFilesCopied -eq 0 -and $value.sourceOfWireCopies -ceq 'ACTUAL_CURRENT_NATIVE_COLLECTOR_OUTPUTS') 'Enveloping protocol control scope/state differs.'
    $actual = @(Get-EnvelopingProtocolControlResults $OutputRoot (Join-Path $OutputRoot "enveloping-protocol-controls-$RunTag") $collectionInputs.pairedFixture.assessment.path $false)
    Require ((ConvertTo-Json -InputObject @($value.cases) -Depth 20 -Compress) -ceq (ConvertTo-Json -InputObject @($actual) -Depth 20 -Compress)) 'Enveloping preserved protocol controls differ from readonly replay.'
    return @{ count = 52; passed = $true; result = $record; nativeExecuted = $false; wireMutationsReappliedReadOnly = $true }
}
