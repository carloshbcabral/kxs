# This reader checks the actual bounded host wire. It does not rerun product code
# or replace the independent XMLDSig oracle and native coverage report gates.
function Get-EnvelopingExpectedRows {
    $rows = [Collections.Generic.List[object]]::new()
    foreach ($number in 1..60) {
        $observation = if ($number -le 20) { 'ORIGINAL_VALID' } elseif ($number -le 40) { 'PAYLOAD_DIGEST_INVALID' } else { 'SIGNED_INFO_SIGNATURE_INVALID' }
        $rows.Add([pscustomobject]@{ id = ('EE{0:D3}' -f $number); status = 'PASS'; observation = $observation })
    }
    $tail = @(
        'REFERENCE.INVALID_ID', 'REFERENCE.INVALID_ID', 'REFERENCE.INVALID_ID', 'REFERENCE.INVALID_ID', 'REFERENCE.INVALID_ID',
        'REFERENCE.UNRESOLVED_REFERENCE', 'REFERENCE.UNRESOLVED_REFERENCE', 'REFERENCE.DUPLICATE_ID', 'REFERENCE.DUPLICATE_ID', 'REFERENCE.DUPLICATE_ID',
        'XML.MALFORMED_XML', 'XML.DTD_FORBIDDEN', 'XML.UNSUPPORTED_XML_VERSION', 'SIGNATURE.SIGNATURE_SELECTION',
        'XML.INPUT_LIMIT', 'XML.OUTPUT_LIMIT', 'XML.DEPTH_LIMIT', 'XML.NODE_LIMIT', 'SIGNATURE.REFERENCE_COUNT_LIMIT',
        'SIGNATURE.TRANSFORM_COUNT_LIMIT', 'SIGNATURE.VALUE_LIMIT', 'SIGNATURE.VALUE_LIMIT', 'SIGNATURE.REFERENCE_BYTES_LIMIT', 'SIGNATURE.CANONICAL_BYTES_LIMIT',
        'SIGNATURE.SIGNATURE_PROCESSING_FAILURE', 'SIGNATURE.KEY_TYPE', 'CANCELLED_NO_RESULT', 'KEY_ACCESS_SAME_CANCELLATION_NO_XML',
        'SHARED_FACADES_FRESH_OPERATION', 'SHARED_FACADES_FRESH_OPERATION', 'SHARED_FACADES_FRESH_OPERATION', 'NEX_ANDROID_KEYSTORE'
    )
    for ($index = 0; $index -lt $tail.Count; $index++) {
        $rows.Add([pscustomobject]@{ id = ('EE{0:D3}' -f (61 + $index)); status = if ($index -eq 31) { 'NOT_EXECUTED' } else { 'PASS' }; observation = $tail[$index] })
    }
    return $rows.ToArray()
}

function Get-EnvelopingRecord([string]$Path, [long]$MaximumBytes = 1048576) {
    $file = Get-Item -LiteralPath $Path
    Require (!$file.PSIsContainer -and !($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $file.Length -gt 0 -and $file.Length -le $MaximumBytes) 'Enveloping actual file is missing, redirected, empty or exceeds its bound.'
    return [pscustomobject][ordered]@{ path = $file.FullName; bytes = $file.Length; sha256 = Hash $file.FullName }
}

function Read-EnvelopingWire($Spec, [string]$Directory, [string]$FixtureAssessment) {
    Require ($Spec.group -ceq 'enveloping92' -and $Spec.matrix -ceq 'enveloping-public92-v1' -and $Spec.callerRuntimeProfile -ceq 'enveloping') 'Enveloping closed group/profile differs.'
    $expected = @(Get-EnvelopingExpectedRows)
    SameIds @($Spec.populations[0].ids) @($expected.id) $true
    SameIds @($Spec.expectedNotExecuted) @('EE092') $true
    $root = [IO.Path]::GetFullPath($Directory)
    Require (Test-Path -LiteralPath $root -PathType Container) 'Enveloping actual wire directory is missing.'
    $ancestor = [IO.DirectoryInfo]::new($root)
    while ($null -ne $ancestor) { Require (!($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Enveloping wire has a reparse ancestor.'; $ancestor = $ancestor.Parent }
    $entries = @(Get-ChildItem -LiteralPath $root -Recurse -Force)
    Require (@($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -eq 0) 'Enveloping wire contains a redirected entry.'
    $files = @($entries | Where-Object { !$_.PSIsContainer })
    $expectedNames = @('observations.tsv', 'summary.txt', 'paired-key-usage.tsv') + @(foreach ($number in 1..20) { $id = 'EE{0:D3}' -f $number; "$id/document.xml"; "$id/public-key.x509" })
    SameIds @($files | ForEach-Object { [IO.Path]::GetRelativePath($root, $_.FullName).Replace('\', '/') }) $expectedNames $false
    SameIds @($entries | Where-Object PSIsContainer | ForEach-Object { [IO.Path]::GetRelativePath($root, $_.FullName).Replace('\', '/') }) @(1..20 | ForEach-Object { 'EE{0:D3}' -f $_ }) $false
    Require (($files | Measure-Object -Property Length -Sum).Sum -le 2097152) 'Enveloping actual wire exceeds the aggregate bound.'
    $records = @(foreach ($file in @($files | Sort-Object FullName -CaseSensitive)) {
        $maximum = if ($file.Name -ceq 'public-key.x509') { 4096 } elseif ($file.Name -ceq 'summary.txt') { 512 } elseif ($file.Extension -ceq '.tsv') { 32768 } else { 1048576 }
        $record = Get-EnvelopingRecord $file.FullName $maximum
        $record | Add-Member -NotePropertyName relativePath -NotePropertyValue ([IO.Path]::GetRelativePath($root, $file.FullName).Replace('\', '/'))
        $record
    })
    $summary = [IO.File]::ReadAllLines((Join-Path $root 'summary.txt'))
    Require (($summary -join "`n") -ceq "scope=HOST`ncompleted=true`nrows=92`nexecuted=91`nnotExecuted=1`noriginalCaptures=20") 'Enveloping host summary differs.'
    $wire = [IO.File]::ReadAllLines((Join-Path $root 'observations.tsv'))
    Require ($wire.Count -eq 92) 'Enveloping exact92 actual wire rows required.'
    $order = @(foreach ($number in 1..20) { $number; $number + 20; $number + 40 }) + @(61..92)
    for ($index = 0; $index -lt 92; $index++) {
        $row = $expected[$order[$index] - 1]
        Require ($wire[$index] -ceq ($row.id + "`t" + $row.observation)) 'Enveloping actual ID/typed observation differs.'
    }
    $fixture = Json $FixtureAssessment
    Require ($fixture.passed -is [bool] -and $fixture.passed -and $fixture.nativeExit -eq 0 -and $fixture.keyPairs -eq 7 -and $fixture.keyFiles -eq 14 -and $fixture.syntheticPrivateMaterialOnly -is [bool] -and $fixture.syntheticPrivateMaterialOnly) 'Enveloping common synthetic-key assessment differs.'
    $manifest = Get-EnvelopingRecord $fixture.manifest.path 32768
    Require ($manifest.sha256 -ceq $fixture.manifest.sha256 -and $manifest.bytes -eq $fixture.manifest.bytes) 'Enveloping fixture manifest changed.'
    $usagePath = Join-Path $root 'paired-key-usage.tsv'
    $usage = [IO.File]::ReadAllLines($usagePath)
    $keyOrder = @('EC_256_01', 'EC_384_01', 'EC_521_01', 'RSA_2048_01', 'EC_256_02', 'RSA_2048_02', 'EC_256_03')
    SameIds @($fixture.expectedUseOrder) $keyOrder $true
    SameIds @($fixture.keys.id) $keyOrder $true
    Require ($usage.Count -eq 8 -and $usage[0] -ceq ('manifestSha256' + "`t" + $manifest.sha256)) 'Enveloping actual key manifest use differs.'
    for ($index = 0; $index -lt 7; $index++) { Require ($usage[$index + 1] -ceq ('key' + "`t" + $keyOrder[$index])) 'Enveloping actual key-use order differs.' }
    $captures = @(foreach ($number in 1..20) {
        $id = 'EE{0:D3}' -f $number
        $recipe = [int][Math]::Floor(($number - 1) / 2)
        $bits = if ($recipe -eq 0) { 0 } else { @(256, 384, 521)[[int][Math]::Floor(($recipe - 1) / 3)] }
        $keyId = if ($bits -eq 0) { 'RSA_2048_01' } else { 'EC_' + $bits + '_01' }
        $method = if ($recipe -eq 0) { 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' } else { @('http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256', 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384', 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512')[($recipe - 1) % 3] }
        $xml = Get-EnvelopingRecord (Join-Path $root "$id/document.xml")
        $key = Get-EnvelopingRecord (Join-Path $root "$id/public-key.x509") 4096
        $selected = @($fixture.keys | Where-Object id -CEQ $keyId)
        Require ($selected.Count -eq 1 -and $selected[0].publicKey.sha256 -ceq $key.sha256 -and $selected[0].publicKey.bytes -eq $key.bytes) 'Enveloping captured public key differs from its declared recipe.'
        $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null; $settings.MaxCharactersInDocument = 1048576
        try {
            $reader = [Xml.XmlReader]::Create($xml.path, $settings)
            try { $document = [Xml.XmlDocument]::new(); $document.PreserveWhitespace = $true; $document.XmlResolver = $null; $document.Load($reader) } finally { $reader.Dispose() }
        } catch { throw 'Enveloping captured XML is unsafe or malformed.' }
        $ns = [Xml.XmlNamespaceManager]::new($document.NameTable); $ns.AddNamespace('ds', 'http://www.w3.org/2000/09/xmldsig#')
        $signature = $document.DocumentElement
        Require ($signature.LocalName -ceq 'Signature' -and $signature.NamespaceURI -ceq 'http://www.w3.org/2000/09/xmldsig#' -and $document.SelectNodes('//ds:Signature', $ns).Count -eq 1 -and $signature.SelectNodes('ds:Object', $ns).Count -eq 1 -and $signature.SelectSingleNode('ds:Object', $ns).GetAttribute('Id') -ceq 'enveloping-object') 'Enveloping captured Signature/Object structure differs.'
        $signedInfo = $signature.SelectSingleNode('ds:SignedInfo', $ns)
        Require ($null -ne $signedInfo -and $signedInfo.SelectSingleNode('ds:SignatureMethod', $ns).GetAttribute('Algorithm') -ceq $method -and $signedInfo.SelectSingleNode('ds:CanonicalizationMethod', $ns).GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/10/xml-exc-c14n#') 'Enveloping captured algorithm differs from its declared recipe.'
        $references = $signedInfo.SelectNodes('ds:Reference', $ns)
        Require ($references.Count -eq 1 -and $references[0].GetAttribute('URI') -ceq '#enveloping-object' -and $references[0].SelectNodes('ds:Transforms/ds:Transform', $ns).Count -eq 1 -and $references[0].SelectSingleNode('ds:Transforms/ds:Transform', $ns).GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/10/xml-exc-c14n#' -and $references[0].SelectSingleNode('ds:DigestMethod', $ns).GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/04/xmlenc#sha256') 'Enveloping captured reference profile differs.'
        $signatureValues = $signature.SelectNodes('ds:SignatureValue', $ns)
        Require ($signatureValues.Count -eq 1) 'Enveloping captured signature value count differs.'
        $raw = [Convert]::FromBase64String($signatureValues[0].InnerText)
        $width = if ($bits -eq 0) { 256 } else { 2 * [int][Math]::Ceiling($bits / 8.0) }
        Require ($raw.Length -eq $width) 'Enveloping captured signature width differs.'
        $rawHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant()
        $signatureValues[0].InnerText = ''
        $semanticHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($document.OuterXml))).ToLowerInvariant()
        [pscustomobject][ordered]@{ id = $id; xml = $xml; publicKey = $key; keyId = $keyId; signatureMethod = $method; rawSignatureBytes = $raw.Length; rawSignatureSha256 = $rawHash; semanticXmlSha256 = $semanticHash }
    })
    return [pscustomobject][ordered]@{
        schema = 'dev11-enveloping-validated-wire-index-v1'; matrix = $Spec.matrix; completed = $false; allPassed = $false
        hostWorkloadCompleted = $true; executableGroupPassed = $true; count = 92; passed = 91; notExecuted = 1
        android = 'NOT_ASSESSED_BY_HOST'; trust = 'NOT_ASSESSED'; independentInterop = 'SEPARATE_GATE'; coverageCounters = 'SEPARATE_NATIVE_REPORTS'; releaseQualified = $false
        wireDirectory = $root; files = $records; cases = $expected; captures = $captures; fixtureManifest = $manifest; actualUsage = (Get-EnvelopingRecord $usagePath 32768)
    }
}

function Validate-EnvelopingReport($Spec, $Value) {
    $actual = Read-EnvelopingWire $Spec $Value.wireDirectory $collectionInputs.pairedFixture.assessment.path
    SameIds @($Value.PSObject.Properties.Name) (@($actual.PSObject.Properties.Name) + @('process', 'status')) $false
    foreach ($property in $actual.PSObject.Properties) {
        $actualJson = ConvertTo-Json -InputObject $property.Value -Depth 20 -Compress
        $boundJson = ConvertTo-Json -InputObject $Value.($property.Name) -Depth 20 -Compress
        Require ($actualJson -ceq $boundJson) 'Enveloping derived wire index differs from the original typed wire.'
    }
    Require ($Value.status -ceq 'DERIVED_INDEX_REQUIRES_ACTUAL_WIRE_VALIDATION') 'Enveloping wire-index scope differs.'
    $processRecord = Get-EnvelopingRecord $Value.process.path 2097152
    Require ($processRecord.sha256 -ceq $Value.process.sha256 -and $processRecord.bytes -eq $Value.process.bytes) 'Enveloping actual native process record changed.'
    $process = Json $processRecord.path
    Require ($process.nativeExit -eq 0 -and $process.exited -is [bool] -and $process.exited -and $process.timedOut -is [bool] -and !$process.timedOut -and $process.warnings.Count -eq 0 -and $process.stdout -is [string] -and $process.stdout.Length -eq 0) 'Enveloping native outcome/stdout differs.'
}

function Write-EnvelopingWireIndex($Spec, $Native, [string]$Directory, [string]$Report) {
    Require ($Native.nativeExit -eq 0 -and $Native.stdout.Length -eq 0) 'Enveloping native outcome/stdout differs.'
    $value = Read-EnvelopingWire $Spec (Join-Path $Directory 'observations') $collectionInputs.pairedFixture.assessment.path
    $value | Add-Member -NotePropertyName process -NotePropertyValue (Get-EnvelopingRecord (Join-Path $Directory 'java/result.json') 2097152)
    $value | Add-Member -NotePropertyName status -NotePropertyValue 'DERIVED_INDEX_REQUIRES_ACTUAL_WIRE_VALIDATION'
    Validate-EnvelopingReport $Spec $value
    Write-CollectionJson $Report $value
}

function Compare-EnvelopingCaptureValues($Left, $Right) {
    Require ($Left.fixtureManifest.sha256 -ceq $Right.fixtureManifest.sha256 -and $Left.actualUsage.sha256 -ceq $Right.actualUsage.sha256 -and $Left.captures.Count -eq 20 -and $Right.captures.Count -eq 20) 'Enveloping paired fixture/key-use contract differs.'
    $different = 0
    for ($index = 0; $index -lt 20; $index++) {
        $a = $Left.captures[$index]; $b = $Right.captures[$index]
        Require ($a.id -ceq $b.id -and $a.keyId -ceq $b.keyId -and $a.publicKey.sha256 -ceq $b.publicKey.sha256 -and $a.signatureMethod -ceq $b.signatureMethod -and $a.rawSignatureBytes -eq $b.rawSignatureBytes -and $a.semanticXmlSha256 -ceq $b.semanticXmlSha256) 'Enveloping paired recipe/key/semantic output differs.'
        if ($index -lt 2) { Require ($a.xml.sha256 -ceq $b.xml.sha256 -and $a.rawSignatureSha256 -ceq $b.rawSignatureSha256) 'Enveloping deterministic RSA output differs.' }
        elseif ($a.rawSignatureSha256 -cne $b.rawSignatureSha256) { $different++ }
    }
    return [ordered]@{ actualCommonManifestSha256 = $Left.fixtureManifest.sha256; actualKeyUseSha256 = $Left.actualUsage.sha256; commonCapturedPublicKeys = 20; deterministicRsaOutputsEqual = 2; ecdsaOutputPairs = 18; observedDifferentEcdsaSignatures = $different; semanticOutputsEqual = 20; ecdsaOutputsNotForcedDeterministic = $true; independentInterop = 'SEPARATE_GATE'; remainingStochasticCoverageDifferenceAttributedSolelyToEngine = $false }
}

function Compare-EnvelopingEngineCaptures([string]$OutputRoot) {
    $specs = @($verificationRegistry.groups | Where-Object group -CEQ 'enveloping92')
    Require ($specs.Count -eq 1) 'Enveloping closed registry group is absent or duplicated.'
    $values = @(foreach ($engine in @('INTELLIJ', 'JACOCO')) { $value = Json (Join-Path $OutputRoot "reports/$engine/enveloping92.json"); Validate-EnvelopingReport $specs[0] $value; $value })
    return Compare-EnvelopingCaptureValues $values[0] $values[1]
}
