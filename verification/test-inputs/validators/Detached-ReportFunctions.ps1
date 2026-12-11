# Identical host/Android accounting guard; constructors are never signature operations.
function Assert-DetachedAtomicAccounting($Matrix) {
    $changed = @('DD142','DD148','DD149','DD151','DD152','DD168','DD170','DD172')
    $expected = @{signatureOperationsHost=290;signatureOperationsAndroid=292;explicitConstructorChecks=3;constructorChecksExcludedFromSignatureOperations=$true;implicitConfigurationConstructionNotCounted=$true;hostResolverCalls=125;hostDeliveries=118;androidResolverCalls=126;androidDeliveries=119;addedSignatureOperations=13;addedVerificationOperations=12;addedCreationOperations=1}
    $matrixKeys=if($Matrix -is [Collections.IDictionary]){@($Matrix.psbase.Keys)}else{@($Matrix.PSObject.Properties.Name)}
    if(@('operationAccounting','sharedRows','compoundRows')|Where-Object {$_ -cnotin $matrixKeys}){throw 'DETACHED_ATOMIC_ACCOUNTING'}
    $account = $Matrix.operationAccounting
    $keys = if($account -is [Collections.IDictionary]){@($account.psbase.Keys)}else{@($account.PSObject.Properties.Name)}
    if($keys.Count -ne $expected.Count -or @($keys | Where-Object {$_ -cnotin $expected.Keys}).Count -ne 0){throw 'DETACHED_ATOMIC_ACCOUNTING'}
    foreach($key in $expected.Keys){
        $actual=$account.($key)
        if($expected[$key] -is [bool]){if($actual -isnot [bool] -or $actual -ne $expected[$key]){throw 'DETACHED_ATOMIC_ACCOUNTING'}}
        elseif(($actual -isnot [int] -and $actual -isnot [long]) -or $actual -ne $expected[$key]){throw 'DETACHED_ATOMIC_ACCOUNTING'}
    }
    $rows=@($Matrix.sharedRows)
    if($rows.Count -ne 192){throw 'DETACHED_ATOMIC_ACCOUNTING'}
    foreach($row in $rows){
        $rowKeys=if($row -is [Collections.IDictionary]){@($row.psbase.Keys)}else{@($row.PSObject.Properties.Name)}
        if(@('id','operations','resolverCalls','deliveries','explicitConstructorChecks')|Where-Object {$_ -cnotin $rowKeys}){throw 'DETACHED_ATOMIC_ACCOUNTING'}
        $constructors=$row.explicitConstructorChecks
        if(($constructors -isnot [int] -and $constructors -isnot [long]) -or $constructors -ne $(if($row.id -ceq 'DD170'){3}else{0})){throw 'DETACHED_ATOMIC_ACCOUNTING'}
        if($row.id -cnotin $changed){if('atomicProbes' -cin $rowKeys -or 'expectedDetails' -cin $rowKeys){throw 'DETACHED_ATOMIC_ACCOUNTING'};continue}
        if('atomicProbes' -cnotin $rowKeys -or 'expectedDetails' -cnotin $rowKeys){throw 'DETACHED_ATOMIC_ACCOUNTING'}
        $probes=@($row.atomicProbes);$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach($probe in $probes){
            $probeKeys=if($probe -is [Collections.IDictionary]){@($probe.psbase.Keys)}else{@($probe.PSObject.Properties.Name)}
            if($probeKeys.Count -ne 5 -or @($probeKeys|Where-Object {$_ -cnotin @('id','kind','expected','resolverCalls','deliveries')}).Count -ne 0){throw 'DETACHED_ATOMIC_ACCOUNTING'}
            if($probe.id -isnot [string] -or !$seen.Add($probe.id) -or $probe.kind -cnotin @('CREATE','VERIFY','CONSTRUCTOR') -or $probe.expected -isnot [string]){throw 'DETACHED_ATOMIC_ACCOUNTING'}
            foreach($name in @('resolverCalls','deliveries')){if(($probe.($name) -isnot [int] -and $probe.($name) -isnot [long]) -or $probe.($name) -lt 0){throw 'DETACHED_ATOMIC_ACCOUNTING'}}
            if($probe.kind -ceq 'CONSTRUCTOR' -and ($probe.expected -cne 'IllegalArgumentException' -or $probe.resolverCalls -ne 0 -or $probe.deliveries -ne 0)){throw 'DETACHED_ATOMIC_ACCOUNTING'}
        }
        if(@($probes|Where-Object kind -CNE 'CONSTRUCTOR').Count -ne $row.operations -or @($probes|Where-Object kind -CEQ 'CONSTRUCTOR').Count -ne $constructors -or ($probes.resolverCalls|Measure-Object -Sum).Sum -ne $row.resolverCalls -or ($probes.deliveries|Measure-Object -Sum).Sum -ne $row.deliveries){throw 'DETACHED_ATOMIC_ACCOUNTING'}
        $details=@($probes|ForEach-Object {$_.id+'='+$_.expected})
        $compound=@($probes|ForEach-Object {$_.kind+' '+$_.id+' => '+$_.expected+'; resolverCalls='+$_.resolverCalls+'; deliveries='+$_.deliveries})
        if(($details -join '|') -cne (@($row.expectedDetails) -join '|') -or ($compound -join '|') -cne (@($Matrix.compoundRows.($row.id)) -join '|')){throw 'DETACHED_ATOMIC_ACCOUNTING'}
    }
    if(($rows.operations|Measure-Object -Sum).Sum -ne 290 -or ($rows.explicitConstructorChecks|Measure-Object -Sum).Sum -ne 3 -or ($rows.resolverCalls|Measure-Object -Sum).Sum -ne 125 -or ($rows.deliveries|Measure-Object -Sum).Sum -ne 118 -or 290+$rows[191].android.operations -ne 292){throw 'DETACHED_ATOMIC_ACCOUNTING'}
}
function Get-DetachedExplicitConstructorChecks($Rows) {
    $selected=@($Rows|Where-Object id -CEQ 'DD170')
    if($selected.Count -ne 1){throw 'DETACHED_EXPLICIT_CONSTRUCTOR_CHECKS'}
    $details=($selected[0].details -join '|').Split([char]124)
    foreach($value in @('NEGATIVE_RESOURCE_STORAGE=IllegalArgumentException','NEGATIVE_RESOURCE_DIGEST_WORK=IllegalArgumentException','NEGATIVE_RESOURCE_RESOLVER_CALLS=IllegalArgumentException')){
        if(@($details|Where-Object {$_ -ceq $value}).Count -ne 1){throw 'DETACHED_EXPLICIT_CONSTRUCTOR_CHECKS'}
    }
    return 3
}
# Reads the actual bounded host wire. Raw external octets are hashed as bytes;
# they are never parsed as XML. Native coverage, Android and oracle gates remain separate.
function Get-DetachedExpectedRows($Spec) {
    Require ($Spec.group -ceq 'detached192' -and $Spec.matrix -ceq 'detached-public192-v1' -and $Spec.callerRuntimeProfile -ceq 'detached') 'Detached closed group/profile differs.'
    Require ($Spec.matrixSha256 -ceq '30e9e61a631b1afa5badbcddc381ce4411f6e4e14da98c5842ee036efba67c4b' -and $Spec.binding.sha256 -ceq $Spec.matrixSha256 -and (Hash $Spec.binding.path) -ceq $Spec.matrixSha256) 'Detached predeclared matrix identity differs.'
    $matrix = Json $Spec.binding.path
    Require ($matrix.schema -ceq 'kxs-detached-predeclared-matrix-v1' -and $matrix.id -ceq $Spec.matrix -and $matrix.executionState -ceq 'NOT_EXECUTED' -and $matrix.sharedRows.Count -eq 192 -and $matrix.uri -ceq 'urn:kxs:detached:payload') 'Detached predeclared matrix contract differs.'
    Assert-DetachedAtomicAccounting $matrix
    $rows = @($matrix.sharedRows)
    SameIds @($rows.id) @(1..192 | ForEach-Object { 'DD{0:D3}' -f $_ }) $true
    SameIds @($Spec.populations[0].ids) @($rows.id) $true
    SameIds @($Spec.expectedNotExecuted) @('DD192') $true
    Require ($Spec.expectedExecuted -eq 191 -and $Spec.expectedOperations -eq 290 -and $Spec.expectedExplicitConstructorChecks -eq 3 -and $Spec.expectedResolverCalls -eq 125 -and $Spec.expectedDeliveries -eq 118) 'Detached registry host workload differs.'
    Require (@($rows | Where-Object expectedStatus -CEQ 'PASS').Count -eq 191 -and $rows[191].expectedStatus -ceq 'NOT_EXECUTED' -and $rows[191].observation -ceq 'NEX_ANDROID_KEYSTORE') 'Detached matrix host status differs.'
    Require (($rows.operations | Measure-Object -Sum).Sum -eq 290 -and ($rows.resolverCalls | Measure-Object -Sum).Sum -eq 125 -and ($rows.deliveries | Measure-Object -Sum).Sum -eq 118) 'Detached predeclared operation/callback/delivery totals differ.'
    return $rows
}

function Get-DetachedRecord([string]$Path, [long]$MaximumBytes = 1048576, [bool]$AllowEmpty = $false) {
    $file = Get-Item -LiteralPath $Path
    Require (!$file.PSIsContainer -and !($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and ($AllowEmpty -or $file.Length -gt 0) -and $file.Length -le $MaximumBytes) 'Detached actual file is missing, redirected, empty or exceeds its bound.'
    return [pscustomobject][ordered]@{ path = $file.FullName; bytes = $file.Length; sha256 = Hash $file.FullName }
}

function Read-DetachedAsciiLines([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    Require ($bytes.Length -gt 0 -and $bytes[-1] -eq 10 -and @($bytes | Where-Object { $_ -notin 9,10,13 -and ($_ -lt 32 -or $_ -gt 126) }).Count -eq 0) 'Detached wire must use bounded printable ASCII with a final newline.'
    $text = [Text.Encoding]::ASCII.GetString($bytes).Replace("`r`n", "`n")
    Require (!$text.Contains("`r", [StringComparison]::Ordinal)) 'Detached wire contains a noncanonical line ending.'
    return $text.Substring(0, $text.Length - 1).Split("`n")
}

function Assert-DetachedDetails([string]$Id, [string]$Details, $MatrixRow) {
    $hasDetails=if($MatrixRow -is [Collections.IDictionary]){$MatrixRow.Contains('expectedDetails')}else{$null -ne $MatrixRow -and $null -ne $MatrixRow.PSObject.Properties['expectedDetails']}
    if ($hasDetails) {
        Require ($Details -ceq (@($MatrixRow.expectedDetails) -join '|')) 'Detached compound or Main/cancellation witness differs.'
        return
    }
    $expected = switch ($Id) {
        DD121 { 'REFERENCE.MISSING_REFERENCE_CONTEXT|REFERENCE.UNSUPPORTED_REFERENCE' }
        DD135 { 'REFERENCE.UNSUPPORTED_REFERENCE' }
        DD145 { 'REFERENCE.UNSUPPORTED_REFERENCE|REFERENCE.UNSUPPORTED_REFERENCE|REFERENCE.UNSUPPORTED_REFERENCE' }
        DD146 { 'REFERENCE.UNSUPPORTED_REFERENCE|REFERENCE.UNSUPPORTED_REFERENCE' }
        DD154 { 'SIGNATURE.RESOURCE_BYTES_LIMIT|SIGNATURE.REFERENCE_BYTES_LIMIT' }
        DD160 { 'SIGNATURE.CANONICAL_BYTES_LIMIT|SIGNATURE.RESOURCE_DIGEST_BYTES_LIMIT' }
        DD162 { 'SIGNATURE.CANONICAL_BYTES_LIMIT|SIGNATURE.RESOURCE_DIGEST_BYTES_LIMIT' }
        DD185 { 'ENTRY_MAIN=true|PRIVATE_METADATA_WORKER=true|RESUMED_MAIN=true|PRIVATE_READS=1|EXPORT_READS=0|SAME_CANCELLATION=true' }
        DD191 { 'HOST_MAIN_SURROGATE|CANCELLED=true|HEARTBEAT=1' }
        DD190 { $null }
        default { '' }
    }
    if ($Id -ceq 'DD190') {
        Require ($Details -cmatch '^HOST_MAIN_SURROGATE\|ENTRY_MAIN=true\|RESUMED_MAIN=true\|PUBLIC_READS=[1-9][0-9]*$') 'Detached Main/worker/public-key witness differs.'
    } else { Require ($Details -ceq $expected) 'Detached compound or Main/cancellation witness differs.' }
}

function Get-DetachedBody([int]$Index) {
    return @(
        [pscustomobject]@{ name = 'EMPTY'; bytes = 0; sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' },
        [pscustomobject]@{ name = 'ALL256'; bytes = 256; sha256 = '40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880' },
        [pscustomobject]@{ name = 'BOM_CRLF'; bytes = 28; sha256 = '08b9aca6f6f46239a564847730c66e28cbda8568250ec0a7892b0fa863ea9f37' },
        [pscustomobject]@{ name = 'OPAQUE_XML'; bytes = 209; sha256 = '67688d8ac82a32a7010e55148e411cc6ba459d447c5b11651106b1b3c70b0d67' }
    )[$Index]
}

function Read-DetachedWire($Spec, [string]$Directory, [string]$FixtureAssessment) {
    $expected = @(Get-DetachedExpectedRows $Spec)
    $root = [IO.Path]::GetFullPath($Directory)
    Require (Test-Path -LiteralPath $root -PathType Container) 'Detached actual wire directory is missing.'
    $ancestor = [IO.DirectoryInfo]::new($root)
    while ($null -ne $ancestor) { Require (!($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Detached wire has a reparse ancestor.'; $ancestor = $ancestor.Parent }
    $entries = @(Get-ChildItem -LiteralPath $root -Recurse -Force)
    Require (@($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -eq 0) 'Detached wire contains a redirected entry.'
    $files = @($entries | Where-Object { !$_.PSIsContainer })
    $expectedNames = @('observations.tsv', 'summary.txt', 'paired-key-usage.tsv') + @(foreach ($number in 1..40) { $id = 'DD{0:D3}' -f $number; foreach ($name in @('document.xml','public-key.x509','resource.bin','reference-uri.txt')) { "portable/$id/$name" } })
    SameIds @($files | ForEach-Object { [IO.Path]::GetRelativePath($root, $_.FullName).Replace('\', '/') }) $expectedNames $false
    SameIds @($entries | Where-Object PSIsContainer | ForEach-Object { [IO.Path]::GetRelativePath($root, $_.FullName).Replace('\', '/') }) (@('portable') + @(1..40 | ForEach-Object { 'portable/DD{0:D3}' -f $_ })) $false
    Require ($files.Count -eq 163 -and ($files | Measure-Object -Property Length -Sum).Sum -le 4194304) 'Detached exact163 files or aggregate byte bound differs.'
    $records = @(foreach ($file in @($files | Sort-Object FullName -CaseSensitive)) {
        $maximum = if ($file.Name -ceq 'public-key.x509') { 4096 } elseif ($file.Name -ceq 'summary.txt') { 512 } elseif ($file.Name -ceq 'reference-uri.txt') { 256 } elseif ($file.Name -ceq 'resource.bin') { 256 } elseif ($file.Extension -ceq '.tsv') { 65536 } else { 1048576 }
        $record = Get-DetachedRecord $file.FullName $maximum ($file.Name -ceq 'resource.bin')
        $record | Add-Member -NotePropertyName relativePath -NotePropertyValue ([IO.Path]::GetRelativePath($root, $file.FullName).Replace('\', '/'))
        $record
    })
    $summary = @(Read-DetachedAsciiLines (Join-Path $root 'summary.txt'))
    Require (($summary -join "`n") -ceq "scope=HOST`nmatrix=detached-public192-v1`ncompleted=false`nworkloadCompleted=true`nrows=192`nexecuted=191`npassed=191`nnotExecuted=1`noriginalCaptures=40`nportableFiles=160`nopaqueSupplements=0`nmain=HOST_MAIN_SURROGATE") 'Detached host summary differs.'
    $wire = @(Read-DetachedAsciiLines (Join-Path $root 'observations.tsv'))
    Require ($wire.Count -eq 192) 'Detached exact192 actual wire rows required.'
    $cases = @(for ($index = 0; $index -lt 192; $index++) {
        $row = $expected[$index]; $fields = $wire[$index].Split([char]9)
        Require ($fields.Count -eq 7) 'Detached actual wire must have exactly seven columns.'
        Require ($fields[0] -ceq $row.id -and $fields[1] -ceq $row.expectedStatus -and $fields[2] -ceq $row.observation -and $fields[3] -ceq [string]$row.operations -and $fields[4] -ceq [string]$row.resolverCalls -and $fields[5] -ceq [string]$row.deliveries) 'Detached actual ID/status/observation/operation/callback/delivery differs.'
        Assert-DetachedDetails $row.id $fields[6] $row
        [pscustomobject][ordered]@{ id = $row.id; status = $fields[1]; observation = $fields[2]; operations = [int]$fields[3]; resolverCalls = [int]$fields[4]; deliveries = [int]$fields[5]; details = $fields[6] }
    })
    $fixture = Json $FixtureAssessment
    Require ($fixture.passed -is [bool] -and $fixture.passed -and $fixture.nativeExit -eq 0 -and $fixture.keyPairs -eq 7 -and $fixture.keyFiles -eq 14 -and $fixture.syntheticPrivateMaterialOnly -is [bool] -and $fixture.syntheticPrivateMaterialOnly) 'Detached common synthetic-key assessment differs.'
    $manifest = Get-DetachedRecord $fixture.manifest.path 32768
    Require ($manifest.sha256 -ceq $fixture.manifest.sha256 -and $manifest.bytes -eq $fixture.manifest.bytes) 'Detached fixture manifest changed.'
    $usagePath = Join-Path $root 'paired-key-usage.tsv'
    $usage = @(Read-DetachedAsciiLines $usagePath)
    $keyOrder = @('EC_256_01', 'EC_384_01', 'EC_521_01', 'RSA_2048_01', 'EC_256_02', 'RSA_2048_02', 'EC_256_03')
    SameIds @($fixture.expectedUseOrder) $keyOrder $true
    SameIds @($fixture.keys.id) $keyOrder $true
    Require ($usage.Count -eq 8 -and $usage[0] -ceq ('manifestSha256' + "`t" + $manifest.sha256)) 'Detached actual key manifest use differs.'
    for ($index = 0; $index -lt 7; $index++) { Require ($usage[$index + 1] -ceq ('key' + "`t" + $keyOrder[$index])) 'Detached actual key-use order differs.' }
    $captures = @(foreach ($number in 1..40) {
        $id = 'DD{0:D3}' -f $number
        $recipe = [int][Math]::Floor(($number - 1) / 4)
        $body = Get-DetachedBody (($number - 1) % 4)
        $bits = if ($recipe -eq 0) { 0 } else { @(256, 384, 521)[[int][Math]::Floor(($recipe - 1) / 3)] }
        $keyId = if ($bits -eq 0) { 'RSA_2048_01' } else { 'EC_' + $bits + '_01' }
        $method = if ($recipe -eq 0) { 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' } else { @('http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256', 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384', 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512')[($recipe - 1) % 3] }
        Require ($expected[$number - 1].keyRole -ceq $keyId -and $expected[$number - 1].body -ceq $body.name) 'Detached original matrix recipe/body differs.'
        $xml = Get-DetachedRecord (Join-Path $root "portable/$id/document.xml")
        $key = Get-DetachedRecord (Join-Path $root "portable/$id/public-key.x509") 4096
        $resource = Get-DetachedRecord (Join-Path $root "portable/$id/resource.bin") 256 $true
        $uriFile = Get-DetachedRecord (Join-Path $root "portable/$id/reference-uri.txt") 256
        Require ($resource.bytes -eq $body.bytes -and $resource.sha256 -ceq $body.sha256) 'Detached captured opaque bytes differ from the predeclared body.'
        Require ([IO.File]::ReadAllText($uriFile.path, [Text.UTF8Encoding]::new($false,$true)) -ceq 'urn:kxs:detached:payload' -and $uriFile.bytes -eq 24) 'Detached captured exact lexical URI differs.'
        $selected = @($fixture.keys | Where-Object id -CEQ $keyId)
        Require ($selected.Count -eq 1 -and $selected[0].publicKey.sha256 -ceq $key.sha256 -and $selected[0].publicKey.bytes -eq $key.bytes) 'Detached captured public key differs from its declared recipe.'
        $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null; $settings.MaxCharactersInDocument = 1048576
        try {
            $reader = [Xml.XmlReader]::Create($xml.path, $settings)
            try { $document = [Xml.XmlDocument]::new(); $document.PreserveWhitespace = $true; $document.XmlResolver = $null; $document.Load($reader) } finally { $reader.Dispose() }
        } catch { throw 'Detached captured signature XML is unsafe or malformed.' }
        $ns = [Xml.XmlNamespaceManager]::new($document.NameTable); $ns.AddNamespace('ds', 'http://www.w3.org/2000/09/xmldsig#'); $ns.AddNamespace('xml','http://www.w3.org/XML/1998/namespace')
        $signature = $document.DocumentElement
        Require ($signature.LocalName -ceq 'Signature' -and $signature.NamespaceURI -ceq 'http://www.w3.org/2000/09/xmldsig#' -and $document.SelectNodes('//ds:Signature', $ns).Count -eq 1 -and $signature.SelectNodes('*').Count -eq 2 -and $document.SelectNodes('//@xml:base', $ns).Count -eq 0) 'Detached captured standalone Signature structure differs.'
        $signedInfo = $signature.SelectSingleNode('ds:SignedInfo', $ns)
        Require ($null -ne $signedInfo -and $signedInfo.SelectNodes('*').Count -eq 3 -and $signedInfo.SelectNodes('ds:SignatureMethod', $ns).Count -eq 1 -and $signedInfo.SelectSingleNode('ds:SignatureMethod', $ns).GetAttribute('Algorithm') -ceq $method -and $signedInfo.SelectSingleNode('ds:SignatureMethod', $ns).SelectNodes('*').Count -eq 0 -and $signedInfo.SelectNodes('ds:CanonicalizationMethod', $ns).Count -eq 1 -and $signedInfo.SelectSingleNode('ds:CanonicalizationMethod', $ns).GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/10/xml-exc-c14n#' -and $signedInfo.SelectSingleNode('ds:CanonicalizationMethod', $ns).SelectNodes('*').Count -eq 0) 'Detached captured algorithm or canonicalization parameters differ.'
        $references = $signedInfo.SelectNodes('ds:Reference', $ns)
        Require ($references.Count -eq 1 -and $references[0].GetAttribute('URI') -ceq 'urn:kxs:detached:payload' -and $references[0].SelectNodes('ds:Transforms', $ns).Count -eq 0 -and $references[0].SelectNodes('*').Count -eq 2 -and $references[0].SelectNodes('ds:DigestMethod', $ns).Count -eq 1 -and $references[0].SelectSingleNode('ds:DigestMethod', $ns).GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/04/xmlenc#sha256' -and $references[0].SelectSingleNode('ds:DigestMethod', $ns).SelectNodes('*').Count -eq 0) 'Detached captured raw reference profile differs.'
        $digests = $references[0].SelectNodes('ds:DigestValue', $ns)
        Require ($digests.Count -eq 1 -and $digests[0].SelectNodes('*').Count -eq 0 -and $digests[0].InnerText -ceq [Convert]::ToBase64String([Convert]::FromHexString($resource.sha256))) 'Detached captured digest does not bind the opaque resource bytes.'
        $signatureValues = $signature.SelectNodes('ds:SignatureValue', $ns)
        Require ($signatureValues.Count -eq 1 -and $signatureValues[0].SelectNodes('*').Count -eq 0) 'Detached captured signature value count differs.'
        $raw = [Convert]::FromBase64String($signatureValues[0].InnerText)
        $width = if ($bits -eq 0) { 256 } else { 2 * [int][Math]::Ceiling($bits / 8.0) }
        Require ($raw.Length -eq $width) 'Detached captured signature width differs.'
        $rawHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant()
        $signatureValues[0].InnerText = ''
        $semanticHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($document.OuterXml))).ToLowerInvariant()
        [pscustomobject][ordered]@{ id = $id; xml = $xml; publicKey = $key; resource = $resource; uriFile = $uriFile; referenceUri = 'urn:kxs:detached:payload'; body = $body.name; keyId = $keyId; signatureMethod = $method; rawSignatureBytes = $raw.Length; rawSignatureSha256 = $rawHash; semanticXmlSha256 = $semanticHash }
    })
    return [pscustomobject][ordered]@{
        schema = 'dev12-detached-validated-wire-index-v1'; matrix = $Spec.matrix; matrixSha256 = $Spec.matrixSha256; completed = $false; allPassed = $false
        hostWorkloadCompleted = $true; executableGroupPassed = $true; count = 192; passed = 191; notExecuted = 1; operations = 290; resolverCalls = 125; deliveries = 118; explicitConstructorChecks = (Get-DetachedExplicitConstructorChecks $cases)
        android = 'NOT_ASSESSED_BY_HOST'; trust = 'NOT_ASSESSED'; independentInterop = 'SEPARATE_GATE'; coverageCounters = 'SEPARATE_NATIVE_REPORTS'; releaseQualified = $false
        wireDirectory = $root; files = $records; cases = $cases; captures = $captures; fixtureManifest = $manifest; actualUsage = (Get-DetachedRecord $usagePath 32768)
    }
}

function Assert-DetachedNative($Process) {
    $diagnostics = @($Process.stderr -split '\r?\n' | Where-Object { $_ -ne '' -and $_ -cnotmatch '^Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=\S+$' })
    Require ($Process.nativeExit -eq 0 -and $Process.exited -is [bool] -and $Process.exited -and $Process.timedOut -is [bool] -and !$Process.timedOut -and $Process.warnings.Count -eq 0 -and $Process.stdout -cin @("DETACHED_HOST_REQUIRED191_PASS_ROW192_KEYSTORE_NEX`n", "DETACHED_HOST_REQUIRED191_PASS_ROW192_KEYSTORE_NEX`r`n") -and $diagnostics.Count -eq 0) 'Detached native outcome/stdout/stderr differs.'
}

function Validate-DetachedReport($Spec, $Value) {
    $actual = Read-DetachedWire $Spec $Value.wireDirectory $collectionInputs.pairedFixture.assessment.path
    SameIds @($Value.PSObject.Properties.Name) (@($actual.PSObject.Properties.Name) + @('process', 'status')) $false
    foreach ($property in $actual.PSObject.Properties) {
        $actualJson = ConvertTo-Json -InputObject $property.Value -Depth 20 -Compress
        $boundJson = ConvertTo-Json -InputObject $Value.($property.Name) -Depth 20 -Compress
        Require ($actualJson -ceq $boundJson) 'Detached derived wire index differs from the original typed wire.'
    }
    Require ($Value.status -ceq 'DERIVED_INDEX_REQUIRES_ACTUAL_WIRE_VALIDATION') 'Detached wire-index scope differs.'
    $processRecord = Get-DetachedRecord $Value.process.path 2097152
    Require ($processRecord.sha256 -ceq $Value.process.sha256 -and $processRecord.bytes -eq $Value.process.bytes) 'Detached actual native process record changed.'
    Assert-DetachedNative (Json $processRecord.path)
}

function Write-DetachedWireIndex($Spec, $Native, [string]$Directory, [string]$Report) {
    Assert-DetachedNative $Native
    $value = Read-DetachedWire $Spec (Join-Path $Directory 'observations') $collectionInputs.pairedFixture.assessment.path
    $value | Add-Member -NotePropertyName process -NotePropertyValue (Get-DetachedRecord (Join-Path $Directory 'java/result.json') 2097152)
    $value | Add-Member -NotePropertyName status -NotePropertyValue 'DERIVED_INDEX_REQUIRES_ACTUAL_WIRE_VALIDATION'
    Validate-DetachedReport $Spec $value
    Write-CollectionJson $Report $value
}

function Compare-DetachedCaptureValues($Left, $Right) {
    Require ($Left.fixtureManifest.sha256 -ceq $Right.fixtureManifest.sha256 -and $Left.actualUsage.sha256 -ceq $Right.actualUsage.sha256 -and $Left.captures.Count -eq 40 -and $Right.captures.Count -eq 40) 'Detached paired fixture/key-use contract differs.'
    $different = 0
    for ($index = 0; $index -lt 40; $index++) {
        $a = $Left.captures[$index]; $b = $Right.captures[$index]
        Require ($a.id -ceq $b.id -and $a.keyId -ceq $b.keyId -and $a.publicKey.sha256 -ceq $b.publicKey.sha256 -and $a.signatureMethod -ceq $b.signatureMethod -and $a.rawSignatureBytes -eq $b.rawSignatureBytes -and $a.semanticXmlSha256 -ceq $b.semanticXmlSha256 -and $a.body -ceq $b.body -and $a.resource.sha256 -ceq $b.resource.sha256 -and $a.resource.bytes -eq $b.resource.bytes -and $a.uriFile.sha256 -ceq $b.uriFile.sha256 -and $a.referenceUri -ceq $b.referenceUri) 'Detached paired recipe/key/opaque-resource/URI/semantic output differs.'
        if ($index -lt 4) { Require ($a.xml.sha256 -ceq $b.xml.sha256 -and $a.rawSignatureSha256 -ceq $b.rawSignatureSha256) 'Detached deterministic RSA output differs.' }
        elseif ($a.rawSignatureSha256 -cne $b.rawSignatureSha256) { $different++ }
    }
    return [ordered]@{ actualCommonManifestSha256 = $Left.fixtureManifest.sha256; actualKeyUseSha256 = $Left.actualUsage.sha256; commonCapturedPublicKeys = 40; deterministicRsaOutputsEqual = 4; ecdsaOutputPairs = 36; observedDifferentEcdsaSignatures = $different; opaqueResourcesEqual = 40; exactLexicalUrisEqual = 40; semanticOutputsEqual = 40; ecdsaOutputsNotForcedDeterministic = $true; independentInterop = 'SEPARATE_GATE'; remainingStochasticCoverageDifferenceAttributedSolelyToEngine = $false }
}

function Compare-DetachedEngineCaptures([string]$OutputRoot) {
    $specs = @($verificationRegistry.groups | Where-Object group -CEQ 'detached192')
    Require ($specs.Count -eq 1) 'Detached closed registry group is absent or duplicated.'
    $values = @(foreach ($engine in @('INTELLIJ', 'JACOCO')) { $value = Json (Join-Path $OutputRoot "reports/$engine/detached192.json"); Validate-DetachedReport $specs[0] $value; $value })
    return Compare-DetachedCaptureValues $values[0] $values[1]
}
