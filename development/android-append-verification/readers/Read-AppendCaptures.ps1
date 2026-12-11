Set-StrictMode -Version Latest
function Read-AppendPublicArchive([System.Collections.IDictionary]$Archive,[string[]]$Ids) {
    $expectedNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($id in $Ids){if($id -cnotmatch '^(?:P(?:0[1-9]|1[0-4])|Q0[178]|K01)$'){throw 'APPEND_ARCHIVE_DECLARED_ID'};foreach($file in @('document.xml','old-public-key.x509','new-public-key.x509','signatures.tsv')){if(!$expectedNames.Add($id+'/'+$file)){throw 'APPEND_ARCHIVE_DECLARED_DUPLICATE'}}}
    if($Archive.count -ne $expectedNames.Count -or $Archive.entries.Count -ne $expectedNames.Count -or $Archive.bytes -le 0 -or $Archive.bytes -gt 262144){throw 'APPEND_ARCHIVE_COUNTS_OR_LIMIT'}
    $bytes=[Convert]::FromBase64String($Archive.zipBase64)
    if($bytes.Length -ne $Archive.bytes -or [Convert]::ToBase64String($bytes) -cne $Archive.zipBase64 -or [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($bytes)) -cne $Archive.sha256){throw 'APPEND_ARCHIVE_ZIP_BYTES'}
    $declared=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($entry in $Archive.entries){if(!$expectedNames.Contains($entry.name) -or $entry.bytes -le 0 -or $entry.bytes -gt 65536 -or $entry.sha256 -cnotmatch '^[a-f0-9]{64}$' -or !$declared.TryAdd($entry.name,$entry)){throw 'APPEND_ARCHIVE_ENTRY_DECLARATION'}}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $stream=[IO.MemoryStream]::new($bytes,$false)
    $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read,$false)
    $result=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    try {
        if($zip.Entries.Count -ne $expectedNames.Count){throw 'APPEND_ARCHIVE_ZIP_ENTRY_COUNT'}
        # Validate the entire closed name set before content hashes or decoding.
        foreach($candidate in $zip.Entries){if(!$expectedNames.Contains($candidate.FullName) -or !$seen.Add($candidate.FullName)){throw 'APPEND_ARCHIVE_ENTRY_IDENTITY'}}
        $seen.Clear()
        foreach($entry in $zip.Entries){
            $name=$entry.FullName
            if(!$expectedNames.Contains($name) -or !$seen.Add($name) -or $entry.Length -le 0 -or $entry.Length -gt 65536 -or $entry.Length -ne $declared[$name].bytes){throw 'APPEND_ARCHIVE_ENTRY_IDENTITY'}
            $entryStream=$entry.Open();$out=[IO.MemoryStream]::new()
            try{$buffer=[byte[]]::new(4096);while(($count=$entryStream.Read($buffer,0,$buffer.Length)) -gt 0){if($out.Length+$count -gt 65536){throw 'APPEND_ARCHIVE_EXPANSION_LIMIT'};$out.Write($buffer,0,$count)};$data=$out.ToArray()}finally{$out.Dispose();$entryStream.Dispose()}
            if($data.Length -ne $entry.Length -or [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($data)) -cne $declared[$name].sha256){throw 'APPEND_ARCHIVE_ENTRY_HASH'}
            if($name.EndsWith('.xml',[StringComparison]::Ordinal) -or $name.EndsWith('.tsv',[StringComparison]::Ordinal)){$null=[Text.UTF8Encoding]::new($false,$true).GetString($data)}
            $result.Add($name,$data)
        }
    } finally {$zip.Dispose();$stream.Dispose()}
    if($seen.Count -ne $expectedNames.Count){throw 'APPEND_ARCHIVE_MISSING_ENTRY'}
    return ,$result
}
function Assert-AppendCaptureReport([System.Collections.IDictionary]$Report,[string[]]$PortableIds) {
    if($Report.schema -cne 'append-android-generated-public-fixtures-v1' -or $Report.originalCaptures -ne 17 -or $Report.opaqueSupplements -ne 1 -or $Report.portableReferences -ne 66 -or $Report.opaqueReferences -ne 4 -or $Report.privateKeyMaterialIncluded -isnot [bool] -or $Report.privateKeyMaterialIncluded -or $Report.independentFullXmlVerification -cne 'PENDING'){throw 'APPEND_ARCHIVE_REPORT_SCOPE'}
    if($PortableIds.Count -ne 17){throw 'APPEND_ARCHIVE_PORTABLE_POPULATION'}
    $portable=Read-AppendPublicArchive $Report.portable $PortableIds
    $opaque=Read-AppendPublicArchive $Report.opaque @('K01')
    @{schema='append-android-public-archive-facts-v1';portableFiles=$portable.Count;opaqueFiles=$opaque.Count;portable=$portable;opaque=$opaque;nativeProvenanceAssessed=$false;keyOriginAssessed=$false;independentCryptoAssessed=$false;releaseQualified=$false}
}
