# Public capture inspection only. Raw external octets are never parsed as XML.
. "$PSScriptRoot/Detached-AndroidFunctions.ps1"
function Assert-DdOpaquePublicKey([byte[]]$Bytes) {
    $rsa=[Security.Cryptography.RSA]::Create()
    try { $read=0;$rsa.ImportSubjectPublicKeyInfo($Bytes,[ref]$read);Assert-Dd ($read -eq $Bytes.Length -and $rsa.KeySize -eq 2048) 'DD_OPAQUE_KEY' } catch { throw 'DD_OPAQUE_KEY' } finally { $rsa.Dispose() }
    # This checks only public SPKI shape. Actual opaque private-key evidence comes from the APK row.
}
function Assert-DdSignatureXml([byte[]]$Bytes,[byte[]]$Resource,[string]$Algorithm,[int]$SignatureBytes) {
    try { $xml=[Text.UTF8Encoding]::new($false,$true).GetString($Bytes) } catch { throw 'DD_CAPTURE_XML' }
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=65536
    $input=[IO.StringReader]::new($xml);$reader=[Xml.XmlReader]::Create($input,$settings)
    try { $doc=[Xml.XmlDocument]::new();$doc.XmlResolver=$null;$doc.PreserveWhitespace=$true;$doc.Load($reader) } catch { throw 'DD_CAPTURE_XML' } finally { $reader.Dispose();$input.Dispose() }
    $ns=[Xml.XmlNamespaceManager]::new($doc.NameTable);$ns.AddNamespace('d','http://www.w3.org/2000/09/xmldsig#')
    Assert-Dd ($doc.DocumentElement.Name -ceq 'kxsds:Signature' -and $doc.DocumentElement.NamespaceURI -ceq 'http://www.w3.org/2000/09/xmldsig#' -and $doc.DocumentElement.Attributes.Count -eq 1 -and $doc.DocumentElement.ChildNodes.Count -eq 2) 'DD_CAPTURE_XML'
    $info=$doc.SelectSingleNode('/d:Signature/d:SignedInfo',$ns);$value=$doc.SelectSingleNode('/d:Signature/d:SignatureValue',$ns)
    Assert-Dd ($null -ne $info -and $null -ne $value -and $info.Attributes.Count -eq 0 -and $info.ChildNodes.Count -eq 3 -and $value.Attributes.Count -eq 0) 'DD_CAPTURE_XML'
    $canonical=$info.SelectSingleNode('d:CanonicalizationMethod',$ns);$method=$info.SelectSingleNode('d:SignatureMethod',$ns);$reference=$info.SelectSingleNode('d:Reference',$ns)
    Assert-Dd ($canonical.GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/10/xml-exc-c14n#' -and $canonical.Attributes.Count -eq 1 -and $canonical.ChildNodes.Count -eq 0 -and $method.GetAttribute('Algorithm') -ceq $Algorithm -and $method.Attributes.Count -eq 1 -and $method.ChildNodes.Count -eq 0) 'DD_CAPTURE_XML'
    Assert-Dd ($reference.GetAttribute('URI') -ceq 'urn:kxs:detached:payload' -and $reference.Attributes.Count -eq 1 -and $reference.ChildNodes.Count -eq 2 -and $reference.SelectNodes('d:Transforms',$ns).Count -eq 0) 'DD_CAPTURE_URI'
    $digestMethod=$reference.SelectSingleNode('d:DigestMethod',$ns);$digestValue=$reference.SelectSingleNode('d:DigestValue',$ns)
    Assert-Dd ($digestMethod.GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/04/xmlenc#sha256' -and $digestMethod.Attributes.Count -eq 1 -and $digestMethod.ChildNodes.Count -eq 0 -and $digestValue.Attributes.Count -eq 0 -and $digestValue.InnerText -ceq [Convert]::ToBase64String([Security.Cryptography.SHA256]::HashData($Resource))) 'DD_CAPTURE_DIGEST'
    try { $signature=[Convert]::FromBase64String($value.InnerText) } catch { throw 'DD_CAPTURE_SIGNATURE_VALUE' }
    Assert-Dd ($signature.Length -eq $SignatureBytes -and [Convert]::ToBase64String($signature) -ceq $value.InnerText) 'DD_CAPTURE_SIGNATURE_VALUE'
}
function Read-DdArchive($Envelope,$Context,[string]$Kind) {
    Assert-DdMembers $Envelope @('count','sha256','bytes','entries','zipBase64') 'DD_CAPTURE_ENVELOPE'
    $ids=@(if($Kind -ceq 'portable'){1..40}elseif($Kind -ceq 'opaque'){192}else{throw 'DD_CAPTURE_KIND'})
    $count=$ids.Count*4
    Assert-Dd ((Test-DdInteger $Envelope['count']) -and $Envelope['count'] -eq $count -and (Test-DdInteger $Envelope.bytes) -and $Envelope.bytes -gt 0 -and $Envelope.bytes -le 262144 -and $Envelope.zipBase64 -is [string] -and $Envelope.zipBase64.Length -le 524288 -and @($Envelope.entries).Count -eq $count) 'DD_CAPTURE_ENVELOPE'
    try{$bytes=[Convert]::FromBase64String($Envelope.zipBase64)}catch{throw 'DD_CAPTURE_ZIP_HASH'}
    Assert-Dd ($bytes.Length -eq $Envelope.bytes -and (Get-DdHash $bytes) -ceq $Envelope.sha256 -and [Convert]::ToBase64String($bytes) -ceq $Envelope.zipBase64) 'DD_CAPTURE_ZIP_HASH'
    $required=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($id in $ids){foreach($name in @('document.xml','public-key.x509','resource.bin','reference-uri.txt')){[void]$required.Add(('DD'+$id.ToString('D3')+'/'+$name))}}
    $manifest=@{};foreach($entry in $Envelope.entries){Assert-DdMembers $entry @('name','bytes','sha256') 'DD_CAPTURE_ENTRY_MEMBERSHIP';Assert-Dd ($entry.name -is [string] -and $required.Contains($entry.name) -and !$manifest.ContainsKey($entry.name) -and (Test-DdInteger $entry.bytes) -and $entry.bytes -ge 0 -and $entry.bytes -le 65536 -and $entry.sha256 -cmatch '^[a-f0-9]{64}$') 'DD_CAPTURE_ENTRY_MEMBERSHIP';$manifest[$entry.name]=$entry}
    $memory=[IO.MemoryStream]::new($bytes,$false);$archive=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Read)
    $files=[ordered]@{}
    try{
        Assert-Dd ($archive.Entries.Count -eq $count) 'DD_CAPTURE_ZIP_COUNT'
        foreach($entry in $archive.Entries){
            Assert-Dd ($required.Remove($entry.FullName) -and $entry.Length -ge 0 -and $entry.Length -le 65536) 'DD_CAPTURE_ZIP_NAME'
            $record=$manifest[$entry.FullName];Assert-Dd ($entry.Length -eq $record.bytes) 'DD_CAPTURE_ENTRY_HASH'
            $input=$entry.Open();$value=[byte[]]::new([int]$entry.Length)
            try{$input.ReadExactly($value);Assert-Dd ($input.ReadByte() -eq -1) 'DD_CAPTURE_ENTRY_LENGTH'}finally{$input.Dispose()}
            Assert-Dd ((Get-DdHash $value) -ceq $record.sha256) 'DD_CAPTURE_ENTRY_HASH';$files[$entry.FullName]=$value
        }
        Assert-Dd ($required.Count -eq 0) 'DD_CAPTURE_MISSING'
    }finally{$archive.Dispose();$memory.Dispose()}
    $bodies=@(@{bytes=0;sha='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'},@{bytes=256;sha='40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880'},@{bytes=28;sha='08b9aca6f6f46239a564847730c66e28cbda8568250ec0a7892b0fa863ea9f37'},@{bytes=209;sha='67688d8ac82a32a7010e55148e411cc6ba459d447c5b11651106b1b3c70b0d67'})
    foreach($number in $ids){
        $id='DD'+$number.ToString('D3');$resource=[byte[]]$files[$id+'/resource.bin'];$key=[byte[]]$files[$id+'/public-key.x509'];$document=[byte[]]$files[$id+'/document.xml'];$uri=[byte[]]$files[$id+'/reference-uri.txt']
        $body=$bodies[$(if($number -eq 192){1}else{($number-1)%4})]
        Assert-Dd ($resource.Length -eq $body.bytes -and (Get-DdHash $resource) -ceq $body.sha) 'DD_CAPTURE_RESOURCE'
        Assert-Dd ($uri.Length -eq 24 -and [Text.UTF8Encoding]::new($false,$true).GetString($uri) -ceq 'urn:kxs:detached:payload') 'DD_CAPTURE_URI'
        if($number -eq 192){Assert-DdOpaquePublicKey $key;$algorithm='http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';$width=256}else{
            $row=$Context.matrix.sharedRows[$number-1];Assert-Dd ((Get-DdHash $key) -ceq $Context.publicKeys[$row.keyRole]) 'DD_CAPTURE_KEY_ROLE'
            $algorithm=switch($row.algorithm){'RSA_SHA256'{'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'}'ECDSA_SHA256'{'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256'}'ECDSA_SHA384'{'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384'}'ECDSA_SHA512'{'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512'}default{throw 'DD_CAPTURE_KEY_ROLE'}}
            $width=switch($row.keyRole){'RSA_2048_01'{256}'EC_256_01'{64}'EC_384_01'{96}'EC_521_01'{132}default{throw 'DD_CAPTURE_KEY_ROLE'}}
        }
        Assert-DdSignatureXml $document $resource $algorithm $width
    }
    @{kind=$Kind;count=$count;files=$files;zipBytes=$bytes;sha256=$Envelope.sha256}
}
