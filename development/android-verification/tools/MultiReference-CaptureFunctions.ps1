# Bounded public-shape checks only. Full cryptographic verification belongs to the independent oracle.
. "$PSScriptRoot/MultiReference-AndroidFunctions.ps1"

function Get-MrCaptureContract($Context,[string]$Id) {
    $ids=@($Context.matrix.captureIds)
    Assert-Dd ($Id -cin $ids -or $Id -ceq 'K01') 'MR_CAPTURE_ID'
    $recipe=0
    if($Id -cmatch '^A(0[1-9]|1[0-9]|20)$'){$recipe=[int][Math]::Floor(([int]$Id.Substring(1)-1)/2)}
    $roles=@('RSA_2048_01','EC_256_01','EC_256_01','EC_256_01','EC_384_01','EC_384_01','EC_384_01','EC_521_01','EC_521_01','EC_521_01')
    $methods=@('rsa-sha256','ecdsa-sha256','ecdsa-sha384','ecdsa-sha512','ecdsa-sha256','ecdsa-sha384','ecdsa-sha512','ecdsa-sha256','ecdsa-sha384','ecdsa-sha512')
    $widths=@(256,64,64,64,96,96,96,132,132,132)
    $targets=@(if($Id -ceq 'A21'){0..15|ForEach-Object{'T'+$_.ToString('D2')}}elseif($Id -ceq 'A22'){'A'}elseif($Id -cmatch '^A' -and ([int]$Id.Substring(1))%2 -eq 0){'B';'A'}else{'A';'B'})
    $method='http://www.w3.org/2001/04/xmldsig-more#'+$methods[$recipe]
    $tsv="same-document-multireference-targets-v1`nsignatureAlgorithm`t$method`n"
    for($index=0;$index -lt $targets.Count;$index++){
        $idValue=$targets[$index]
        $path=if($idValue -ceq 'A'){'0.0'}elseif($idValue -ceq 'B'){'0.1'}else{'0.'+[int]$idValue.Substring(1)}
        $name=if($idValue.StartsWith('T',[StringComparison]::Ordinal)){'T'}else{$idValue}
        $tsv+=(@([string]$index,('#'+$idValue),$path,'urn:payload',$name,'urn:envelope','Body') -join "`t")+"`n"
    }
    @{id=$Id;targets=$targets;targetWire=$tsv;method=$method;role=$roles[$recipe];signatureBytes=$widths[$recipe]}
}

function Assert-MrCaptureXml([byte[]]$Bytes,$Contract) {
    try{$text=[Text.UTF8Encoding]::new($false,$true).GetString($Bytes)}catch{throw 'MR_CAPTURE_XML'}
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=65536
    $input=[IO.StringReader]::new($text);$reader=[Xml.XmlReader]::Create($input,$settings)
    try{$doc=[Xml.XmlDocument]::new();$doc.PreserveWhitespace=$true;$doc.XmlResolver=$null;$doc.Load($reader)}catch{throw 'MR_CAPTURE_XML'}finally{$reader.Dispose();$input.Dispose()}
    $ns=[Xml.XmlNamespaceManager]::new($doc.NameTable);$ns.AddNamespace('d','http://www.w3.org/2000/09/xmldsig#')
    $all=@($doc.SelectNodes('//d:Signature',$ns));$direct=@($doc.DocumentElement.SelectNodes('d:Signature',$ns))
    Assert-Dd ($all.Count -eq 1 -and $direct.Count -eq 1 -and [object]::ReferenceEquals($all[0],$direct[0])) 'MR_CAPTURE_SIGNATURE_PLACEMENT'
    $signature=$all[0];$info=@($signature.SelectNodes('d:SignedInfo',$ns));$value=@($signature.SelectNodes('d:SignatureValue',$ns))
    Assert-Dd ($info.Count -eq 1 -and $value.Count -eq 1 -and @($signature.SelectNodes('*')).Count -eq 2) 'MR_CAPTURE_SIGNATURE_SHAPE'
    $canonical=@($info[0].SelectNodes('d:CanonicalizationMethod',$ns));$method=@($info[0].SelectNodes('d:SignatureMethod',$ns));$refs=@($info[0].SelectNodes('d:Reference',$ns))
    Assert-Dd ($canonical.Count -eq 1 -and $canonical[0].GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/10/xml-exc-c14n#' -and @($canonical[0].SelectNodes('*')).Count -eq 0 -and $method.Count -eq 1 -and $method[0].GetAttribute('Algorithm') -ceq $Contract.method -and @($method[0].SelectNodes('*')).Count -eq 0 -and $refs.Count -eq $Contract.targets.Count -and @($info[0].SelectNodes('*')).Count -eq $refs.Count+2) 'MR_CAPTURE_METHODS'
    try{$signatureBytes=[Convert]::FromBase64String($value[0].InnerText)}catch{throw 'MR_CAPTURE_SIGNATURE_VALUE'}
    Assert-Dd ($signatureBytes.Length -eq $Contract.signatureBytes -and [Convert]::ToBase64String($signatureBytes) -ceq $value[0].InnerText) 'MR_CAPTURE_SIGNATURE_VALUE'
    for($index=0;$index -lt $refs.Count;$index++){
        $ref=$refs[$index];$idValue=$Contract.targets[$index]
        Assert-Dd ($ref.GetAttribute('URI') -ceq ('#'+$idValue) -and @($ref.SelectNodes('*')).Count -eq 3) 'MR_CAPTURE_REFERENCE_ORDER'
        $transforms=@($ref.SelectNodes('d:Transforms',$ns));$transform=@($ref.SelectNodes('d:Transforms/d:Transform',$ns));$digest=@($ref.SelectNodes('d:DigestMethod',$ns));$hash=@($ref.SelectNodes('d:DigestValue',$ns))
        Assert-Dd ($transforms.Count -eq 1 -and @($transforms[0].SelectNodes('*')).Count -eq 1 -and $transform.Count -eq 1 -and $transform[0].GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/10/xml-exc-c14n#' -and @($transform[0].SelectNodes('*')).Count -eq 0 -and $digest.Count -eq 1 -and $digest[0].GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/04/xmlenc#sha256' -and $hash.Count -eq 1) 'MR_CAPTURE_REFERENCE_METHOD'
        try{$digestBytes=[Convert]::FromBase64String($hash[0].InnerText)}catch{throw 'MR_CAPTURE_DIGEST'}
        Assert-Dd ($digestBytes.Length -eq 32 -and [Convert]::ToBase64String($digestBytes) -ceq $hash[0].InnerText) 'MR_CAPTURE_DIGEST'
        $target=@($doc.SelectNodes('//*[@Id="'+$idValue+'"]'))
        Assert-Dd ($target.Count -eq 1) 'MR_CAPTURE_TARGET'
        $parent=$target[0].ParentNode
        $local=if($idValue.StartsWith('T',[StringComparison]::Ordinal)){'T'}else{$idValue}
        Assert-Dd ($target[0].NamespaceURI -ceq 'urn:payload' -and $target[0].LocalName -ceq $local -and $parent.NamespaceURI -ceq 'urn:envelope' -and $parent.LocalName -ceq 'Body') 'MR_CAPTURE_TARGET'
        $elements=@($parent.SelectNodes('*'));$ordinal=if($idValue -ceq 'A'){0}elseif($idValue -ceq 'B'){1}else{[int]$idValue.Substring(1)}
        Assert-Dd ($ordinal -lt $elements.Count -and [object]::ReferenceEquals($elements[$ordinal],$target[0]) -and [object]::ReferenceEquals($doc.DocumentElement.SelectSingleNode('*[1]'),$parent)) 'MR_CAPTURE_LOCATION'
    }
}

function Read-MrArchive($Envelope,$Context,[ValidateSet('portable','opaque')][string]$Kind) {
    Assert-DdMembers $Envelope @('count','sha256','bytes','entries','zipBase64') 'MR_CAPTURE_ENVELOPE'
    $ids=@(if($Kind -ceq 'portable'){$Context.matrix.captureIds}else{'K01'})
    $count=$ids.Count*3
    Assert-Dd ((Test-DdInteger $Envelope['count']) -and $Envelope['count'] -eq $count -and (Test-DdInteger $Envelope.bytes) -and $Envelope.bytes -gt 0 -and $Envelope.bytes -le 262144 -and $Envelope.zipBase64 -is [string] -and $Envelope.zipBase64.Length -le 524288 -and @($Envelope.entries).Count -eq $count) 'MR_CAPTURE_ENVELOPE'
    try{$bytes=[Convert]::FromBase64String($Envelope.zipBase64)}catch{throw 'MR_CAPTURE_ZIP_HASH'}
    Assert-Dd ($bytes.Length -eq $Envelope.bytes -and (Get-DdHash $bytes) -ceq $Envelope.sha256 -and [Convert]::ToBase64String($bytes) -ceq $Envelope.zipBase64) 'MR_CAPTURE_ZIP_HASH'
    $required=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($id in $ids){foreach($name in @('document.xml','public-key.x509','targets.tsv')){[void]$required.Add($id+'/'+$name)}}
    $manifest=@{};foreach($entry in $Envelope.entries){Assert-DdMembers $entry @('name','bytes','sha256') 'MR_CAPTURE_ENTRY';Assert-Dd ($entry.name -is [string] -and $required.Contains($entry.name) -and !$manifest.ContainsKey($entry.name) -and (Test-DdInteger $entry.bytes) -and $entry.bytes -gt 0 -and $entry.bytes -le 65536 -and $entry.sha256 -cmatch '^[a-f0-9]{64}$') 'MR_CAPTURE_ENTRY';$manifest[$entry.name]=$entry}
    $memory=[IO.MemoryStream]::new($bytes,$false);$archive=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Read);$files=[ordered]@{}
    try{
        Assert-Dd ($archive.Entries.Count -eq $count) 'MR_CAPTURE_ZIP_COUNT'
        foreach($entry in $archive.Entries){
            Assert-Dd ($required.Remove($entry.FullName) -and $entry.Length -gt 0 -and $entry.Length -le 65536) 'MR_CAPTURE_ZIP_NAME'
            $record=$manifest[$entry.FullName];Assert-Dd ($entry.Length -eq $record.bytes) 'MR_CAPTURE_ENTRY_HASH'
            $input=$entry.Open();$value=[byte[]]::new([int]$entry.Length)
            try{$input.ReadExactly($value);Assert-Dd ($input.ReadByte() -eq -1) 'MR_CAPTURE_ENTRY_LENGTH'}finally{$input.Dispose()}
            Assert-Dd ((Get-DdHash $value) -ceq $record.sha256) 'MR_CAPTURE_ENTRY_HASH';$files[$entry.FullName]=$value
        }
        Assert-Dd ($required.Count -eq 0) 'MR_CAPTURE_MISSING'
    }finally{$archive.Dispose();$memory.Dispose()}
    foreach($id in $ids){
        $contract=Get-MrCaptureContract $Context $id
        $targets=[Text.UTF8Encoding]::new($false,$true).GetString([byte[]]$files[$id+'/targets.tsv'])
        Assert-Dd ($targets -ceq $contract.targetWire) 'MR_CAPTURE_TARGET_WIRE'
        $key=[byte[]]$files[$id+'/public-key.x509']
        if($Kind -ceq 'portable'){
            Assert-Dd ([Linq.Enumerable]::SequenceEqual[byte]($key,[IO.File]::ReadAllBytes($Context.assets['paired/'+$contract.role+'.public.x509'].path))) 'MR_CAPTURE_KEY'
        }else{
            $rsa=[Security.Cryptography.RSA]::Create()
            try{$read=0;$rsa.ImportSubjectPublicKeyInfo($key,[ref]$read);Assert-Dd ($read -eq $key.Length -and $rsa.KeySize -eq 2048) 'MR_CAPTURE_OPAQUE_SPKI'}catch{throw 'MR_CAPTURE_OPAQUE_SPKI'}finally{$rsa.Dispose()}
        }
        Assert-MrCaptureXml ([byte[]]$files[$id+'/document.xml']) $contract
    }
    @{count=$count;sha256=$Envelope.sha256;zipBytes=$bytes;files=$files}
}
