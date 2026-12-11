Set-StrictMode -Version Latest
function Ar-Xml([string]$Path){
    $null=Ar-Record $Path 1048576
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=1048576
    $reader=[Xml.XmlReader]::Create($Path,$settings)
    try{$document=[Xml.XmlDocument]::new();$document.PreserveWhitespace=$true;$document.XmlResolver=$null;$document.Load($reader)}finally{$reader.Dispose()}
    $pending=[Collections.Generic.Queue[object]]::new();$pending.Enqueue(@{node=$document;depth=0});$count=0
    while($pending.Count -gt 0){$item=$pending.Dequeue();$count++;Ar-Assert ($count -le 4096 -and $item.depth -le 32) 'APPEND_READER_DOM_BOUND';foreach($node in $item.node.ChildNodes){$pending.Enqueue(@{node=$node;depth=$item.depth+1})}}
    return ,$document
}
function Ar-Children($Element){return @($Element.ChildNodes|Where-Object NodeType -EQ ([Xml.XmlNodeType]::Element))}
function Ar-Canonical($Element){
    $document=[Xml.XmlDocument]::new();$document.PreserveWhitespace=$true;$document.XmlResolver=$null
    $document.LoadXml($Element.OuterXml)
    $transform=[Security.Cryptography.Xml.XmlDsigExcC14NTransform]::new($false)
    $transform.LoadInput($document)
    $stream=$transform.GetOutput([IO.Stream]);$memory=[IO.MemoryStream]::new()
    try{$stream.CopyTo($memory);return ,$memory.ToArray()}finally{$stream.Dispose();$memory.Dispose()}
}
function Ar-Attributes($Element,[string[]]$Expected){
    $actual=@($Element.Attributes|Where-Object NamespaceURI -CNE 'http://www.w3.org/2000/xmlns/'|ForEach-Object {Ar-Assert ([string]::IsNullOrEmpty($_.NamespaceURI)) 'APPEND_READER_ATTRIBUTE';$_.Name})
    Ar-Assert ($actual.Count -eq $Expected.Count -and @($actual|Where-Object {$_ -cnotin $Expected}).Count -eq 0) 'APPEND_READER_ATTRIBUTE'
}
function Ar-Algorithm($Element,[string]$Name,[string]$Uri){
    Ar-Assert ($Element.NamespaceURI -ceq 'http://www.w3.org/2000/09/xmldsig#' -and $Element.LocalName -ceq $Name -and $Element.GetAttribute('Algorithm') -ceq $Uri -and @(Ar-Children $Element).Count -eq 0) 'APPEND_READER_METHOD'
    Ar-Attributes $Element @('Algorithm')
}
function Ar-Signature($Element,$Signer){
    $ds='http://www.w3.org/2000/09/xmldsig#';$exclusive='http://www.w3.org/2001/10/xml-exc-c14n#'
    Ar-Assert ($Element.NamespaceURI -ceq $ds -and $Element.LocalName -ceq 'Signature') 'APPEND_READER_SELECTOR'
    Ar-Attributes $Element @();$children=@(Ar-Children $Element)
    Ar-Assert ($children.Count -eq 2 -and $children[0].NamespaceURI -ceq $ds -and $children[0].LocalName -ceq 'SignedInfo' -and $children[1].NamespaceURI -ceq $ds -and $children[1].LocalName -ceq 'SignatureValue') 'APPEND_READER_SIGNATURE_SHAPE'
    $info=$children[0];Ar-Attributes $info @();$fields=@(Ar-Children $info)
    Ar-Assert ($fields.Count -eq $Signer.targets.Count+2) 'APPEND_READER_REFERENCE_COUNT'
    Ar-Algorithm $fields[0] 'CanonicalizationMethod' $exclusive;Ar-Algorithm $fields[1] 'SignatureMethod' $Signer.method
    $digests=@(for($index=0;$index -lt $Signer.targets.Count;$index++){
        $reference=$fields[$index+2];Ar-Attributes $reference @('URI')
        Ar-Assert ($reference.NamespaceURI -ceq $ds -and $reference.LocalName -ceq 'Reference' -and $reference.GetAttribute('URI') -ceq ('#'+$Signer.targets[$index])) 'APPEND_READER_REFERENCE_ORDER'
        $parts=@(Ar-Children $reference);Ar-Assert ($parts.Count -eq 3 -and $parts[0].NamespaceURI -ceq $ds -and $parts[0].LocalName -ceq 'Transforms') 'APPEND_READER_REFERENCE_SHAPE'
        Ar-Attributes $parts[0] @();$transforms=@(Ar-Children $parts[0]);Ar-Assert ($transforms.Count -eq 1) 'APPEND_READER_TRANSFORMS'
        Ar-Algorithm $transforms[0] 'Transform' $exclusive;Ar-Algorithm $parts[1] 'DigestMethod' 'http://www.w3.org/2001/04/xmlenc#sha256'
        Ar-Attributes $parts[2] @();Ar-Assert ($parts[2].NamespaceURI -ceq $ds -and $parts[2].LocalName -ceq 'DigestValue' -and @(Ar-Children $parts[2]).Count -eq 0 -and $parts[2].InnerText -cmatch '^[A-Za-z0-9+/]{43}=$') 'APPEND_READER_DIGEST'
        $parts[2].InnerText
    })
    Ar-Attributes $children[1] @();$encoded=$children[1].InnerText;$decoded=[Convert]::FromBase64String($encoded)
    $length=if($Signer.role.StartsWith('EC_',[StringComparison]::Ordinal)){2*[int][Math]::Ceiling([int]$Signer.role.Split('_')[1]/8)}else{256}
    Ar-Assert (@(Ar-Children $children[1]).Count -eq 0 -and $decoded.Length -eq $length -and [Convert]::ToBase64String($decoded) -ceq $encoded) 'APPEND_READER_SIGNATURE_VALUE'
    return @{info=$info;valueHash=(Ar-Hash $decoded);digests=$digests;canonicalHash=(Ar-Hash (Ar-Canonical $info))}
}
function Ar-PublicDeclaration([string]$Path,[string]$Pin){
    $record=Ar-Record $Path 16384;Ar-Assert (($record.sha256 -ceq $Pin)) 'APPEND_READER_PUBLIC_DECLARATION'
    $lines=[IO.File]::ReadAllLines($record.path);Ar-Assert ($lines.Count -eq 9 -and $lines[0] -ceq 'kxs-detached-public-fixture-v2' -and $lines[1] -cmatch '^sourceSyntheticManifestSha256\t[a-f0-9]{64}$') 'APPEND_READER_PUBLIC_SCHEMA'
    $roles=@('EC_256_01','EC_384_01','EC_521_01','RSA_2048_01','EC_256_02','RSA_2048_02','EC_256_03');$keys=@{}
    for($index=0;$index -lt 7;$index++){$fields=$lines[$index+2].Split([char]9);Ar-Assert ($fields.Count -eq 7 -and $fields[0] -ceq $roles[$index]) 'APPEND_READER_PUBLIC_ROLES';$bytes=[Convert]::FromBase64String($fields[6]);Ar-Assert ($bytes.Length -eq [int]$fields[4] -and (Ar-Hash $bytes) -ceq $fields[5]) 'APPEND_READER_PUBLIC_BYTES';$keys[$fields[0]]=@{hash=$fields[5];bytes=$bytes}}
    return @{record=$record;keys=$keys}
}
function Ar-Goldens([string]$Root,[string]$Manifest,[string]$Pin){
    $record=Ar-Record $Manifest 16384;Ar-Assert (($record.sha256 -ceq $Pin)) 'APPEND_READER_GOLDEN_MANIFEST'
    $lines=[IO.File]::ReadAllLines($Manifest);$ids=@('A01','A03','A11','A19','A22');$goldens=@{}
    Ar-Assert ($lines.Count -eq 6 -and $lines[0] -ceq 'append-independent-old-goldens-v1') 'APPEND_READER_GOLDEN_SCHEMA'
    for($index=0;$index -lt 5;$index++){
        $id=$ids[$index];$fields=$lines[$index+1].Split([char]9);Ar-Assert ($fields.Count -eq 7 -and $fields[0] -ceq $id) 'APPEND_READER_GOLDEN_FIELDS'
        $xml=Ar-Record (Join-Path $Root ($id+'.xml')) 1048576;$key=Ar-Record (Join-Path $Root ($id+'.public.x509')) 8192
        Ar-Assert ($xml.bytes -eq [long]$fields[1] -and $xml.sha256 -ceq $fields[2] -and $key.bytes -eq [long]$fields[3] -and $key.sha256 -ceq $fields[4]) 'APPEND_READER_GOLDEN_BYTES'
        $document=Ar-Xml $xml.path;$signatures=@($document.GetElementsByTagName('Signature','http://www.w3.org/2000/09/xmldsig#'))
        Ar-Assert ($signatures.Count -eq 1 -and $signatures[0].ParentNode -eq $document.DocumentElement) 'APPEND_READER_GOLDEN_SELECTOR'
        $role=switch($id){A03{'EC_256_01'}A11{'EC_384_01'}A19{'EC_521_01'}default{'RSA_2048_01'}}
        $method=switch($id){A03{'ecdsa-sha256'}A11{'ecdsa-sha384'}A19{'ecdsa-sha512'}default{'rsa-sha256'}}
        $targets=@(if($id -ceq 'A22'){'A'}else{'A';'B'})
        $facts=Ar-Signature $signatures[0] @{role=$role;method=('http://www.w3.org/2001/04/xmldsig-more#'+$method);targets=$targets}
        Ar-Assert ($facts.canonicalHash -ceq $fields[5] -and $facts.valueHash -ceq $fields[6]) 'APPEND_READER_GOLDEN_CANONICAL'
        $goldens[$id]=@{xml=$xml;key=$key;infoHash=$fields[5];valueHash=$fields[6]}
    }
    return @{record=$record;values=$goldens}
}
function Ar-CaptureInputs([string]$Root,$Plan,$Goldens,$Public){
    $entries=@(Get-ChildItem -LiteralPath $Root -Force);Ar-Assert ($entries.Count -eq $Plan.Count -and @($entries|Where-Object {$_.Name -cnotin $Plan.id -or $_ -isnot [IO.DirectoryInfo] -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)}).Count -eq 0) 'APPEND_READER_CAPTURE_SET'
    foreach($item in $Plan){
        $directory=Join-Path $Root $item.id;$names=@('document.xml','old-public-key.x509','new-public-key.x509','signatures.tsv');$entries=@(Get-ChildItem -LiteralPath $directory -Force)
        Ar-Assert ($entries.Count -eq 4 -and @($entries|Where-Object {$_.Name -cnotin $names -or $_ -isnot [IO.FileInfo]}).Count -eq 0) 'APPEND_READER_CAPTURE_FILES'
        $files=@{};foreach($name in $names){$max=if($name -ceq 'document.xml'){1048576}elseif($name -ceq 'signatures.tsv'){16384}else{8192};$files[$name]=Ar-Record (Join-Path $directory $name) $max}
        $old=$Goldens.values[$item.goldenId]
        Ar-Assert ($files['old-public-key.x509'].sha256 -ceq $old.key.sha256 -and $files['old-public-key.x509'].sha256 -ceq $Public.keys[$item.oldRole].hash) 'APPEND_READER_OLD_KEY'
        if($item.id -ceq 'K01'){
            $bytes=[IO.File]::ReadAllBytes($files['new-public-key.x509'].path);$rsa=[Security.Cryptography.RSA]::Create()
            try{$consumed=0;$rsa.ImportSubjectPublicKeyInfo($bytes,[ref]$consumed);Ar-Assert ($consumed -eq $bytes.Length -and $rsa.KeySize -eq 2048) 'APPEND_READER_OPAQUE_RSA'}finally{$rsa.Dispose()}
            Ar-Assert (@($Public.keys.GetEnumerator()|Where-Object {$_.Value.hash -ceq $files['new-public-key.x509'].sha256}).Count -eq 0) 'APPEND_READER_OPAQUE_PORTABLE_COLLISION'
        }else{Ar-Assert ($files['new-public-key.x509'].sha256 -ceq $Public.keys[$item.newRole].hash) 'APPEND_READER_NEW_KEY'}
        $document=Ar-Xml $files['document.xml'].path;$rootElement=$document.DocumentElement;$children=@(Ar-Children $rootElement)
        Ar-Assert ($rootElement.NamespaceURI -ceq 'urn:envelope' -and $rootElement.LocalName -ceq 'Envelope' -and $children.Count -eq 3 -and $children[0].NamespaceURI -ceq 'urn:envelope' -and $children[0].LocalName -ceq 'Body' -and $document.GetElementsByTagName('Signature','http://www.w3.org/2000/09/xmldsig#').Count -eq 2) 'APPEND_READER_DOCUMENT_SHAPE'
        $ids=@{};foreach($element in $document.GetElementsByTagName('*')){Ar-Assert (!$element.HasAttribute('base','http://www.w3.org/XML/1998/namespace')) 'APPEND_READER_XML_BASE';if($element.HasAttribute('Id')){$id=$element.GetAttribute('Id');Ar-Assert ($id -cne '' -and !$ids.ContainsKey($id)) 'APPEND_READER_DUPLICATE_ID';$ids[$id]=$element}}
        $signers=@(@{role=$item.oldRole;method=$item.oldMethod;targets=@($item.oldTargets)},@{role=$item.newRole;method=$item.newMethod;targets=@($item.newTargets)})
        $facts=@(for($selected=0;$selected -lt 2;$selected++){
            foreach($id in $signers[$selected].targets){$ordinal=if($id -ceq 'A'){0}else{1};$bodyChildren=@(Ar-Children $children[0]);Ar-Assert ($bodyChildren.Count -gt $ordinal -and $ids.ContainsKey($id) -and [object]::ReferenceEquals($bodyChildren[$ordinal],$ids[$id]) -and $ids[$id].NamespaceURI -ceq 'urn:payload' -and $ids[$id].LocalName -ceq $id) 'APPEND_READER_TARGET_PATH'}
            Ar-Signature $children[$selected+1] $signers[$selected]
        })
        Ar-Assert ($facts[0].canonicalHash -ceq $old.infoHash -and $facts[0].valueHash -ceq $old.valueHash) 'APPEND_READER_OLD_PRESERVATION'
        $declaration=@('same-document-second-signature-targets-v1',("sourceFixtureSha256`t"+$old.xml.sha256),("preservedSignedInfoSha256`t"+$old.infoHash),("preservedSignatureValueSha256`t"+$old.valueHash))
        for($selected=0;$selected -lt 2;$selected++){$signer=$signers[$selected];$declaration+=(@('signature',[string]$selected,[string]($selected+1),$signer.role,$signer.method,[string]$signer.targets.Count)-join [char]9);for($reference=0;$reference -lt $signer.targets.Count;$reference++){$id=$signer.targets[$reference];$ordinal=if($id -ceq 'A'){0}else{1};$declaration+=(@('reference',[string]$selected,[string]$reference,('#'+$id),('0.'+$ordinal),'urn:payload',$id,'urn:envelope','Body') -join [char]9)}}
        Ar-Assert ([IO.File]::ReadAllText($files['signatures.tsv'].path) -ceq (($declaration -join [char]10)+[char]10)) 'APPEND_READER_CAPTURE_DECLARATION'
        @{id=$item.id;plan=$item;files=$files;document=$document;facts=$facts;signers=$signers;old=$old}
    }
}
