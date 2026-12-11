Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Get-MultiReferenceRecord([string]$Path) {
    if(![IO.Path]::IsPathFullyQualified($Path)){throw 'MULTIREFERENCE_RECORD_PATH'}
    $parent=Split-Path -Parent ([IO.Path]::GetFullPath($Path))
    while($parent){
        $ancestor=Get-Item -LiteralPath $parent
        if(!$ancestor.PSIsContainer -or ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'MULTIREFERENCE_RECORD_ANCESTOR'}
        $next=Split-Path -Parent $parent;if($next -ceq $parent){break};$parent=$next
    }
    $f=Get-Item -LiteralPath $Path
    if($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'MULTIREFERENCE_RECORD_KIND'}
    return @{path=$f.FullName;bytes=$f.Length;sha256=(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
}
function Assert-MultiReferenceRecord($Record) {
    $r=Get-MultiReferenceRecord $Record.path
    if($r.bytes -ne $Record.bytes -or $r.sha256 -cne $Record.sha256){throw 'MULTIREFERENCE_BOUND_BYTES'}
}
function Read-MultiReferenceText([string]$Path,[int]$Maximum=2097152) {
    $r=Get-MultiReferenceRecord $Path
    if($r.bytes -gt $Maximum){throw 'MULTIREFERENCE_TEXT_LIMIT'}
    $text=[Text.UTF8Encoding]::new($false,$true).GetString([IO.File]::ReadAllBytes($Path))
    if($text.Contains([char]0) -or ($text.Length -gt 0 -and $text[0] -eq [char]0xfeff)){throw 'MULTIREFERENCE_TEXT_ENCODING'}
    return $text
}
function Assert-MultiReferenceRows([string]$Text,$Matrix) {
    $normalized=$Text.Replace("`r`n","`n")
    if(!$normalized.EndsWith("`n") -or $normalized.EndsWith("`n`n") -or $normalized.Contains([char]13) -or $normalized.Contains([char]0)){throw 'MULTIREFERENCE_WIRE_ENDING'}
    $lines=@($normalized.Substring(0,$normalized.Length-1).Split([char]10))
    if($lines.Count -ne 89){throw 'MULTIREFERENCE_ROW_COUNT'}
    $rows=@(for($n=0;$n -lt 89;$n++){
        $fields=$lines[$n].Split([char]9)
        if($fields.Count -ne 7){throw 'MULTIREFERENCE_WIRE_COLUMNS'}
        $opaque=$n -eq 88
        $case=if($opaque){@{id='K01';creationCalls=0;verificationCalls=0;constructorChecks=0}}else{$Matrix.cases[$n]}
        if($fields[0] -cne $case.id -or $fields[1] -cne $(if($opaque){'NOT_EXECUTED_PLATFORM_CAPABILITY'}else{'PASS'})){throw 'MULTIREFERENCE_ROW_ID_STATE'}
        foreach($k in 2..5){if($fields[$k] -cnotmatch '^(0|[1-9][0-9]*)$'){throw 'MULTIREFERENCE_WIRE_INTEGER'}}
        if([int]$fields[2] -ne $case.creationCalls -or [int]$fields[3] -ne $case.verificationCalls -or [int]$fields[4] -ne $case.constructorChecks -or [int]$fields[5] -ne ($case.creationCalls+$case.verificationCalls)){throw 'MULTIREFERENCE_ROW_ACCOUNTING'}
        if(($opaque -and $fields[6] -cne '') -or (!$opaque -and [string]::IsNullOrWhiteSpace($fields[6]))){throw 'MULTIREFERENCE_ROW_DETAILS'}
        @{id=$fields[0];status=$fields[1];creationCalls=[int]$fields[2];verificationCalls=[int]$fields[3];constructorChecks=[int]$fields[4];details=$fields[6]}
    })
    $private=@($rows|Where-Object id -CEQ 'F04')[0]
    if($private.details -cne 'ENTRY_MAIN=true|PRIVATE_METADATA_WORKER=true|RESUMED_MAIN=true|PRIVATE_READS=1|EXPORT_READS=0|SAME_CANCELLATION=true'){throw 'MULTIREFERENCE_PRIVATE_WITNESSES'}
    $public=@($rows|Where-Object id -CEQ 'F11')[0]
    if($public.details -cnotmatch '^HOST_MAIN_SURROGATE\|ENTRY_MAIN=true\|RESUMED_MAIN=true\|PUBLIC_READS=[1-9][0-9]*\|PAYLOAD_READ_DISPATCHED=true$'){throw 'MULTIREFERENCE_PUBLIC_WITNESSES'}
    return ,$rows
}
function Assert-MultiReferenceOutput([string]$Directory,$Inputs) {
    $rows=Assert-MultiReferenceRows (Read-MultiReferenceText "$Directory/observations.tsv") (Get-Content -LiteralPath $Inputs.matrix.path -Raw|ConvertFrom-Json -AsHashtable)
    $summary="scope=HOST`nsharedCases=88`npassed=88`nplatformNotExecuted=1`ncreationCalls=70`nverificationCalls=73`npublicSignatureCalls=143`nconstructorChecks=2`nportableCaptures=29`nportableReferences=71`nreleaseQualified=false`n"
    if((Read-MultiReferenceText "$Directory/summary.txt") -cne $summary){throw 'MULTIREFERENCE_SUMMARY'}
    if((Get-MultiReferenceRecord "$Directory/public-fixture-declaration.tsv").sha256 -cne $Inputs.publicDeclaration.sha256){throw 'MULTIREFERENCE_PUBLIC_DECLARATION'}
    $usage="manifestSha256`t$($Inputs.syntheticManifest.sha256)`n"+(@($Inputs.roles|ForEach-Object{"key`t$_"}) -join "`n")+"`n"
    if((Read-MultiReferenceText "$Directory/paired-key-usage.tsv") -cne $usage){throw 'MULTIREFERENCE_KEY_USAGE'}
    $expected=@('observations.tsv','summary.txt','public-fixture-declaration.tsv','paired-key-usage.tsv')
    $total=0
    foreach($capture in $Inputs.captures){
        $prefix="portable/$($capture.id)"
        $expected+=@("$prefix/document.xml","$prefix/public-key.x509","$prefix/targets.tsv")
        foreach($name in @('document.xml','public-key.x509','targets.tsv')){if(!(Test-Path -LiteralPath "$Directory/$prefix/$name" -PathType Leaf)){throw 'MULTIREFERENCE_OUTPUT_MEMBERSHIP'}}
        if((Get-MultiReferenceRecord "$Directory/$prefix/public-key.x509").sha256 -cne $capture.publicKey.sha256){throw 'MULTIREFERENCE_CAPTURE_KEY'}
        if((Read-MultiReferenceText "$Directory/$prefix/targets.tsv") -cne $capture.targetsText){throw 'MULTIREFERENCE_CAPTURE_TARGETS'}
        $xml=Read-MultiReferenceText "$Directory/$prefix/document.xml"
        $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=2097152
        $reader=[Xml.XmlReader]::Create([IO.StringReader]::new($xml),$settings)
        try{$document=[Xml.XmlDocument]::new();$document.XmlResolver=$null;$document.Load($reader)}finally{$reader.Dispose()}
        $ns=[Xml.XmlNamespaceManager]::new($document.NameTable);$ns.AddNamespace('ds','http://www.w3.org/2000/09/xmldsig#')
        $signatures=$document.SelectNodes('//ds:Signature',$ns)
        if($signatures.Count -ne 1 -or $signatures[0].ParentNode -ne $document.DocumentElement){throw 'MULTIREFERENCE_CAPTURE_SIGNATURE'}
        $si=$signatures[0].SelectSingleNode('ds:SignedInfo',$ns)
        if($null -eq $si -or $si.SelectSingleNode('ds:SignatureMethod',$ns).GetAttribute('Algorithm') -cne $capture.algorithm){throw 'MULTIREFERENCE_CAPTURE_ALGORITHM'}
        $refs=$si.SelectNodes('ds:Reference',$ns)
        if($refs.Count -ne $capture.targets.Count){throw 'MULTIREFERENCE_CAPTURE_REFERENCES'}
        for($n=0;$n -lt $refs.Count;$n++){if($refs[$n].GetAttribute('URI') -cne "#$($capture.targets[$n])"){throw 'MULTIREFERENCE_CAPTURE_REFERENCE_ORDER'}}
        $total+=$refs.Count
    }
    $files=@(Get-ChildItem -LiteralPath $Directory -File -Recurse|Sort-Object FullName -CaseSensitive)
    foreach($file in $files){if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'MULTIREFERENCE_OUTPUT_REPARSE'}}
    $actual=@($files|ForEach-Object{[IO.Path]::GetRelativePath($Directory,$_.FullName).Replace([char]92,[char]47)}|Sort-Object -CaseSensitive)
    if(($actual -join "`n") -cne (@($expected|Sort-Object -CaseSensitive) -join "`n") -or $total -ne 71){throw 'MULTIREFERENCE_OUTPUT_MEMBERSHIP'}
    return @{sharedPassed=88;platformNotExecuted=@('K01');creationCalls=70;verificationCalls=73;constructorChecks=2;signatureCalls=143;captureDocuments=29;captureReferences=$total;files=@($files|ForEach-Object{Get-MultiReferenceRecord $_.FullName});rows=$rows;independentCryptographicInterop='NOT_EXECUTED';android='NOT_EXECUTED';qualityQualification=$false;coverageCredit=0}
}
