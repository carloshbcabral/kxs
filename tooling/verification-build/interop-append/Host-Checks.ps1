Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Ah-Require([bool]$Value,[string]$Reason){if(!$Value){throw $Reason}}
function Ah-Record([string]$Path){$f=Get-Item -LiteralPath $Path;Ah-Require (!$f.PSIsContainer -and !($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'AH_FILE_KIND';@{path=$f.FullName;bytes=$f.Length;sha256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}}
function Ah-Check($Record){$r=Ah-Record $Record.path;Ah-Require ($r.bytes -eq $Record.bytes -and $r.sha256 -ceq $Record.sha256) 'AH_BOUND_BYTES'}
function Ah-NoRedirect([string]$Path){$p=[IO.Path]::GetFullPath($Path);while($p){if(Test-Path -LiteralPath $p){Ah-Require (!((Get-Item -LiteralPath $p).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'AH_REPARSE'};$next=[IO.Path]::GetDirectoryName($p);if($next -ceq $p){break};$p=$next}}
function Ah-Relative([string]$Root,[string]$Path){$r=[IO.Path]::GetRelativePath([IO.Path]::GetFullPath($Root),[IO.Path]::GetFullPath($Path)).Replace([char]92,[char]47);Ah-Require (![IO.Path]::IsPathRooted($r) -and $r -cne '.' -and '..' -cnotin $r.Split([char]47) -and !$r.Contains(':')) 'AH_PATH_BOUNDARY';$r}
function Ah-Text([string]$Path,[int]$Maximum=2097152){$r=Ah-Record $Path;Ah-Require ($r.bytes -le $Maximum) 'AH_TEXT_LIMIT';$s=[Text.UTF8Encoding]::new($false,$true).GetString([IO.File]::ReadAllBytes($Path));Ah-Require (!$s.Contains([char]0) -and ($s.Length -eq 0 -or $s[0] -ne [char]0xfeff)) 'AH_ENCODING';$s}
function Ah-Lines([string]$Text){Ah-Require ($Text.EndsWith("`n") -and !$Text.EndsWith("`n`n") -and !$Text.Contains("`r`r")) 'AH_NEWLINES';$normalized=$Text.Replace("`r`n","`n");Ah-Require (!$normalized.Contains("`r")) 'AH_NEWLINES';@($normalized.Substring(0,$normalized.Length-1).Split([char]10))}
function Ah-Hash([byte[]]$Bytes){[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()}
function Ah-ClosedTree([string]$Root,$RelativeFiles,$RelativeDirectories){
    Ah-NoRedirect $Root;Ah-Require (Test-Path -LiteralPath $Root -PathType Container) 'AH_DIRECTORY_REQUIRED'
    $files=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$dirs=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($item in Get-ChildItem -LiteralPath $Root -Force -Recurse){Ah-Require (!($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'AH_REPARSE';$r=Ah-Relative $Root $item.FullName;if($item.PSIsContainer){Ah-Require ($dirs.Add($r)) 'AH_ALIAS'}else{Ah-Require ($files.Add($r)) 'AH_ALIAS'}}
    Ah-Require ($files.SetEquals([string[]]@($RelativeFiles)) -and $dirs.SetEquals([string[]]@($RelativeDirectories))) 'AH_CLOSED_MEMBERSHIP'
}
function Ah-NativeStatus($Native){Ah-Require ($Native.passed -is [bool] -and $Native.passed -and $Native.exited -is [bool] -and $Native.exited -and $Native.timedOut -is [bool] -and !$Native.timedOut -and $Native.nativeExit -eq 0 -and @($Native.warnings).Count -eq 0) 'AH_NATIVE_OUTCOME'}
function Ah-Quality($Tools,$Compile,$Primary,[string]$ToolsSha,[string]$CompileSha){
    Ah-Require ($Tools.schema -ceq 'private-append-host-tools-inputs-v1' -and $Tools.sourceCount -eq 25 -and $Tools.sources.Count -eq 25 -and $Tools.runtimeJars.Count -eq 7 -and $Tools.coreSourceCount -eq 165 -and $Tools.coreClassCount -eq 343 -and $Tools.friendFlags.Count -eq 0 -and !$Tools.oldDev13CoreOnClasspath -and !$Tools.otherCallerPoolsOnClasspath -and $Tools.n05ValidFixtureAvailable -is [bool] -and $Tools.n05ValidFixtureAvailable -and $Tools.missingCaseFallbackAllowed -is [bool] -and !$Tools.missingCaseFallbackAllowed) 'AH_TOOLS_CURRENT_CONTRACT'
    Ah-Require ($Compile.schema -ceq 'private-append-host-typecheck-v1' -and $Compile.passed -is [bool] -and $Compile.passed -and $Compile.inputs.sha256 -ceq $ToolsSha -and $Compile.sourceCount -eq 25 -and $Compile.friendFlags.Count -eq 0 -and $Compile.compiledTestClasses -gt 0 -and $Compile.compiledTestResources -eq ($Compile.compiledTestClasses+1)) 'AH_COMPILE_REQUIRED'
    Ah-Require ($Primary.schema -ceq 'private-append-host-primary-v1' -and $Primary.passed -is [bool] -and $Primary.passed -and $Primary.inputs.sha256 -ceq $ToolsSha -and $Primary.compileReceipt.sha256 -ceq $CompileSha -and $Primary.sourceCount -eq 25 -and $Primary.ownFindings -eq 0 -and $Primary.resolutionDiagnostics -eq 0 -and @($Primary.warnings).Count -eq 0 -and $Primary.friendFlags.Count -eq 0) 'AH_PRIMARY_REQUIRED'
}
function Ah-Rows([string]$Text,$Contract){
    $lines=@(Ah-Lines $Text);Ah-Require ($lines.Count -eq 43) 'AH_ROW_COUNT';$rows=@();$creations=0;$verifications=0
    for($n=0;$n -lt $lines.Count;$n++){
        $f=$lines[$n].Split([char]9);Ah-Require ($f.Count -eq 7) 'AH_ROW_COLUMNS';$expected=$Contract.rows[$n]
        Ah-Require ($f[0] -ceq $expected.id -and $f[1] -ceq $expected.status) 'AH_ROW_ID_STATUS'
        foreach($column in 2..5){Ah-Require ($f[$column] -cmatch '^(0|[1-9][0-9]{0,7})$') 'AH_ROW_INTEGER'}
        Ah-Require ($f[2] -ceq [string]$expected.creationCalls -and $f[3] -ceq [string]$expected.verificationCalls -and $f[4] -ceq '0' -and $f[5] -ceq [string]($expected.creationCalls+$expected.verificationCalls)) 'AH_ROW_ACCOUNTING'
        if($expected.detailKind -ceq 'EXACT'){Ah-Require ($f[6] -ceq $expected.details) ('AH_ROW_DETAILS_'+$expected.id)}else{Ah-Require ($expected.detailKind -ceq 'PUBLIC_MAIN_WITNESS' -and $f[6] -cmatch '^HOST_MAIN_SURROGATE\|ENTRY_MAIN=true\|RESUMED_MAIN=true\|PUBLIC_READS=[1-9][0-9]{0,8}\|PAYLOAD_READ_DISPATCHED=true\|ORIGINAL_NATIVE_PRIVATE_HANDLE=true$') 'AH_MAIN_WITNESSES'}
        $creations+=[int]$f[2];$verifications+=[int]$f[3];$rows+=@{id=$f[0];status=$f[1];creationCalls=[int]$f[2];verificationCalls=[int]$f[3];details=$f[6]}
    }
    Ah-Require ($creations -eq 34 -and $verifications -eq 51) 'AH_TOTAL_ACCOUNTING';return ,$rows
}
function Ah-SignatureParts([string]$Xml){
    $signatures=@([regex]::Matches($Xml,'(?s)<kxsds:Signature\s[^>]*>.*?</kxsds:Signature>')|ForEach-Object Value)
    @($signatures|ForEach-Object{
        $info=[regex]::Matches($_,'(?s)<kxsds:SignedInfo>(.*?)</kxsds:SignedInfo>');$value=[regex]::Matches($_,'<kxsds:SignatureValue>([^<]+)</kxsds:SignatureValue>')
        Ah-Require ($info.Count -eq 1 -and $value.Count -eq 1) 'AH_CAPTURE_FIXED_WIRE'
        $lexical=$value[0].Groups[1].Value;$bytes=[Convert]::FromBase64String($lexical);Ah-Require ([Convert]::ToBase64String($bytes) -ceq $lexical) 'AH_SIGNATURE_BASE64'
        @{signedInfo='<kxsds:SignedInfo xmlns:kxsds="http://www.w3.org/2000/09/xmldsig#">'+$info[0].Groups[1].Value+'</kxsds:SignedInfo>';signatureValue=$bytes}
    })
}
function Ah-Output([string]$Directory,$Inputs){
    $contract=Get-Content -LiteralPath $Inputs.contract.path -Raw|ConvertFrom-Json -AsHashtable;Ah-Check $Inputs.contract
    $expected=@('observations.tsv','summary.txt','public-fixture-declaration.tsv','paired-key-usage.tsv');$directories=@('portable')
    foreach($capture in $contract.captures){$prefix='portable/'+$capture.id;$directories+=$prefix;foreach($name in @('document.xml','old-public-key.x509','new-public-key.x509','signatures.tsv')){$expected+="$prefix/$name"}}
    Ah-ClosedTree $Directory $expected $directories
    $rows=Ah-Rows (Ah-Text "$Directory/observations.tsv") $contract
    Ah-Require ((Ah-Text "$Directory/summary.txt") -ceq $contract.summary) 'AH_SUMMARY'
    Ah-Require ((Ah-Record "$Directory/public-fixture-declaration.tsv").sha256 -ceq $Inputs.publicDeclaration.sha256) 'AH_PUBLIC_DECLARATION'
    $usage="manifestSha256`t$($Inputs.syntheticManifest.sha256)`n"+(@($Inputs.roles|ForEach-Object{"key`t$_"})-join "`n")+"`n"
    Ah-Require ((Ah-Text "$Directory/paired-key-usage.tsv") -ceq $usage) 'AH_KEY_USAGE'
    $captureFacts=@();$total=0
    foreach($capture in $contract.captures){
        $root="$Directory/portable/$($capture.id)";$xml=Ah-Text "$root/document.xml" 32768
        Ah-Require ((Ah-Record "$root/old-public-key.x509").sha256 -ceq $capture.oldPublicKeySha256 -and (Ah-Record "$root/new-public-key.x509").sha256 -ceq $capture.newPublicKeySha256) 'AH_CAPTURE_KEYS'
        Ah-Require ((Ah-Text "$root/signatures.tsv" 32768) -ceq $capture.declaration) 'AH_CAPTURE_DECLARATION'
        $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=32768
        $reader=[Xml.XmlReader]::Create([IO.StringReader]::new($xml),$settings)
        try{$doc=[Xml.XmlDocument]::new();$doc.XmlResolver=$null;$doc.Load($reader)}finally{$reader.Dispose()}
        $ns=[Xml.XmlNamespaceManager]::new($doc.NameTable);$ns.AddNamespace('ds','http://www.w3.org/2000/09/xmldsig#')
        Ah-Require ($doc.DocumentElement.LocalName -ceq 'Envelope' -and $doc.DocumentElement.NamespaceURI -ceq 'urn:envelope') 'AH_CAPTURE_ROOT'
        $signatures=$doc.SelectNodes('//ds:Signature',$ns);Ah-Require ($signatures.Count -eq 2) 'AH_CAPTURE_SIGNATURE_COUNT'
        $rootChildren=$doc.DocumentElement.SelectNodes('*');Ah-Require ($rootChildren.Count -eq 3 -and $rootChildren[0].LocalName -ceq 'Body' -and $rootChildren[0].NamespaceURI -ceq 'urn:envelope' -and $rootChildren[1] -eq $signatures[0] -and $rootChildren[2] -eq $signatures[1]) 'AH_CAPTURE_SIGNATURE_SLOTS'
        $parts=@(Ah-SignatureParts $xml);Ah-Require ($parts.Count -eq 2) 'AH_CAPTURE_FIXED_WIRE'
        Ah-Require ((Ah-Hash ([Text.Encoding]::UTF8.GetBytes($parts[0].signedInfo))) -ceq $capture.preservedSignedInfoSha256 -and (Ah-Hash $parts[0].signatureValue) -ceq $capture.preservedSignatureValueSha256) 'AH_OLD_SIGNATURE_PRESERVATION'
        for($index=0;$index -lt 2;$index++){
            $signature=$signatures[$index];$spec=$capture.signatures[$index]
            Ah-Require ($signature.ParentNode -eq $doc.DocumentElement -and $signature.SelectNodes('*').Count -eq 2 -and $signature.SelectNodes('ds:KeyInfo|ds:Object',$ns).Count -eq 0) 'AH_CAPTURE_SIGNATURE_PROFILE'
            $si=$signature.SelectSingleNode('ds:SignedInfo',$ns);Ah-Require ($null -ne $si -and $si.SelectSingleNode('ds:SignatureMethod',$ns).GetAttribute('Algorithm') -ceq $spec.algorithm -and $si.SelectSingleNode('ds:CanonicalizationMethod',$ns).GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/10/xml-exc-c14n#' -and $si.SelectSingleNode('ds:CanonicalizationMethod',$ns).SelectNodes('*').Count -eq 0 -and $si.SelectSingleNode('ds:SignatureMethod',$ns).SelectNodes('*').Count -eq 0) 'AH_CAPTURE_METHOD'
            $refs=$si.SelectNodes('ds:Reference',$ns);Ah-Require ($refs.Count -eq $spec.targets.Count -and $si.SelectNodes('*').Count -eq ($refs.Count+2) -and $parts[$index].signatureValue.Length -eq $spec.signatureBytes) 'AH_CAPTURE_REFERENCE_OR_WIDTH'
            for($r=0;$r -lt $refs.Count;$r++){$reference=$refs[$r];$transforms=$reference.SelectNodes('ds:Transforms/ds:Transform',$ns);Ah-Require ($reference.GetAttribute('URI') -ceq ('#'+$spec.targets[$r]) -and !$reference.HasAttribute('Type') -and $reference.SelectSingleNode('ds:DigestMethod',$ns).GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/04/xmlenc#sha256' -and $transforms.Count -eq 1 -and $transforms[0].GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/10/xml-exc-c14n#' -and $transforms[0].SelectNodes('*').Count -eq 0) 'AH_CAPTURE_REFERENCE_PROFILE'}
            $total+=$refs.Count
        }
        $captureFacts+=@{id=$capture.id;declaration=Ah-Record "$root/signatures.tsv";xml=Ah-Record "$root/document.xml";oldPublicKey=Ah-Record "$root/old-public-key.x509";newPublicKey=Ah-Record "$root/new-public-key.x509";signatures=2;references=($capture.signatures[0].targets.Count+$capture.signatures[1].targets.Count);preservedSignedInfoSha256=$capture.preservedSignedInfoSha256;preservedSignatureValueSha256=$capture.preservedSignatureValueSha256}
    }
    Ah-Require ($total -eq 66 -and $captureFacts.Count -eq 17) 'AH_CAPTURE_TOTALS'
    @{rows=$rows;sharedPassed=42;platformNotExecuted=@('K01');creationCalls=34;verificationCalls=51;signatureCalls=85;constructorChecks=0;captureDocuments=17;captureSignatures=34;captureReferences=66;captures=$captureFacts;files=@(Get-ChildItem -LiteralPath $Directory -Recurse -File|ForEach-Object{Ah-Record $_.FullName});independentCryptographicInterop='NOT_EXECUTED';android='NOT_EXECUTED';coverageCredit=0;productQualified=$false;releaseQualified=$false}
}
