Set-StrictMode -Version Latest
function Ar-Wire($Inputs,$Matrix,[string]$Mode,[string]$Directory,$Native,[string]$SocketDirectory,$Public,$Goldens){
    $expectedNames=@('observations.tsv','assessment.json','controls.tsv');$entries=@(Get-ChildItem -LiteralPath $Directory -Force)
    Ar-Assert ($entries.Count -eq 3 -and @($entries|Where-Object {$_.Name -cnotin $expectedNames -or $_ -isnot [IO.FileInfo]}).Count -eq 0) 'APPEND_READER_OUTPUT_SET'
    $wire=Ar-Record (Join-Path $Directory 'observations.tsv') 1048576;$summary=Ar-Json (Join-Path $Directory 'assessment.json');$controls=Ar-Record (Join-Path $Directory 'controls.tsv') 16384
    $keys=@('schema','mode','completed','allExpected','captures','signatures','references','rows','cryptographicBooleans','expectedWarnings','resolverDeliveries','preservationFacts','targetSwapRejections','parserRejections','resolverRejections','providersUnchanged','productDependency','privateKeyInput','trustConclusion','observationsSha256','publicDeclarationSha256','goldenManifestSha256')
    Ar-Members $summary $keys 'APPEND_READER_SUMMARY_FIELDS'
    Ar-Assert ($summary.schema -ceq 'append-independent-oracle-v1' -and $summary.mode -ceq $Mode -and $summary.observationsSha256 -ceq $wire.sha256 -and $summary.publicDeclarationSha256 -ceq $Public.record.sha256 -and $summary.goldenManifestSha256 -ceq $Goldens.record.sha256) 'APPEND_READER_SUMMARY_SCOPE'
    foreach($key in @('completed','allExpected','providersUnchanged')){Ar-Assert ($summary[$key] -is [bool] -and $summary[$key]) 'APPEND_READER_SUMMARY_BOOL'}
    foreach($key in @('productDependency','privateKeyInput','trustConclusion')){Ar-Assert ($summary[$key] -is [bool] -and !$summary[$key]) 'APPEND_READER_SUMMARY_BOOL'}
    $expected=if($Mode -ceq 'PORTABLE17'){$Matrix.portable}else{$Matrix.opaque}
    $counts=@{captures=$expected.documents;signatures=$expected.signatures;references=$expected.references;rows=$expected.rows;cryptographicBooleans=$expected.cryptographicBooleans;expectedWarnings=$expected.expectedWarnings;resolverDeliveries=$expected.expectedResolverDeliveries;preservationFacts=$expected.preservationFacts;targetSwapRejections=$expected.targetSwapRejections;parserRejections=2;resolverRejections=8}
    foreach($key in @($counts.GetEnumerator()|ForEach-Object Key)){Ar-Assert (($summary[$key] -is [int] -or $summary[$key] -is [long]) -and $summary[$key] -eq $counts[$key]) 'APPEND_READER_SUMMARY_COUNT'}
    $header="id`tscenario`tsignatureIndex`telementPath`tkeyRole`tmethod`torderedUris`txmlSha256`toldKeySha256`tnewKeySha256`tdeclarationSha256`tsignatureValid`treferencesValid`tfullValid`texpectedDigests`tactualDigests`tsignedInfoSha256`tsignatureValueSha256`toldSignedInfoPreserved`toldSignatureValuePreserved`tresolverDeliveries"
    $text=[IO.File]::ReadAllText($wire.path);$lines=@(Get-AppendDiagnosticLines $text)
    Ar-Assert ($lines.Count -eq $expected.rows+1 -and $lines[0] -ceq $header) 'APPEND_READER_WIRE_ROWS'
    $position=1;$rows=@();$booleanCount=0;$deliveryCount=0;$preservationCount=0
    foreach($inputItem in $Inputs){foreach($scenario in $Matrix.scenarios){
        $document=$inputItem.document.CloneNode($true);$rootChildren=@(Ar-Children $document.DocumentElement);$body=@(Ar-Children $rootChildren[0]);$infos=@((Ar-Children $rootChildren[1])[0],(Ar-Children $rootChildren[2])[0])
        if($scenario -cin @('CONTENT_A_TAMPER','CONTENT_B_TAMPER')){$ordinal=if($scenario -ceq 'CONTENT_A_TAMPER'){0}else{1};[void]$body[$ordinal].AppendChild($document.CreateTextNode('oracle-mutated-target'))}
        if($scenario -cin @('OLD_SIGNATURE_TAMPER','NEW_SIGNATURE_TAMPER')){$ordinal=if($scenario -ceq 'OLD_SIGNATURE_TAMPER'){0}else{1};$infos[$ordinal].SetAttribute('Id','oracle-mutated-signedinfo')}
        $oldInfoPreserved=(Ar-Hash (Ar-Canonical $infos[0])) -ceq $inputItem.old.infoHash
        Ar-Assert ($oldInfoPreserved -eq ($scenario -cne 'OLD_SIGNATURE_TAMPER')) 'APPEND_READER_OLD_MUTATION'
        $preservationCount+=2
        for($selected=0;$selected -lt 2;$selected++){
            $fields=$lines[$position].Split([char]9);$position++;$signer=$inputItem.signers[$selected]
            $signatureValid=!(($scenario -ceq 'OLD_SIGNATURE_TAMPER' -and $selected -eq 0) -or ($scenario -ceq 'NEW_SIGNATURE_TAMPER' -and $selected -eq 1) -or ($scenario -ceq 'WRONG_RSA_SLOT' -and $selected -eq $inputItem.plan.wrongRsa.signatureIndex))
            $referenceResults=@($signer.targets|ForEach-Object {!(($scenario -ceq 'CONTENT_A_TAMPER' -and $_ -ceq 'A') -or ($scenario -ceq 'CONTENT_B_TAMPER' -and $_ -ceq 'B'))})
            $fullValid=$signatureValid -and @($referenceResults|Where-Object {!$_}).Count -eq 0
            $actualDigests=@($signer.targets|ForEach-Object {$ordinal=if($_ -ceq 'A'){0}else{1};[Convert]::ToBase64String([Security.Cryptography.SHA256]::HashData((Ar-Canonical $body[$ordinal])))})
            $canonicalHash=Ar-Hash (Ar-Canonical $infos[$selected]);$deliveries=$signer.targets.Count*$(if($signatureValid){3}else{2})
            $expectedFields=@($inputItem.id,$scenario,[string]$selected,[string]($selected+1),$signer.role,$signer.method,(@($signer.targets|ForEach-Object {'#'+$_}) -join ','),$inputItem.files['document.xml'].sha256,$inputItem.files['old-public-key.x509'].sha256,$inputItem.files['new-public-key.x509'].sha256,$inputItem.files['signatures.tsv'].sha256,$signatureValid.ToString().ToLowerInvariant(),(@($referenceResults|ForEach-Object {$_.ToString().ToLowerInvariant()}) -join ','),$fullValid.ToString().ToLowerInvariant(),($inputItem.facts[$selected].digests -join ','),($actualDigests -join ','),$canonicalHash,$inputItem.facts[$selected].valueHash,$oldInfoPreserved.ToString().ToLowerInvariant(),'true',[string]$deliveries)
            Ar-Assert ($fields.Count -eq 21 -and ($fields -join [char]9) -ceq ($expectedFields -join [char]9)) 'APPEND_READER_TYPED_WIRE_VALUE'
            for($reference=0;$reference -lt $referenceResults.Count;$reference++){Ar-Assert (($actualDigests[$reference] -ceq $inputItem.facts[$selected].digests[$reference]) -eq $referenceResults[$reference]) 'APPEND_READER_DIGEST_CORRELATION'}
            $booleanCount+=$referenceResults.Count+2;$deliveryCount+=$deliveries
            $rows+=@{id=$inputItem.id;scenario=$scenario;signatureIndex=[string]$selected;signatureValid=[bool]$signatureValid;referenceResults=$referenceResults;uris=@($signer.targets|ForEach-Object {'#'+$_});expectedDigests=$inputItem.facts[$selected].digests;actualDigests=$actualDigests}
        }
    }}
    Ar-Assert ($booleanCount -eq $expected.cryptographicBooleans -and $deliveryCount -eq $expected.expectedResolverDeliveries -and $preservationCount -eq $expected.preservationFacts) 'APPEND_READER_DERIVED_COUNTS'
    $expectedControls="id`tcontrol`tdiagnostic`n"+(@($Inputs|ForEach-Object {$_.id+"`tTARGET_PATH_SWAP`tAPPEND_TARGET_LOCATION`n"}) -join '')
    Ar-Assert ([IO.File]::ReadAllText($controls.path) -ceq $expectedControls) 'APPEND_READER_TARGET_SWAP_ROWS'
    $diagnostics=Assert-AppendRawDiagnostics $Native $rows $SocketDirectory $expected.expectedWarnings
    return @{schema='private-append-independent-observation-admission-v1';passed=$true;mode=$Mode;captures=$Inputs.Count;signatures=$expected.signatures;references=$expected.references;rows=$rows.Count;cryptographicBooleans=$booleanCount;preservationFacts=$preservationCount;expectedNegativeWarnings=$expected.expectedWarnings;positiveWarnings=0;resolverDeliveries=$deliveryCount;targetSwapRejections=$Inputs.Count;parserRejections=2;closedResolverRejections=8;rawDiagnostics=$diagnostics;wire=$wire;originalGenericOutcomeRewritten=$false;trustAssessed=$false;unionPayloadAssessed=$false;releaseQualified=$false}
}
