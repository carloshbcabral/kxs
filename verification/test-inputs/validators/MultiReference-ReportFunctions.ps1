function ConvertTo-MultiReferenceStableJson($Value) {
    function Ordered-MultiReferenceValue($Item) {
        if($null -eq $Item){return $null}
        if($Item -is [Collections.IDictionary] -or $Item -is [pscustomobject]){
            $keys=if($Item -is [Collections.IDictionary]){@($Item.psbase.Keys)}else{@($Item.PSObject.Properties.Name)}
            $map=[ordered]@{};foreach($key in @($keys|Sort-Object -CaseSensitive)){$map[$key]=Ordered-MultiReferenceValue $Item.$key};return $map
        }
        if($Item -is [array]){return ,@(foreach($entry in $Item){Ordered-MultiReferenceValue $entry})}
        return $Item
    }
    return ConvertTo-Json -InputObject (Ordered-MultiReferenceValue $Value) -Depth 40 -Compress
}
function Get-MultiReferenceWireContext($Spec,[string]$FixtureAssessment) {
    Require ($Spec.group -ceq 'multireference88' -and $Spec.callerRuntimeProfile -ceq 'multireference' -and $Spec.matrix -ceq 'same-document-multireference-shared88-v1') 'Multi-reference group/profile differs.'
    Require ($Spec.matrixSha256 -ceq 'f69ea90c3f4dcbdc7bd675276d8418bed6416e3cb62f99dd89b8159f14802277' -and $Spec.binding.sha256 -ceq $Spec.matrixSha256 -and (Hash $Spec.binding.path) -ceq $Spec.matrixSha256) 'Multi-reference matrix bytes differ.'
    $matrix=Json $Spec.binding.path
    Require ($matrix.cases.Count -eq 88 -and $matrix.sharedTotals.creationCalls -eq 70 -and $matrix.sharedTotals.verificationCalls -eq 73 -and $matrix.sharedTotals.constructorChecks -eq 2 -and $matrix.captureIds.Count -eq 29) 'Multi-reference predeclared accounting differs.'
    SameIds @($Spec.populations[0].ids) (@($matrix.cases.id)+@('K01')) $true
    SameIds @($Spec.expectedNotExecuted) @('K01') $true
    Require ($Spec.expectedExecuted -eq 88 -and $Spec.expectedOperations -eq 143 -and $Spec.expectedExplicitConstructorChecks -eq 2 -and $Spec.expectedCaptures -eq 29 -and $Spec.expectedCapturedReferences -eq 71) 'Multi-reference registry accounting differs.'
    $fixture=Json $FixtureAssessment
    Require ($fixture.passed -eq $true -and $fixture.nativeExit -eq 0 -and $fixture.keyPairs -eq 7 -and $fixture.syntheticPrivateMaterialOnly -eq $true -and $fixture.productMethodsExecuted -eq $false) 'Multi-reference fixture is not admitted.'
    foreach($record in @($fixture.manifest,$fixture.publicFixtureDeclaration)+@($fixture.keys|ForEach-Object publicKey)){Assert-MultiReferenceRecord $record}
    $roles=@('RSA_2048_01','EC_256_01','EC_256_01','EC_256_01','EC_384_01','EC_384_01','EC_384_01','EC_521_01','EC_521_01','EC_521_01')
    $algorithms=@('rsa-sha256','ecdsa-sha256','ecdsa-sha384','ecdsa-sha512','ecdsa-sha256','ecdsa-sha384','ecdsa-sha512','ecdsa-sha256','ecdsa-sha384','ecdsa-sha512')
    $captures=@(foreach($id in $matrix.captureIds){
        $recipe=if($id -match '^A(0[1-9]|1[0-9]|20)$'){[int][Math]::Floor(([int]$id.Substring(1)-1)/2)}else{0}
        $targets=@(if($id -ceq 'A21'){0..15|ForEach-Object{'T'+$_.ToString('00')}}elseif($id -ceq 'A22'){'A'}elseif($id -match '^A' -and [int]$id.Substring(1)%2 -eq 0){'B';'A'}else{'A';'B'})
        $algorithm='http://www.w3.org/2001/04/xmldsig-more#'+$algorithms[$recipe]
        $text="same-document-multireference-targets-v1`nsignatureAlgorithm`t$algorithm`n"
        for($n=0;$n -lt $targets.Count;$n++){
            $target=$targets[$n];$path=if($target -ceq 'A'){'0.0'}elseif($target -ceq 'B'){'0.1'}else{'0.'+[int]$target.Substring(1)};$name=if($target.StartsWith('T')){'T'}else{$target}
            $text+="$n`t#$target`t$path`turn:payload`t$name`turn:envelope`tBody`n"
        }
        $public=@($fixture.keys|Where-Object id -CEQ $roles[$recipe]);Require ($public.Count -eq 1) 'Multi-reference public role is ambiguous.'
        @{id=$id;targets=$targets;algorithm=$algorithm;role=$roles[$recipe];publicKey=$public[0].publicKey;targetsText=$text}
    })
    return @{matrix=@{path=$Spec.binding.path};syntheticManifest=$fixture.manifest;publicDeclaration=$fixture.publicFixtureDeclaration;roles=@($fixture.expectedUseOrder);captures=$captures}
}
function Assert-MultiReferenceNative($Native) {
    Require ($Native.nativeExit -eq 0 -and $Native.exited -eq $true -and $Native.timedOut -eq $false -and $Native.warnings.Count -eq 0 -and $Native.pid -gt 0) 'Multi-reference native outcome differs.'
    Require ($Native.stdout.TrimEnd([char]13,[char]10) -ceq 'MULTIREFERENCE_HOST_SHARED88_PASS_K01_ANDROID_OPAQUE_NEX') 'Multi-reference native completion marker differs.'
    $lines=@($Native.stderr -split '\r?\n'|Where-Object {$_ -cne ''})
    Require ($lines.Count -le 1) 'Multi-reference native diagnostics differ.'
    foreach($line in $lines){Require ($line -cmatch '^Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=\S+$') 'Multi-reference native diagnostics differ.'}
}
function Read-MultiReferenceWire($Spec,[string]$Directory,[string]$FixtureAssessment) {
    $context=Get-MultiReferenceWireContext $Spec $FixtureAssessment
    $value=Assert-MultiReferenceOutput $Directory $context
    $metadata=@(foreach($capture in $context.captures){
        $xmlPath=Join-Path $Directory "portable/$($capture.id)/document.xml"
        $xml=Read-MultiReferenceText $xmlPath
        # Removing only SignatureValue permits stochastic ECDSA output; all other XML remains exact.
        $pattern='(?<opening><(?<p>[A-Za-z_][A-Za-z_0-9.-]*):SignatureValue>)[^<]*(?<closing></\k<p>:SignatureValue>)'
        Require ([regex]::Matches($xml,$pattern).Count -eq 1) 'Multi-reference captured SignatureValue shape differs.'
        $semantic=[regex]::Replace($xml,$pattern,'${opening}OMITTED_SIGNATURE_VALUE${closing}')
        @{id=$capture.id;role=$capture.role;algorithm=$capture.algorithm;targets=$capture.targets;xml=(Get-MultiReferenceRecord $xmlPath);publicKey=(Get-MultiReferenceRecord (Join-Path $Directory "portable/$($capture.id)/public-key.x509"));semanticXmlSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($semantic))).ToLowerInvariant()}
    })
    return [pscustomobject][ordered]@{schema='multireference-validated-wire-index-v1';matrix=$Spec.matrix;matrixSha256=$Spec.matrixSha256;completed=$true;allPassed=$false;executableGroupPassed=$true;cases=$value.rows;sharedPassed=88;hostNotExecuted=@('K01');creationCalls=70;verificationCalls=73;constructorChecks=2;signatureCalls=143;captureDocuments=29;captureReferences=71;wireDirectory=[IO.Path]::GetFullPath($Directory);files=$value.files;captures=$metadata;fixtureManifest=$context.syntheticManifest;publicFixtureDeclaration=$context.publicDeclaration;android='NOT_EXECUTED';independentInterop='SEPARATE_GATE';coverageCredit=0}
}
function Validate-MultiReferenceReport($Spec,$Value) {
    $actual=Read-MultiReferenceWire $Spec $Value.wireDirectory $collectionInputs.pairedFixture.assessment.path
    SameIds @($Value.PSObject.Properties.Name) (@($actual.PSObject.Properties.Name)+@('process','status')) $false
    foreach($property in $actual.PSObject.Properties){Require ((ConvertTo-MultiReferenceStableJson $property.Value) -ceq (ConvertTo-MultiReferenceStableJson $Value.($property.Name))) 'Multi-reference derived index differs from actual wire.'}
    Require ($Value.status -ceq 'DERIVED_INDEX_REQUIRES_ACTUAL_WIRE_VALIDATION') 'Multi-reference index scope differs.'
    Assert-MultiReferenceRecord $Value.process
    Assert-MultiReferenceNative (Json $Value.process.path)
}
function Write-MultiReferenceWireIndex($Spec,$Native,[string]$Directory,[string]$Report) {
    Assert-MultiReferenceNative $Native
    $value=Read-MultiReferenceWire $Spec (Join-Path $Directory 'observations') $collectionInputs.pairedFixture.assessment.path
    $value|Add-Member -NotePropertyName process -NotePropertyValue (Get-MultiReferenceRecord (Join-Path $Directory 'java/result.json'))
    $value|Add-Member -NotePropertyName status -NotePropertyValue 'DERIVED_INDEX_REQUIRES_ACTUAL_WIRE_VALIDATION'
    Validate-MultiReferenceReport $Spec $value
    Write-CollectionJson $Report $value
}
function Compare-MultiReferenceCaptureValues($Left,$Right) {
    Require ($Left.fixtureManifest.sha256 -ceq $Right.fixtureManifest.sha256 -and $Left.publicFixtureDeclaration.sha256 -ceq $Right.publicFixtureDeclaration.sha256 -and $Left.captures.Count -eq 29 -and $Right.captures.Count -eq 29) 'Multi-reference paired fixture/capture scope differs.'
    $rsa=0;$ecdsa=0;$different=0
    for($n=0;$n -lt 29;$n++){
        $a=$Left.captures[$n];$b=$Right.captures[$n]
        Require ($a.id -ceq $b.id -and $a.role -ceq $b.role -and $a.algorithm -ceq $b.algorithm -and $a.publicKey.sha256 -ceq $b.publicKey.sha256 -and $a.semanticXmlSha256 -ceq $b.semanticXmlSha256 -and (ConvertTo-MultiReferenceStableJson $a.targets) -ceq (ConvertTo-MultiReferenceStableJson $b.targets)) 'Multi-reference paired recipe/key/ordered-target/semantic output differs.'
        if($a.algorithm.EndsWith('#rsa-sha256',[StringComparison]::Ordinal)){Require ($a.xml.sha256 -ceq $b.xml.sha256) 'Multi-reference deterministic RSA output differs.';$rsa++}else{$ecdsa++;if($a.xml.sha256 -cne $b.xml.sha256){$different++}}
    }
    Require ($rsa -eq 11 -and $ecdsa -eq 18) 'Multi-reference paired algorithm populations differ.'
    return [ordered]@{publicFixtureDeclarationSha256=$Left.publicFixtureDeclaration.sha256;captures=29;orderedReferences=71;deterministicRsaOutputsEqual=11;ecdsaPairs=18;observedDifferentEcdsaXml=$different;semanticOutputsEqual=29;independentInterop='SEPARATE_GATE';stochasticDifferenceAttributedSolelyToEngine=$false}
}
function Compare-MultiReferenceEngineCaptures([string]$OutputRoot) {
    $spec=@($verificationRegistry.groups|Where-Object group -CEQ 'multireference88');Require ($spec.Count -eq 1) 'Multi-reference registry group differs.'
    $values=@(foreach($engine in @('INTELLIJ','JACOCO')){$value=Json (Join-Path $OutputRoot "reports/$engine/multireference88.json");Validate-MultiReferenceReport $spec[0] $value;$value})
    return Compare-MultiReferenceCaptureValues $values[0] $values[1]
}
