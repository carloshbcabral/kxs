function ConvertTo-AppendStableJson($Value) { ConvertTo-MultiReferenceStableJson $Value }
function Get-AppendWireContext($Spec,[string]$FixtureAssessment) {
    Require ($Spec.group -ceq 'append42' -and $Spec.pool -ceq 'multisignature' -and $Spec.callerRuntimeProfile -ceq 'multisignature' -and $Spec.matrix -ceq 'same-document-second-signature-shared42-v1') 'Append group/profile differs.'
    Require ($Spec.matrixSha256 -ceq $Spec.binding.sha256 -and (Hash $Spec.binding.path) -ceq $Spec.matrixSha256) 'Append matrix bytes differ.'
    $matrix=Json $Spec.binding.path
    Require ($matrix.cases.Count -eq 42 -and $matrix.hostCreationCalls -eq 34 -and $matrix.hostVerificationCalls -eq 51 -and $matrix.hostOperations -eq 85 -and $matrix.constructorChecks -eq 0 -and $matrix.portableCaptures -eq 17 -and $matrix.portableSignatures -eq 34 -and $matrix.portableReferences -eq 66) 'Append matrix accounting differs.'
    SameIds @($Spec.populations[0].ids) (@($matrix.cases.id)+@('K01')) $true
    SameIds @($Spec.expectedNotExecuted) @('K01') $true
    Require ($Spec.expectedExecuted -eq 42 -and $Spec.expectedOperations -eq 85 -and $Spec.expectedExplicitConstructorChecks -eq 0 -and $Spec.expectedCaptures -eq 17 -and $Spec.expectedCapturedSignatures -eq 34 -and $Spec.expectedCapturedReferences -eq 66) 'Append registry accounting differs.'
    $root=Split-Path -Parent $Spec.binding.path
    $sourceManifest=Json (Join-Path $root 'source-manifest.json')
    Require ($sourceManifest.schema -ceq 'multisignature-public-source-inputs-v1' -and $sourceManifest.sourceCount -eq 25 -and $sourceManifest.friendCoreAllowed -is [bool] -and !$sourceManifest.friendCoreAllowed -and $sourceManifest.inputFiles.Count -eq 26 -and $sourceManifest.matrixSha256 -ceq $Spec.matrixSha256) 'Append public source/input manifest differs.'
    foreach($input in $sourceManifest.inputFiles){
        Require ($input.path -is [string] -and $input.path.StartsWith('verification/test-inputs/multisignature/',[StringComparison]::Ordinal) -and '..' -cnotin $input.path.Split('/') -and !$input.path.Contains([char]92) -and !$input.path.Contains(':')) 'Append public input path differs.'
        Ah-Check @{path=(Join-Path $ProjectRoot $input.path);bytes=$input.bytes;sha256=$input.sha256}
    }
    $contract=Ah-Record (Join-Path $root 'wire-contract.json')
    $value=Json $contract.path
    Require ($value.schema -ceq 'append-public-wire-contract-v1' -and $value.matrixSha256 -ceq $Spec.matrixSha256 -and $value.rows.Count -eq 43 -and $value.captures.Count -eq 17) 'Append public wire contract differs.'
    $fixture=Json $FixtureAssessment
    Require ($fixture.passed -is [bool] -and $fixture.passed -and $fixture.nativeExit -eq 0 -and $fixture.keyPairs -eq 7 -and $fixture.syntheticPrivateMaterialOnly -eq $true -and $fixture.productMethodsExecuted -eq $false) 'Append fixture is not admitted.'
    foreach($record in @($fixture.manifest,$fixture.publicFixtureDeclaration)+@($fixture.keys|ForEach-Object publicKey)){Ah-Check $record}
    foreach($capture in $value.captures){
        for($index=0;$index -lt 2;$index++){
            $slot=$capture.signatures[$index];$key=@($fixture.keys|Where-Object id -CEQ $slot.role)
            Require ($key.Count -eq 1 -and $key[0].publicKey.sha256 -ceq $(if($index -eq 0){$capture.oldPublicKeySha256}else{$capture.newPublicKeySha256})) 'Append predeclared fixture role differs.'
        }
    }
    @{contract=$contract;publicDeclaration=$fixture.publicFixtureDeclaration;syntheticManifest=$fixture.manifest;roles=@($fixture.expectedUseOrder)}
}
function Assert-AppendNative($Native) {
    # Invoke-OwnedJava publishes these observed facts without a derived passed field.
    # This collector-only adapter leaves the separate HOST Ah-NativeStatus contract unchanged.
    $fields=@(if($Native -is [Collections.IDictionary]){$Native.Keys}else{$Native.PSObject.Properties.Name})
    $required=@('pid','nativeExit','timedOut','elapsedMilliseconds','warnings','arguments','exited','stdout','stderr')
    Require ($fields.Count -eq $required.Count -and @($required|Where-Object {$_ -cnotin $fields}).Count -eq 0) 'AH_NATIVE_OUTCOME'
    Require (($Native.pid -is [int] -or $Native.pid -is [long]) -and $Native.pid -gt 0 -and ($Native.nativeExit -is [int] -or $Native.nativeExit -is [long]) -and $Native.nativeExit -eq 0 -and $Native.exited -is [bool] -and $Native.exited -and $Native.timedOut -is [bool] -and !$Native.timedOut -and ($Native.elapsedMilliseconds -is [int] -or $Native.elapsedMilliseconds -is [long]) -and $Native.elapsedMilliseconds -ge 0 -and $Native.warnings -is [array] -and $Native.warnings.Count -eq 0 -and $Native.arguments -is [array] -and $Native.arguments.Count -eq 1 -and $Native.arguments[0] -is [string] -and $Native.arguments[0].StartsWith('@',[StringComparison]::Ordinal) -and $Native.stdout -is [string] -and $Native.stderr -is [string]) 'AH_NATIVE_OUTCOME'
    Require ($Native.pid -gt 0 -and $Native.stdout.TrimEnd([char]13,[char]10) -ceq 'MULTISIGNATURE_HOST_SHARED42_PASS_K01_ANDROID_OPAQUE_NEX') 'Append native completion marker differs.'
    $lines=@($Native.stderr -split '\r?\n'|Where-Object {$_ -cne ''})
    Require ($lines.Count -le 1) 'Append native diagnostics differ.'
    foreach($line in $lines){Require ($line -cmatch '^Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=\S+$') 'Append native diagnostics differ.'}
}
function Read-AppendWire($Spec,[string]$Directory,[string]$FixtureAssessment) {
    $context=Get-AppendWireContext $Spec $FixtureAssessment
    $value=Ah-Output $Directory $context
    $contract=Json $context.contract.path
    $captures=@(for($n=0;$n -lt $value.captures.Count;$n++){
        $capture=$value.captures[$n];$declaration=$contract.captures[$n]
        $text=Ah-Text $capture.xml.path 32768
        $pattern='(?<opening><kxsds:SignatureValue>)[^<]*(?<closing></kxsds:SignatureValue>)'
        Require ([regex]::Matches($text,$pattern).Count -eq 2) 'Append captured SignatureValue shape differs.'
        $semantic=[regex]::Replace($text,$pattern,'${opening}OMITTED_SIGNATURE_VALUE${closing}')
        [ordered]@{id=$capture.id;xml=$capture.xml;oldPublicKey=$capture.oldPublicKey;newPublicKey=$capture.newPublicKey;declaration=$capture.declaration;signatures=$capture.signatures;references=$capture.references;preservedSignedInfoSha256=$capture.preservedSignedInfoSha256;preservedSignatureValueSha256=$capture.preservedSignatureValueSha256;newAlgorithm=$declaration.signatures[1].algorithm;semanticXmlSha256=(Ah-Hash ([Text.Encoding]::UTF8.GetBytes($semantic)))}
    })
    [pscustomobject][ordered]@{schema='append-validated-wire-index-v1';matrix=$Spec.matrix;matrixSha256=$Spec.matrixSha256;completed=$true;allPassed=$false;executableGroupPassed=$true;cases=$value.rows;sharedPassed=42;hostNotExecuted=@('K01');creationCalls=34;verificationCalls=51;constructorChecks=0;signatureCalls=85;captureDocuments=17;captureSignatures=34;captureReferences=66;wireDirectory=[IO.Path]::GetFullPath($Directory);files=$value.files;captures=$captures;fixtureManifest=$context.syntheticManifest;publicFixtureDeclaration=$context.publicDeclaration;android='NOT_EXECUTED';independentInterop='SEPARATE_GATE';coverageCredit=0}
}
function Validate-AppendReport($Spec,$Value) {
    $actual=Read-AppendWire $Spec $Value.wireDirectory $collectionInputs.pairedFixture.assessment.path
    SameIds @($Value.PSObject.Properties.Name) (@($actual.PSObject.Properties.Name)+@('process','status')) $false
    foreach($property in $actual.PSObject.Properties){Require ((ConvertTo-AppendStableJson $property.Value) -ceq (ConvertTo-AppendStableJson $Value.($property.Name))) 'Append derived index differs from actual wire.'}
    Require ($Value.status -ceq 'DERIVED_INDEX_REQUIRES_ACTUAL_WIRE_VALIDATION') 'Append index scope differs.'
    Ah-Check $Value.process
    Assert-AppendNative (Json $Value.process.path)
}
function Write-AppendWireIndex($Spec,$Native,[string]$Directory,[string]$Report) {
    Assert-AppendNative $Native
    $value=Read-AppendWire $Spec (Join-Path $Directory 'observations') $collectionInputs.pairedFixture.assessment.path
    $value|Add-Member -NotePropertyName process -NotePropertyValue (Ah-Record (Join-Path $Directory 'java/result.json'))
    $value|Add-Member -NotePropertyName status -NotePropertyValue 'DERIVED_INDEX_REQUIRES_ACTUAL_WIRE_VALIDATION'
    Validate-AppendReport $Spec $value
    Write-CollectionJson $Report $value
}
function Compare-AppendCaptureValues($Left,$Right) {
    Require ($Left.fixtureManifest.sha256 -ceq $Right.fixtureManifest.sha256 -and $Left.publicFixtureDeclaration.sha256 -ceq $Right.publicFixtureDeclaration.sha256 -and $Left.captures.Count -eq 17 -and $Right.captures.Count -eq 17) 'Append paired fixture/capture scope differs.'
    $rsa=0;$ec=0;$different=0
    for($n=0;$n -lt 17;$n++){
        $a=$Left.captures[$n];$b=$Right.captures[$n]
        foreach($name in @('id','newAlgorithm','semanticXmlSha256','preservedSignedInfoSha256','preservedSignatureValueSha256')){Require ($a.$name -ceq $b.$name) 'Append paired recipe/key/preservation/semantic output differs.'}
        foreach($name in @('oldPublicKey','newPublicKey','declaration')){Require ($a.$name.sha256 -ceq $b.$name.sha256) 'Append paired recipe/key/preservation/semantic output differs.'}
        if($a.newAlgorithm.EndsWith('#rsa-sha256',[StringComparison]::Ordinal)){Require ($a.xml.sha256 -ceq $b.xml.sha256) 'Append deterministic RSA output differs.';$rsa++}else{$ec++;if($a.xml.sha256 -cne $b.xml.sha256){$different++}}
    }
    Require ($rsa -eq 8 -and $ec -eq 9) 'Append paired algorithm populations differ.'
    [ordered]@{publicFixtureDeclarationSha256=$Left.publicFixtureDeclaration.sha256;captures=17;signatures=34;orderedReferences=66;deterministicRsaOutputsEqual=8;ecdsaPairs=9;observedDifferentEcdsaXml=$different;semanticOutputsEqual=17;oldSignaturesPreserved=17;independentInterop='SEPARATE_GATE';stochasticDifferenceAttributedSolelyToEngine=$false}
}
function Compare-AppendEngineCaptures([string]$OutputRoot) {
    $spec=@($verificationRegistry.groups|Where-Object group -CEQ 'append42');Require ($spec.Count -eq 1) 'Append registry group differs.'
    $values=@(foreach($engine in @('INTELLIJ','JACOCO')){$value=Json (Join-Path $OutputRoot "reports/$engine/append42.json");Validate-AppendReport $spec[0] $value;$value})
    Compare-AppendCaptureValues $values[0] $values[1]
}
