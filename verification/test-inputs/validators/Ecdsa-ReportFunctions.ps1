function Require-ExactBoolean($Actual,[bool]$Expected,[string]$Message){Require ($Actual -is [bool] -and $Actual -eq $Expected) $Message}
function Validate-EcdsaReport($Spec,$Value){
    Require-ExactBoolean $Value.providerIdentityAndOrderUnchanged $true 'ECDSA provider identity/order changed.'
    Require ($Value.matrixSha256 -ceq $Spec.matrixSha256 -and $Value.trust -ceq 'NOT_ASSESSED') 'ECDSA matrix/trust boundary differs.'
    if($Spec.group -ceq 'ecdsa-codec165'){
        Require-ExactBoolean $Value.completed $true 'Codec completion differs.'
        Require-ExactBoolean $Value.allPassed $true 'Codec behavior differs.'
        Require-ExactBoolean $Value.productJcaAdapterQualified $false 'Host codec scope was promoted to product adapter qualification.'
        Require ($Value.matrix -ceq $Spec.matrix -and $Value.count -eq 165 -and $Value.passed -eq 165 -and $Value.notExecuted -eq 0 -and $Value.references -ceq 'NOT_ASSESSED') 'Codec exact165 scope differs.'
        SameIds @($Value.cases|ForEach-Object id) $Spec.populations[0].ids $true
        foreach($row in $Value.cases){Require (@($row.PSObject.Properties).Count -eq 3 -and $row.status -ceq 'PASS' -and $row.observation -ceq 'MATCH') 'Codec typed row differs.'}
    }else{
        Require ($Spec.group -ceq 'ecdsa-engine167') 'Unknown ECDSA matrix.'
        Require-ExactBoolean $Value.completed $false 'Host Keystore NEX was promoted to completion.'
        Require-ExactBoolean $Value.allPassed $false 'Host Keystore NEX was promoted to allPassed.'
        Require-ExactBoolean $Value.releaseQualified $false 'Engine scope was promoted to release.'
        Require ($Value.schema -ceq 'ecdsa-engine-probe-v1' -and $Value.count -eq 167 -and $Value.passed -eq 166 -and $Value.notExecuted -eq 1 -and $Value.independentInteropReferences -ceq 'NOT_ASSESSED' -and $Value.android -ceq 'NOT_ASSESSED_BY_HOST') 'Engine exact167/166PASS/1NEX boundary differs.'
        SameIds @($Value.cases|ForEach-Object id) $Spec.populations[0].ids $true
        $expected=Json $collectionInputs.engineExpectedObservations.path
        for($index=0;$index -lt 167;$index++){$actual=$Value.cases[$index];$bound=$expected.rows[$index];Require (@($actual.PSObject.Properties).Count -eq 3 -and $actual.id -ceq $bound.id -and $actual.status -ceq $bound.status -and $actual.observation -ceq $bound.observation) 'Exact engine typed row differs.'}
    }
}
function Validate-PublicGapReport($Spec,$Value){
    $matrix=Json $Spec.binding.path
    Require ($Value.count -eq 12 -and $Value.sourceSha256 -ceq $matrix.fixtures.xml.sha256 -and $Value.publicKeySha256 -ceq $matrix.fixtures.publicKey.sha256) 'Gap public input/count identity differs.'
    for($index=0;$index -lt 12;$index++){
        $expected=$matrix.cases[$index];$actual=$Value.cases[$index]
        $code=if($expected.expected -ceq 'VALID'){'CHECKED.VALID.VALID.MATCH'}else{$expected.expectedCode}
        Require ($actual.subject -ceq 'PUBLIC_FACADE' -and $actual.expected -ceq $expected.expectedCode -and $actual.observation.code -ceq $code -and $actual.observation.hasProtectedPayload -eq $expected.protectedPayloadExpected -and $actual.observation.xmlUtf16BeSha256 -ceq $expected.xmlUtf16BeSha256) 'Gap typed result/payload/UTF16 input differs.'
    }
}
function Write-EngineCaptureIndex([string]$Engine,[string]$Report,[string]$Directory){
    $reportRoot=Split-Path -Parent $Report
    $captureRoot=Join-Path $reportRoot 'generated'
    $usage=Join-Path $reportRoot 'paired-key-usage.tsv'
    [string[]]$lines=[IO.File]::ReadAllLines($usage)
    $fixture=Json $collectionInputs.pairedFixture.assessment.path
    Require ($lines.Count -eq 8 -and $lines[0] -ceq ('manifestSha256'+"`t"+$fixture.manifest.sha256)) 'Paired engine actual manifest usage differs.'
    for($index=0;$index -lt 7;$index++){Require ($lines[$index+1] -ceq ('key'+"`t"+$fixture.expectedUseOrder[$index])) 'Paired engine key usage/order differs.'}
    $files=@(Get-ChildItem -LiteralPath $captureRoot -Recurse -File)
    Require ($files.Count -eq 240) 'Expected120 actual XMLs and120 matching public keys.'
    $matrix=Json $collectionInputs.engineMatrix.path
    $captures=@()
    foreach($index in 1..120){
        $id='EI'+$index.ToString('000');$recipe=$matrix.rows[$index-1]
        $xml=Join-Path $captureRoot "$id/document.xml";$key=Join-Path $captureRoot "$id/public-key.x509"
        $keyId=if($recipe.curve -eq 0){'RSA_2048_01'}else{'EC_'+$recipe.curve+'_01'}
        $selected=@($fixture.keys|Where-Object id -CEQ $keyId)
        Require ($selected.Count -eq 1 -and (Hash $key) -ceq $selected[0].publicKey.sha256) 'Captured public key is outside the common fixture.'
        $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null
        $reader=[Xml.XmlReader]::Create($xml,$settings)
        try{$document=[Xml.XmlDocument]::new();$document.XmlResolver=$null;$document.Load($reader)}finally{$reader.Dispose()}
        $namespace=[Xml.XmlNamespaceManager]::new($document.NameTable);$namespace.AddNamespace('ds','http://www.w3.org/2000/09/xmldsig#')
        $raw=[Convert]::FromBase64String($document.SelectSingleNode('//ds:SignatureValue',$namespace).InnerText)
        $expectedWidth=if($recipe.curve -eq 0){256}else{2*[int][Math]::Ceiling($recipe.curve/8.0)}
        Require ($raw.Length -eq $expectedWidth) 'Actual captured signature width differs.'
        $captures+=@{id=$id;xml=@{path=$xml;sha256=(Hash $xml)};publicKey=@{path=$key;sha256=(Hash $key)};rawSignatureBytes=$raw.Length;rawSignatureSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant();signatureBytesNaturallyNondeterministic=($recipe.curve -ne 0)}
    }
    Write-CollectionJson (Join-Path $Directory 'paired-engine-captures.json') @{schema='dev10-paired-engine-common-keys-actual-outputs-v1';engine=$Engine;fixtureManifest=$fixture.manifest;actualUsage=@{path=$usage;sha256=(Hash $usage)};cases=120;generatedFiles=240;captures=$captures;commonInputsAndCriteria=$true;ecdsaSignatureBytesNaturallyNondeterministic=$true;providerOrRngGlobalChanges=$false;stochasticCoverageDifferenceAttributedSolelyToEngine=$false;independentFullXmlInterop='SEPARATE_GATE';coverageCounters='SEPARATE_NATIVE_REPORTS'}
}
function Compare-PairedEngineCaptures([string]$OutputRoot){
    $left=Json (Join-Path $OutputRoot 'processes/INTELLIJ/ecdsa-engine167/paired-engine-captures.json')
    $right=Json (Join-Path $OutputRoot 'processes/JACOCO/ecdsa-engine167/paired-engine-captures.json')
    Require ($left.engine -ceq 'INTELLIJ' -and $right.engine -ceq 'JACOCO' -and $left.fixtureManifest.sha256 -ceq $right.fixtureManifest.sha256 -and $left.actualUsage.sha256 -ceq $right.actualUsage.sha256 -and $left.captures.Count -eq 120 -and $right.captures.Count -eq 120) 'Actual paired engine fixture or key-use sequence differs.'
    foreach($value in @($left,$right)){
        Require ((Hash $value.actualUsage.path) -ceq $value.actualUsage.sha256) 'Actual paired key-use receipt changed.'
        foreach($capture in $value.captures){Require ((Hash $capture.xml.path) -ceq $capture.xml.sha256 -and (Hash $capture.publicKey.path) -ceq $capture.publicKey.sha256) 'Captured actual output changed.'}
    }
    $differentEcdsa=0
    for($index=0;$index -lt 120;$index++){
        $a=$left.captures[$index];$b=$right.captures[$index]
        Require ($a.id -ceq $b.id -and $a.publicKey.sha256 -ceq $b.publicKey.sha256 -and $a.rawSignatureBytes -eq $b.rawSignatureBytes) 'Paired curve/key/data contract differs.'
        if($index -ge 108){Require ($a.xml.sha256 -ceq $b.xml.sha256 -and $a.rawSignatureSha256 -ceq $b.rawSignatureSha256) 'Deterministic RSA fixture output differs.'}
        elseif($a.rawSignatureSha256 -cne $b.rawSignatureSha256){$differentEcdsa++}
    }
    @{actualCommonManifestSha256=$left.fixtureManifest.sha256;actualKeyUseSha256=$left.actualUsage.sha256;commonCapturedPublicKeys=120;deterministicRsaOutputsEqual=12;ecdsaOutputPairs=108;observedDifferentEcdsaSignatures=$differentEcdsa;ecdsaOutputsNotForcedDeterministic=$true;globalProviderOrRngChanges=$false;remainingStochasticCoverageDifferenceAttributedSolelyToEngine=$false}
}
