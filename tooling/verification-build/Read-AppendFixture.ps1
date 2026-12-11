# Data-only admission of an explicitly supplied synthetic fixture epoch. No keys or approvals are generated or copied.
function Read-AppendFixtureData([string]$Assessment,[string]$ExpectedSha256,[string]$RepositoryRoot) {
    $record=Get-BuildRecord $Assessment
    if($ExpectedSha256 -cnotmatch '^[a-f0-9]{64}$' -or $record.sha256 -cne $ExpectedSha256){throw 'APPEND_FIXTURE_ASSESSMENT_PIN'}
    $value=Get-Content -LiteralPath $Assessment -Raw|ConvertFrom-Json -AsHashtable
    if($value.schema -cne 'generated-paired-key-fixture-v1' -or $value.passed -isnot [bool] -or !$value.passed -or $value.nativeExit -ne 0 -or $value.syntheticPrivateMaterialOnly -isnot [bool] -or !$value.syntheticPrivateMaterialOnly -or $value.keyPairs -ne 7 -or $value.keyFiles -ne 14 -or $value.keyMaterialOnStdout -isnot [bool] -or $value.keyMaterialOnStdout -or $value.noGlobalProviderOrRngChange -isnot [bool] -or !$value.noGlobalProviderOrRngChange -or $value.productMethodsExecuted -isnot [bool] -or $value.productMethodsExecuted -or $value.keys.Count -ne 7 -or $value.expectedUseOrder.Count -ne 7){throw 'APPEND_FIXTURE_DATA_SCOPE'}
    function Assert-AppendFixtureRecord($Bound){$actual=Get-BuildRecord $Bound.path;if($actual.sha256 -cne $Bound.sha256 -or $actual.bytes -ne $Bound.bytes){throw 'APPEND_FIXTURE_BOUND_BYTES'}}
    Assert-AppendFixtureRecord $value.nativeProcess
    $originalNative=Get-Content -LiteralPath $value.nativeProcess.path -Raw|ConvertFrom-Json -AsHashtable
    if(!$originalNative.exited -or $originalNative.timedOut -or $originalNative.nativeExit -ne 0 -or $originalNative.warnings.Count -ne 0 -or $originalNative.stdout.TrimEnd() -cne 'SYNTHETIC_SHARED_KEY_FIXTURE_GENERATED_SEVEN_PAIRS_NO_KEY_BYTES_ON_STDOUT'){throw 'APPEND_FIXTURE_ORIGINAL_GENERATOR_DATA_PROVENANCE'}
    foreach($bound in @($value.manifest,$value.publicFixtureDeclaration)+@($value.keys|ForEach-Object {$_.publicKey;$_.syntheticPrivateKey})){Assert-AppendFixtureRecord $bound}
    $root=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($value.manifest.path))
    $node=Get-Item -LiteralPath $root
    while($null -ne $node){if($node.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'APPEND_FIXTURE_REPARSE'};$node=$node.Parent}
    $rows=[IO.File]::ReadAllLines($value.manifest.path)
    $registry=Get-Content -LiteralPath (Join-Path $RepositoryRoot 'verification/test-inputs/registry.json') -Raw|ConvertFrom-Json -AsHashtable
    $expected=@($registry.pairedSyntheticKeys.expectedUseOrder)
    if($rows.Count -ne 7 -or $expected.Count -ne 7 -or ($value.expectedUseOrder -join '|') -cne ($expected -join '|')){throw 'APPEND_FIXTURE_ROLE_ORDER'}
    $names=@('SYNTHETIC-KEYS.tsv','TEST-ONLY.txt')
    $publicKeys=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    for($n=0;$n -lt 7;$n++){
        $fields=$rows[$n].Split([char]9);$key=$value.keys[$n];$id=$expected[$n]
        if($fields.Count -ne 5 -or $fields[0] -cne $id -or $key.id -cne $id -or $fields[3] -cne $key.publicKey.sha256 -or $fields[4] -cne $key.syntheticPrivateKey.sha256){throw 'APPEND_FIXTURE_ROLE_HASH'}
        foreach($pair in @(@($key.publicKey,($id+'.public.x509')),@($key.syntheticPrivateKey,($id+'.SYNTHETIC.private.pk8')))){if(![string]::Equals([IO.Path]::GetFullPath($pair[0].path),[IO.Path]::GetFullPath((Join-Path $root $pair[1])),[StringComparison]::OrdinalIgnoreCase)){throw 'APPEND_FIXTURE_KEY_PATH'};$names+=$pair[1]}
        if(!$publicKeys.TryAdd($id,$key.publicKey.sha256)){throw 'APPEND_FIXTURE_DUPLICATE_ROLE'}
    }
    $files=@(Get-ChildItem -LiteralPath $root -Force -Recurse)
    if($files.Count -ne 16 -or @($files|Where-Object {$_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -cnotin $names}).Count -ne 0){throw 'APPEND_FIXTURE_CLOSED_DATA_SET'}
    $publicRoot=Join-Path $RepositoryRoot 'verification/test-inputs/multisignature'
    $declaration=Get-BuildRecord (Join-Path $publicRoot 'public-fixture-declaration.tsv')
    if($declaration.sha256 -cne $value.publicFixtureDeclaration.sha256){throw 'APPEND_FIXTURE_PUBLIC_DECLARATION_MISMATCH'}
    $contract=Get-Content -LiteralPath (Join-Path $publicRoot 'wire-contract.json') -Raw|ConvertFrom-Json -AsHashtable
    if($contract.schema -cne 'append-public-wire-contract-v1' -or $contract.captures.Count -ne 17){throw 'APPEND_FIXTURE_CURRENT_CONTRACT'}
    foreach($capture in $contract.captures){foreach($index in 0..1){$role=$capture.signatures[$index].role;$expectedHash=if($index -eq 0){$capture.oldPublicKeySha256}else{$capture.newPublicKeySha256};if(!$publicKeys.ContainsKey($role) -or $publicKeys[$role] -cne $expectedHash){throw 'APPEND_FIXTURE_SIGNED_ASSET_ROLE_MISMATCH'}}}
    @{schema='append-existing-synthetic-fixture-data-admission-v1';passed=$true;assessment=$record;keyRoot=$root;publicDeclaration=$value.publicFixtureDeclaration;syntheticManifest=$value.manifest;originalGeneratorProcess=$value.nativeProcess;keys=$value.keys;sourceApprovalTransferred=$false;currentProductApprovalTransferred=$false;originalAssessmentRewritten=$false;originalCallerManifestRebound=$false;newNativeProcesses=0;privateKeyFilesCopied=0;scope='UNCHANGED_SYNTHETIC_DATA_ONLY_FRESH_CURRENT_PRODUCT_CASES_STILL_REQUIRED'}
}
