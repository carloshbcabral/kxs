#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$ProductJar,
    [Parameter(Mandatory)][string]$ProductClassesDirectory,
    [Parameter(Mandatory)][string]$ProductSourceDirectory,
    [Parameter(Mandatory)][string]$CallbackClass,
    [Parameter(Mandatory)][string]$CallbackSource,
    [string[]]$Dependencies,
    [string]$ArtifactManifest,
    [ValidateSet('Full37','OpcCore','OpcTransforms','OpcManifests','OpcManifestsXades','OpcManifestsXadesSaml','OpcManifestsXadesSamlSoapPinned', 'OpcManifestsXadesSamlSoapPinnedOdf', 'OpcManifestsXadesSamlSoapPinnedOdfAsic', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4Nfcom', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDps', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation')][string]$ProductScope = 'Full37',
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$Fixture
)
. (Join-Path $PSScriptRoot 'Common.ps1')
$package=Assert-AuditPackage
$scope=Get-AuditProductScope $ProductScope
if([string]::IsNullOrWhiteSpace($Fixture)){$Fixture=Join-Path $script:AuditProject 'verification/test-inputs/matrices/reference-engine70.json'}
Require-Audit ((Get-ToolHash $Fixture) -ceq 'bcd222f0e383132106730a91cb0966b0454cacf72ec6cae5eaf2b3edd1c34d15') 'Exact original synthetic R70 fixture required.'
if([string]::IsNullOrWhiteSpace($ArtifactManifest)){
    Require-Audit ($ProductScope -ceq 'Full37') 'A current producer manifest is required for the selected scope.'
    $ArtifactManifest=Join-Path $script:AuditProject 'build/reports/verification/android-consumer-artifacts.json'
}
$producer=Read-AuditJson $ArtifactManifest
Require-Audit ($producer.schema -ceq 'kxs-android-consumer-artifacts-v1') 'Current artifact producer manifest required.'
Assert-AuditRecord $producer.artifacts.classesJar;Assert-AuditRecord $producer.artifacts.aar
Require-Audit ((Get-ToolHash $ProductJar) -ceq $producer.artifacts.classesJar.sha256) 'Product JAR differs from the current producer export.'
$dependenciesMapped=@()
foreach($identity in @(@{coordinate='org.jetbrains.kotlin:kotlin-stdlib:2.4.21';label='kotlin-stdlib-2.4.21.jar'},@{coordinate='org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.11.0';label='kotlinx-coroutines-core-jvm-1.11.0.jar'})){
    $matches=@($producer.runtimeLibraries|Where-Object coordinate -CEQ $identity.coordinate)
    Require-Audit ($matches.Count -eq 1) 'Missing/duplicate exact dependency coordinate.'
    Assert-AuditRecord $matches[0].original;Assert-AuditRecord $matches[0].implementation
    Require-Audit ($matches[0].original.sha256 -ceq $matches[0].implementation.sha256) 'Dependency implementation bytes differ from its producer source.'
    $dependenciesMapped+=@{name=$identity.label;path=$matches[0].implementation.path;coordinate=$identity.coordinate;sha256=$matches[0].implementation.sha256}
}
if($null -ne $Dependencies -and $Dependencies.Count -gt 0){Require-Audit ($Dependencies.Count -eq 2 -and ((@($Dependencies|ForEach-Object {[IO.Path]::GetFullPath($_)}|Sort-Object) -join '|') -ceq ((@($dependenciesMapped|ForEach-Object {[IO.Path]::GetFullPath($_.path)}|Sort-Object) -join '|')))) 'Explicit dependencies must be the two producer-selected implementation paths.'}
$Dependencies=@($dependenciesMapped|ForEach-Object path)
$destination=[IO.Path]::GetFullPath($OutputDirectory)
$buildPrefix=[IO.Path]::GetFullPath((Join-Path $script:AuditProject 'build/'))
Require-Audit ($destination.StartsWith($buildPrefix,[StringComparison]::OrdinalIgnoreCase) -and !(Test-Path -LiteralPath $destination)) 'Use a fresh project build/ audit directory.'
$core=[IO.Path]::GetFullPath($ProductClassesDirectory)
$classFiles=@(Get-ChildItem -LiteralPath $core -File -Recurse -Filter '*.class')
Require-Audit ($classFiles.Count -eq $scope.productClasses) 'Packaged product class count differs from the selected scope.'
$jar=[IO.Compression.ZipFile]::OpenRead($ProductJar)
try{
    $entries=@($jar.Entries|Where-Object {$_.FullName.EndsWith('.class')})
    Require-Audit ($entries.Count -eq $classFiles.Count) 'Product JAR/class-directory membership differs.'
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($entry in $entries){Require-Audit ($names.Add($entry.FullName)) 'Duplicate product JAR class.';$path=Assert-ToolPath $core $entry.FullName;$stream=$entry.Open();try{$hash=[Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($stream))}finally{$stream.Dispose()};Require-Audit ((Get-ToolHash $path) -ceq $hash) 'Audit class bytes differ from packaged product.'}
}finally{$jar.Dispose()}
$sources=@(foreach($file in Get-ChildItem -LiteralPath $ProductSourceDirectory -File -Recurse -Filter '*.kt'){@{name=[IO.Path]::GetRelativePath($ProductSourceDirectory,$file.FullName).Replace('\','/');path=$file.FullName}})
Require-Audit ($sources.Count -eq $scope.productSources -and $sources.Count -eq $producer.sourceIdentity.Count) 'Current source population differs from the producer export.'
$sourceNames=[Collections.Generic.HashSet[string]]::new([string[]]$sources.name,[StringComparer]::Ordinal)
foreach($entry in $producer.sourceIdentity){
    Require-Audit ($sourceNames.Remove($entry.path)) 'Source membership differs from the current producer export.'
    Require-Audit ((Get-ToolHash (Assert-ToolPath $ProductSourceDirectory $entry.path)) -ceq $entry.sha256) 'Source bytes differ from the current producer export.'
}
Require-Audit ($sourceNames.Count -eq 0) 'Current product sources are missing from the producer export.'
[IO.Directory]::CreateDirectory($destination)|Out-Null
$callbackResource='kotlinxmlsigner/verification/XmlReferenceProbeSessions.class'
$callbackName='kotlinxmlsigner/verification/XmlReferenceProbeSession.kt'
$sources+=@{name=$callbackName;path=[IO.Path]::GetFullPath($CallbackSource)}
foreach($file in $sources){Copy-ToolFile $file.path (Assert-ToolPath "$destination/sources" $file.name) (Get-ToolHash $file.path)}
$classes=@(foreach($file in $classFiles){@{name=[IO.Path]::GetRelativePath($core,$file.FullName).Replace('\','/');path=$file.FullName}})
foreach($file in $classes){Copy-ToolFile $file.path (Assert-ToolPath "$destination/paired" $file.name) (Get-ToolHash $file.path)}
Copy-ToolFile $CallbackClass (Assert-ToolPath "$destination/paired" $callbackResource) (Get-ToolHash $CallbackClass)
$runtimeClasses=@($classes)+@(@{name='verification/'+$callbackResource;path=[IO.Path]::GetFullPath($CallbackClass)})
$fingerprints=@{Source=(Get-AuditFingerprint $sources);AndroidClasses=(Get-AuditFingerprint $classes);HostClasses=(Get-AuditFingerprint $runtimeClasses);Dependencies=(Get-AuditFingerprint $dependenciesMapped)}
$pools=@()
foreach($pool in @(@{label='product';root=$core},@{label='paired';root="$destination/paired"})){
    $records=@(foreach($file in Get-ChildItem -LiteralPath $pool.root -File -Recurse -Filter '*.class'){@{name='CLASS/'+[IO.Path]::GetRelativePath($pool.root,$file.FullName).Replace('\','/');sha256=(Get-ToolHash $file.FullName)}})
    $records+=@(foreach($file in $sources){@{name='SOURCE/'+$file.name;sha256=(Get-ToolHash $file.path)}})
    $records+=@{name='FIXTURE/fixtures-v1.json';sha256=(Get-ToolHash $Fixture)}
    $manifest=Join-Path $destination ($pool.label+'-manifest.tsv');Write-AuditManifest $manifest $records
    $pools+=@{label=$pool.label;root=$pool.root;manifest=(Get-AuditRecord $manifest)}
}
$policy=Join-Path $PSScriptRoot 'policy/resolver-leaves.tsv';$seeds=Join-Path $PSScriptRoot 'policy/resolver-seeds.tsv'
$bound=@{schema='local-resolver-audit-inputs-v1';packageSha256=$package;artifactProducer=(Get-AuditRecord $ArtifactManifest);productJar=(Get-AuditRecord $ProductJar);productSourceRoot=[IO.Path]::GetFullPath($ProductSourceDirectory);sourceRoot="$destination/sources";sources=@($sources|ForEach-Object {Get-AuditRecord $_.path});callbackClass=(Get-AuditRecord $CallbackClass);callbackSource=(Get-AuditRecord $CallbackSource);dependencies=@($Dependencies|ForEach-Object {Get-AuditRecord $_});dependencyIdentities=$dependenciesMapped;fixture=(Get-AuditRecord $Fixture);policy=(Get-AuditRecord $policy);seeds=(Get-AuditRecord $seeds);pools=$pools;fingerprints=$fingerprints;seedCount=5;finiteLeaves=94;checkpointSites=7;staticProof='PENDING';R70='PENDING';applicationClassesLoaded=$false}
if($ProductScope -cne 'Full37'){$bound.productScope=$ProductScope}
Save-AuditJson "$destination/inputs.json" $bound
$files=@((Get-AuditRecord "$destination/inputs.json"),$bound.artifactProducer,$producer.artifacts.aar,$bound.productJar,$bound.callbackClass,$bound.callbackSource,$bound.fixture,$bound.policy,$bound.seeds)+@($bound.sources)+@($bound.dependencies)+@($pools|ForEach-Object manifest)+@(Get-ChildItem -LiteralPath "$destination/sources","$destination/paired" -File -Recurse|ForEach-Object {Get-AuditRecord $_.FullName})+@($classFiles|ForEach-Object {Get-AuditRecord $_.FullName})
Save-AuditJson "$destination/preexecution-freeze.json" @{schema='local-resolver-audit-freeze-v1';files=$files;packageSha256=$package;JVMExecuted=$false;proof='PENDING'}
@{inputs="$destination/inputs.json";freezeSha256=(Get-ToolHash "$destination/preexecution-freeze.json");sourceFiles=$sources.Count;productClasses=$classes.Count;fingerprints=$fingerprints;JVMExecuted=$false;proof='PENDING'}|ConvertTo-Json -Depth 8
