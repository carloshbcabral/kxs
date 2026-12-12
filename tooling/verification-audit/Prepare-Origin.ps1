#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$ArtifactManifest,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateSet('Full37','OpcCore','OpcTransforms','OpcManifests','OpcManifestsXades','OpcManifestsXadesSaml','OpcManifestsXadesSamlSoapPinned', 'OpcManifestsXadesSamlSoapPinnedOdf', 'OpcManifestsXadesSamlSoapPinnedOdfAsic', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4Nfcom', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDps', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation','Core424')][string]$ProductScope = 'Full37'
)
. (Join-Path $PSScriptRoot 'Common.ps1')
$package=Assert-AuditPackage
$scope=Get-AuditProductScope $ProductScope
$producer=Read-AuditJson $ArtifactManifest
Require-Audit ($producer.schema -ceq 'kxs-android-consumer-artifacts-v1') 'Current resolved artifact producer required.'
Require-Audit ($producer.sourceIdentity.Count -eq $scope.productSources) 'Producer source inventory differs from the selected scope.'
$parser=@($producer.runtimeLibraries|Where-Object coordinate -CEQ 'io.github.carloshbcabral.kotlinxmlsigner:xmlutil-core-jvm:1.0.2.1-kxs.1')
Require-Audit ($parser.Count -eq 1) 'Exactly one maintained parser implementation required.'
if ($ProductScope -ceq 'Core424') {
    [void](Get-AuditProductSources (Join-Path $script:AuditProject 'core/src') $producer $scope)
    Assert-AuditProductArchives $producer $scope
    Assert-AuditRecord $parser[0].original
    Require-Audit ($parser[0].original.sha256 -ceq $parser[0].implementation.sha256) 'Parser implementation differs from the producer original.'
}
$artifacts=@($producer.artifacts.classesJar,$parser[0].implementation)
$rows=@();$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach($artifact in $artifacts){
    Assert-AuditRecord $artifact
    $jar=[IO.Compression.ZipFile]::OpenRead($artifact.path)
    try{foreach($entry in $jar.Entries|Where-Object {$_.FullName -cmatch '^kotlinxmlsigner/.*\.class$' -or $_.FullName -cmatch '^nl/adaptivity/xmlutil/core/KtXmlReader(?:\$.*)?\.class$'}){
        Require-Audit ($seen.Add($entry.FullName)) 'Duplicate protected resource origin.'
        $stream=$entry.Open();try{$hash=[Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($stream))}finally{$stream.Dispose()}
        $rows+=@{name=$entry.FullName;sha256=$hash;jar=$artifact.path}
    }}finally{$jar.Dispose()}
}
$productRows=@($rows | Where-Object name -CLike 'kotlinxmlsigner/*')
$parserRows=@($rows | Where-Object name -CLike 'nl/adaptivity/xmlutil/core/KtXmlReader*')
Require-Audit ($rows.Count -eq $scope.resources -and
    $productRows.Count -eq $scope.productClasses -and $parserRows.Count -eq $scope.parserClasses -and
    @($productRows | Where-Object jar -CNE $artifacts[0].path).Count -eq 0 -and
    @($parserRows | Where-Object jar -CNE $artifacts[1].path).Count -eq 0) 'Protected origin membership differs from the selected artifact scope.'
$output=[IO.Path]::GetFullPath($OutputDirectory)
Require-Audit ($output.StartsWith([IO.Path]::GetFullPath((Join-Path $script:AuditProject 'build/')),[StringComparison]::OrdinalIgnoreCase) -and !(Test-Path -LiteralPath $output)) 'Use a fresh local build/ origin directory.'
[IO.Directory]::CreateDirectory($output)|Out-Null
$text=@($rows|Sort-Object name -CaseSensitive|ForEach-Object {$_.name+"`t"+$_.sha256+"`t"+$_.jar})
[IO.File]::WriteAllLines("$output/resource-inputs.tsv",$text,[Text.UTF8Encoding]::new($false))
$bound=@{schema='local-runtime-origin-inputs-v1';packageSha256=$package;producer=(Get-AuditRecord $ArtifactManifest);artifacts=$artifacts;resources=$rows;inputList=(Get-AuditRecord "$output/resource-inputs.tsv");guardAgent='NOT_BUILT';nativeManifest='NOT_GENERATED';originReceipt='NOT_EXECUTED'}
if ($ProductScope -cne 'Full37') { $bound.productScope = $ProductScope }
Save-AuditJson "$output/inputs.json" $bound
@{inputs="$output/inputs.json";resourceRows=$rows.Count;JVMExecuted=$false;runtimeOrigin='PENDING'}|ConvertTo-Json
