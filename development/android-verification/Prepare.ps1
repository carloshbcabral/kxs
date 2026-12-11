param(
    [Parameter(Mandatory)][string]$ArtifactManifest,
    [ValidateSet('EcdsaEngine','Enveloping','Detached','MultiReference')][string]$Profile = 'EcdsaEngine',
    [string]$PairedFixtureDirectory,
    [string]$ExpectedObservations,
    [string]$HostInputsManifest,
    [string]$HostControllerReceipt,
    [string]$OutputDirectory
)
. "$PSScriptRoot/tools/Common.ps1"
. "$PSScriptRoot/tools/Assert-DetachedQualificationRoot.ps1"
. "$PSScriptRoot/tools/Assert-MultiReferenceQualificationRoot.ps1"
$root = $PSScriptRoot
$repo = [IO.Path]::GetFullPath('../..', $root)
$isPublicProfile = $Profile -cin @('Enveloping','Detached','MultiReference')
$manifestPath = [IO.Path]::GetFullPath($ArtifactManifest)
$base = Split-Path -Parent $manifestPath
$producer = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -AsHashtable
if ($producer.schema -cne 'kxs-android-consumer-artifacts-v1' -or $producer.coordinate -cnotmatch '^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$') { throw 'Unsupported producer manifest.' }
$artifacts = @{}
foreach ($name in @('aar','module','pom','classesJar')) { $artifacts[$name] = Assert-Record $producer.artifacts[$name] $base }
$repository = Resolve-InputPath $base $producer.repository
if (!(Test-Path -LiteralPath $repository -PathType Container)) { throw 'Explicit local publication repository is missing.' }
if (!$producer.ContainsKey('repositoryArtifacts') -or @($producer.repositoryArtifacts).Count -lt 6) { throw 'Explicit producer pins for core and maintained parser publications are required.' }
$publications = @(foreach ($entry in $producer.repositoryArtifacts) {
    if ($entry.coordinate -cnotmatch '^io[.]github[.]carloshbcabral[.]kotlinxmlsigner:[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$') { throw 'Unexpected local publication identity.' }
    $record = Assert-Record $entry $base
    $record.coordinate = $entry.coordinate
    $record
})
foreach ($name in @('aar','module','pom')) {
    if (@($publications | Where-Object { $_.path -ceq $artifacts[$name].path -and $_.coordinate -ceq $producer.coordinate }).Count -ne 1) { throw 'Core publication pins are incomplete.' }
}
$archive = [IO.Compression.ZipFile]::OpenRead($artifacts.aar.path)
try {
    $classes = @($archive.Entries | Where-Object FullName -CEQ 'classes.jar')
    if ($classes.Count -ne 1) { throw 'AAR must contain one classes.jar.' }
    $stream = $classes[0].Open()
    try { $embedded = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant() } finally { $stream.Dispose() }
    if ($embedded -cne $artifacts.classesJar.sha256) { throw 'Compiler friend differs from the actual AAR.' }
} finally { $archive.Dispose() }
$productArchive = [IO.Compression.ZipFile]::OpenRead($artifacts.classesJar.path)
try {
    $productClassNames = @($productArchive.Entries | Where-Object { $_.FullName.EndsWith('.class',[StringComparison]::Ordinal) } | ForEach-Object FullName)
    if ($productClassNames.Count -le 0 -or @($productClassNames | Select-Object -Unique).Count -ne $productClassNames.Count) { throw 'Product class inventory is empty or ambiguous.' }
} finally { $productArchive.Dispose() }
$build = if ([string]::IsNullOrEmpty($OutputDirectory)) { Join-Path $root 'build' } else { [IO.Path]::GetFullPath($OutputDirectory) }
if ($Profile -ceq 'MultiReference') {
    if ([string]::IsNullOrEmpty($OutputDirectory)) { throw 'MultiReference requires an explicit fresh owned C: qualification root.' }
    $build = Resolve-MultiReferenceQualificationPath $build
} elseif ($Profile -ceq 'Detached') {
    if ([string]::IsNullOrEmpty($OutputDirectory)) { throw 'Detached requires an explicit fresh owned C: qualification root.' }
    $build = Resolve-DetachedQualificationPath $build
}
if (![string]::IsNullOrEmpty($OutputDirectory)) {
    if (![IO.Path]::IsPathFullyQualified($OutputDirectory) -or (Test-Path -LiteralPath $build)) { throw 'An explicit fresh absolute qualification root is required.' }
    $ancestor = [IO.DirectoryInfo]::new($build).Parent
    while ($null -ne $ancestor) { if ($ancestor.Exists -and ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Qualification-root reparse ancestor.' }; $ancestor = $ancestor.Parent }
}
if (Test-Path -LiteralPath "$build/consumer-inputs.json") { throw 'Prepared inputs exist. Preserve this preparation; explicitly move the useful build directory before creating a successor.' }
$sourceManifestPath = if ($Profile -ceq 'MultiReference') { "$repo/verification/test-inputs/multireference/source-manifest.json" } elseif ($Profile -ceq 'Detached') { "$repo/verification/test-inputs/detached/source-manifest.json" } elseif ($Profile -ceq 'Enveloping') { "$repo/verification/test-inputs/enveloping/source-manifest.json" } else { "$repo/verification/test-inputs/source-manifest.json" }
$sourceManifest = Get-Content -LiteralPath $sourceManifestPath -Raw | ConvertFrom-Json -AsHashtable
if ($Profile -ceq 'MultiReference') {
    if ($sourceManifest.schema -cne 'multireference-public-source-inputs-v1' -or $sourceManifest.friendCoreAllowed -isnot [bool] -or $sourceManifest.friendCoreAllowed -or $sourceManifest.sourceCount -ne 34) { throw 'Public no-friend multi-reference source provenance is missing.' }
} elseif ($Profile -ceq 'Detached') {
    if ($sourceManifest.schema -cne 'detached-public-source-inputs-v1' -or $sourceManifest.friendCoreAllowed -isnot [bool] -or $sourceManifest.friendCoreAllowed -or $sourceManifest.sourceCount -ne 24) { throw 'Public no-friend detached source provenance is missing.' }
} elseif ($Profile -ceq 'Enveloping') {
    if ($sourceManifest.schema -cne 'enveloping-public-source-inputs-v1' -or $sourceManifest.friendCoreAllowed -ne $false -or $sourceManifest.sourceCount -ne 8) { throw 'Public no-friend enveloping source provenance is missing.' }
} elseif ($sourceManifest.schema -cne 'verification-source-manifest-v1' -or $sourceManifest.license -cne 'Apache-2.0') { throw 'Shared caller provenance is missing.' }
$selectionName = if ($Profile -ceq 'MultiReference') { 'multireference-source-selection.json' } elseif ($Profile -ceq 'Detached') { 'detached-source-selection.json' } elseif ($Profile -ceq 'Enveloping') { 'enveloping-source-selection.json' } else { 'source-selection.json' }
$selection = Get-Content "$root/$selectionName" -Raw | ConvertFrom-Json -AsHashtable
$paths = @($selection.sharedSources) + @($selection.consumerSources)
$sourceCount = if ($Profile -ceq 'MultiReference') { 34 } elseif ($Profile -ceq 'Detached') { 29 } elseif ($Profile -ceq 'Enveloping') { 13 } else { 24 }
if ($paths.Count -ne $sourceCount -or @($paths | Select-Object -Unique).Count -ne $sourceCount) { throw 'Exact selected caller source membership differs.' }
$sourceStage = Join-Path $build 'staged-source'
if (Test-Path -LiteralPath $sourceStage) { throw 'Source staging exists.' }
$mapping = @(foreach ($path in $paths) {
    if ($path -cnotmatch '^(verification/src/(?:main|enveloping|detached|multireference)/kotlin|development/android-verification/src/main/kotlin)/(.+[.]kt)$') { throw 'Unexpected caller source path.' }
    $relative = $Matches[2]
    $origin = Get-FileRecord (Join-Path $repo $path)
    if ($path.StartsWith('verification/',[StringComparison]::Ordinal)) {
        $declared = @($sourceManifest.sources | Where-Object path -CEQ $path)
        if ($declared.Count -ne 1 -or $declared[0].sha256 -cne $origin.sha256) { throw 'Shared source differs from its public provenance manifest.' }
    }
    $stagedPath = Join-Path $sourceStage $relative
    if (Test-Path -LiteralPath $stagedPath) { throw 'Duplicate staged source.' }
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $stagedPath))
    [IO.File]::Copy($origin.path, $stagedPath)
    $staged = Get-FileRecord $stagedPath
    if ($origin.sha256 -cne $staged.sha256) { throw 'Source stage differs.' }
    @{ origin = $origin; staged = $staged }
})
$interopProvenancePath = "$repo/verification/test-inputs/ecdsa-interop/provenance.json"
$interopProvenance = Get-Content -LiteralPath $interopProvenancePath -Raw | ConvertFrom-Json -AsHashtable
if ($interopProvenance.license -cne 'Apache-2.0' -or @($interopProvenance.fixtures).Count -ne 18) { throw 'Interop fixture provenance differs.' }
foreach ($notice in $interopProvenance.notices) { $null = Get-FileRecord "$repo/verification/test-inputs/ecdsa-interop/$notice" }
$assets = @(foreach ($index in 1..18) {
    foreach ($name in @('signedinfo.c14n','public-key.x509','signature.xml-raw','signature.der')) {
        $relative = 'IR' + $index.ToString('D3') + '/' + $name
        $record = Get-FileRecord "$repo/verification/test-inputs/ecdsa-interop/$relative"
        if ($record.bytes -le 0 -or $record.bytes -gt 8192) { throw 'Interop input exceeds the bound.' }
        $declaredFixture = @($interopProvenance.fixtures | Where-Object id -CEQ ('IR' + $index.ToString('D3')))
        if ($declaredFixture.Count -ne 1) { throw 'Unknown licensed fixture identity.' }
        $declaredBlob = @($declaredFixture[0].blobs | Where-Object name -CEQ $name)
        if ($declaredBlob.Count -ne 1 -or $declaredBlob[0].sha256 -cne $record.sha256 -or $declaredBlob[0].bytes -ne $record.bytes) { throw 'Interop blob differs from its public provenance.' }
        $record.asset = 'interop/' + $relative
        $record
    }
})
foreach ($pair in @(
    @('engine','verification/test-inputs/matrices/ecdsa-engine167.json'),
    @('codec','verification/test-inputs/matrices/ecdsa-codec165.json'),
    @('android','development/android-verification/android-matrix.json')
)) {
    $record = Get-FileRecord (Join-Path $repo $pair[1])
    if ($record.bytes -le 0 -or $record.bytes -gt 131072) { throw 'Matrix exceeds the bound.' }
    $record.asset = $pair[0] + '-matrix.json'
    $assets += $record
}
$binding = [ordered]@{
    schema = 'ecdsa-engine-android-runtime-v1'; coordinate = $producer.coordinate
    aarSha256 = $artifacts.aar.sha256; classesJarSha256 = $artifacts.classesJar.sha256
    engineMatrixSha256 = ($assets | Where-Object asset -CEQ 'engine-matrix.json').sha256
    codecMatrixSha256 = ($assets | Where-Object asset -CEQ 'codec-matrix.json').sha256
    androidMatrixSha256 = ($assets | Where-Object asset -CEQ 'android-matrix.json').sha256
    assetSha256 = [ordered]@{}
}
foreach ($asset in $assets) { $binding.assetSha256[$asset.asset] = $asset.sha256 }
$hostBinding = $null
if ($Profile -ceq 'MultiReference') {
    $multiReference = & "$root/Prepare-MultiReferenceInputs.ps1" -ArtifactManifest $manifestPath -RepoRoot $repo -PairedFixtureDirectory $PairedFixtureDirectory -ExpectedObservations $ExpectedObservations -HostInputsManifest $HostInputsManifest -HostControllerReceipt $HostControllerReceipt -SourceMappings $mapping
    $assets = @($multiReference.assets)
    $binding = $multiReference.binding
    $hostBinding = $multiReference.hostBinding
} elseif ($Profile -ceq 'Detached') {
    $detached = & "$root/Prepare-DetachedInputs.ps1" -ArtifactManifest $manifestPath -RepoRoot $repo -PairedFixtureDirectory $PairedFixtureDirectory -ExpectedObservations $ExpectedObservations -HostInputsManifest $HostInputsManifest -HostControllerReceipt $HostControllerReceipt -SourceMappings $mapping
    $assets = @($detached.assets)
    $binding = $detached.binding
    $hostBinding = $detached.hostBinding
} elseif ($Profile -ceq 'Enveloping') {
    $enveloping = & "$root/Prepare-EnvelopingInputs.ps1" -ArtifactManifest $manifestPath -RepoRoot $repo -PairedFixtureDirectory $PairedFixtureDirectory -ExpectedObservations $ExpectedObservations -HostInputsManifest $HostInputsManifest -HostControllerReceipt $HostControllerReceipt -SourceMappings $mapping
    $assets = @($enveloping.assets)
    $binding = $enveloping.binding
    $hostBinding = $enveloping.hostBinding
} elseif ($assets.Count -ne 75) { throw 'Expected 75 bounded data assets.' }
Write-NewJson "$build/runtime-binding.json" $binding
$globalMetadataPath = "$root/gradle/verification-metadata.xml"
$metadataBase = if ($isPublicProfile -and (Test-Path -LiteralPath $globalMetadataPath)) { $globalMetadataPath } else { "$repo/gradle/verification-metadata.xml" }
$metadata = [xml](Get-Content -LiteralPath $metadataBase -Raw)
$oldMetadataPins = @($metadata.DocumentElement.components.component | ForEach-Object { $component = $_; foreach ($artifact in $component.SelectNodes('*')) { foreach ($pin in $artifact.SelectNodes('*')) { $component.GetAttribute('group')+':'+$component.GetAttribute('name')+':'+$component.GetAttribute('version')+'|'+$artifact.GetAttribute('name')+'|'+$pin.LocalName+'|'+$pin.GetAttribute('value') } } })
$namespace = $metadata.DocumentElement.NamespaceURI
$components = $metadata.DocumentElement.components
function Add-Pin([string]$Coordinate, [string]$Name, [string]$Hash, [string]$Origin) {
    $parts = $Coordinate.Split(':')
    $component = @($components.component | Where-Object { $_.group -ceq $parts[0] -and $_.name -ceq $parts[1] -and $_.version -ceq $parts[2] })
    if ($component.Count -gt 1) { throw 'Duplicate verification component.' }
    if ($component.Count -eq 0) {
        $node = $metadata.CreateElement('component', $namespace)
        $node.SetAttribute('group', $parts[0]); $node.SetAttribute('name', $parts[1]); $node.SetAttribute('version', $parts[2])
        [void]$components.AppendChild($node)
    } else { $node = $component[0] }
    $existing = @($node.SelectNodes('*') | Where-Object { $_.GetAttribute('name') -ceq $Name })
    if ($existing.Count -gt 1) { throw 'Duplicate verification artifact.' }
    if ($existing.Count -eq 1) {
        $checksums = @($existing[0].SelectNodes('*'))
        if ($checksums.Count -ne 1 -or $checksums[0].GetAttribute('value') -cne $Hash) { throw 'Existing verification pin differs; review producer/source changes.' }
        return
    }
    $artifact = $metadata.CreateElement('artifact', $namespace); $artifact.SetAttribute('name', $Name)
    $checksum = $metadata.CreateElement('sha256', $namespace); $checksum.SetAttribute('value', $Hash); $checksum.SetAttribute('origin', $Origin)
    [void]$artifact.AppendChild($checksum); [void]$node.AppendChild($artifact)
}
# Google Maven's application marker, independently publisher/cache verified; no network enrollment.
Add-Pin 'com.android.application:com.android.application.gradle.plugin:9.5.0-rc02' 'com.android.application.gradle.plugin-9.5.0-rc02.pom' '7ead54e296e6f1a0edfac3d01c58e56787663fc6002f7ed20842d9b1a59cb520' 'Google Maven application marker, independently verified publisher bytes'
foreach ($entry in $publications) { Add-Pin $entry.coordinate ([IO.Path]::GetFileName($entry.path)) $entry.sha256 'Exact current normal publication; verified producer manifest' }
$verificationPath = if ($isPublicProfile) { "$build/gradle/verification-metadata.xml" } else { $globalMetadataPath }
[void][IO.Directory]::CreateDirectory((Split-Path -Parent $verificationPath))
if (Test-Path -LiteralPath $verificationPath) { throw 'Consumer verification metadata exists; preserve the previous preparation.' }
$newMetadataPins = @($metadata.DocumentElement.components.component | ForEach-Object { $component = $_; foreach ($artifact in $component.SelectNodes('*')) { foreach ($pin in $artifact.SelectNodes('*')) { $component.GetAttribute('group')+':'+$component.GetAttribute('name')+':'+$component.GetAttribute('version')+'|'+$artifact.GetAttribute('name')+'|'+$pin.LocalName+'|'+$pin.GetAttribute('value') } } })
foreach ($pin in $oldMetadataPins) { if ($pin -cnotin $newMetadataPins) { throw 'An existing dependency-verification pin changed.' } }
$metadata.Save($verificationPath)
if ($isPublicProfile) {
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $globalMetadataPath))
    $beforeGlobal = if (Test-Path -LiteralPath $globalMetadataPath) { Get-FileRecord $globalMetadataPath } else { $null }
    if ($null -ne $beforeGlobal) { [IO.File]::Copy($globalMetadataPath,"$build/global-verification-metadata.before.xml") }
    [IO.File]::Copy($verificationPath,$globalMetadataPath,$true)
    if ((Get-Sha256 $verificationPath) -cne (Get-Sha256 $globalMetadataPath)) { throw 'The active Gradle verification file differs from the bound profile snapshot.' }
    Write-NewJson "$build/dependency-pin-merge.json" @{ before=$beforeGlobal; after=(Get-FileRecord $globalMetadataPath); profileSnapshot=(Get-FileRecord $verificationPath); oldPinsRetained=$oldMetadataPins.Count; newPinsAdded=$newMetadataPins.Count-$oldMetadataPins.Count; oldPinsChanged=0; nativeExecuted=$false }
}
$prepared = @{
    schema = 'kxs-android-consumer-inputs-v1'; coordinate = $producer.coordinate; repository = $repository
    profile = $Profile; friendCoreAllowed = ($Profile -ceq 'EcdsaEngine'); sourceCount = $sourceCount
    producerManifest = (Get-FileRecord $manifestPath); publications = $publications
    sharedSourceManifest = (Get-FileRecord $sourceManifestPath); interopProvenance = (Get-FileRecord $interopProvenancePath)
    aarPath = $artifacts.aar.path; aarSha256 = $artifacts.aar.sha256
    friendClassesJar = $artifacts.classesJar.path; friendClassesJarSha256 = $artifacts.classesJar.sha256
    productClassFiles = $productClassNames.Count
    sourceStageRoot = $sourceStage; sourceOriginMap = $mapping; sources = @($mapping.staged)
    assets = $assets; runtimeBinding = (Get-FileRecord "$build/runtime-binding.json")
    expectedEngineObservations = (Get-FileRecord "$repo/verification/test-inputs/matrices/ecdsa-engine167-expected.json")
    dependencyVerification = (Get-FileRecord $verificationPath)
    globalDependencyVerification = (Get-FileRecord $globalMetadataPath); qualificationRoot = $build
    productionSourcesCompiledInConsumer = $false; testsUseActualAarOnly = $true
    hostBinding = $hostBinding
    androidExecution = 'NEX'; quality = 'NEX'; releaseQualified = $false
}
if ($isPublicProfile) {
    $locks = @{}
    foreach ($moduleName in @('app','bridge')) {
        $originalPath = "$root/$moduleName/gradle.lockfile"
        $original = [IO.File]::ReadAllText($originalPath)
        $pattern = '(?m)^'+[regex]::Escape(($producer.coordinate.Split(':')[0..1] -join ':'))+':[^=\r\n]+(?==)'
        $matches = [regex]::Matches($original,$pattern)
        if (($moduleName -ceq 'app' -and $matches.Count -ne 1) -or ($moduleName -ceq 'bridge' -and $matches.Count -ne 0)) { throw 'Unexpected original core-coordinate lock inventory.' }
        $derived = [regex]::Replace($original,$pattern,$producer.coordinate)
        $destination = "$build/locks/$moduleName.lockfile"
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $destination))
        [IO.File]::WriteAllText($destination,$derived,[Text.UTF8Encoding]::new($false))
        $locks[$moduleName] = @{ original=(Get-FileRecord $originalPath); derived=(Get-FileRecord $destination); coreCoordinateChanges=$matches.Count; allOtherLinesUnchanged=$true; writeLocksUsed=$false }
    }
    $prepared.profileLocks = $locks
    Write-NewJson "$build/profile-lock-derivation.json" $locks
}
Write-NewJson "$build/consumer-inputs.json" $prepared
& "$root/tools/Test-AssetNames.ps1" -PreparedInputs "$build/consumer-inputs.json"
@{ prepared = $true; profile = $Profile; sources = $sourceCount; dataAssets = $assets.Count; apkAssets = $assets.Count + 1; nativeExecuted = $false; inputs = (Get-FileRecord "$build/consumer-inputs.json") } | ConvertTo-Json -Depth 8
