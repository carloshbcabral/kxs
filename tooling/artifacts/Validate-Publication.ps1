param(
    [Parameter(Mandatory)][string]$ModulePath,
    [Parameter(Mandatory)][string]$PomPath,
    [string]$ArtifactDirectory = (Split-Path -Parent ([IO.Path]::GetFullPath($ModulePath))),
    [string[]]$DiagnosticPaths = @(),
    [string]$OutputPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath('../..',$PSScriptRoot)
$contractPath = Join-Path $PSScriptRoot 'publication-contract.json'
$contract = Get-Content -LiteralPath $contractPath -Raw | ConvertFrom-Json -AsHashtable
function Require([bool]$Condition,[string]$Code) { if (!$Condition) { throw $Code } }
function Record([string]$Path) { @{ path = [IO.Path]::GetFullPath($Path); bytes = (Get-Item -LiteralPath $Path).Length; sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() } }
function Exact-Keys($Value,[string[]]$Keys,[string]$Code) {
    Require ($Value -is [Collections.IDictionary]) $Code
    Require ($Value.Count -eq $Keys.Count -and @($Value.Keys | Where-Object { $_ -cnotin $Keys }).Count -eq 0) $Code
}
function Exact-Set([object[]]$Actual,[object[]]$Expected,[string]$Code) {
    Require ($Actual.Count -eq $Expected.Count) $Code
    Require (@($Actual | Select-Object -Unique).Count -eq $Actual.Count) $Code
    foreach ($entry in $Expected) { Require ($entry -cin $Actual) $Code }
}
Require ($contract.schema -ceq 'kxs-xmlutil-publication-contract-v1') 'CONTRACT_SCHEMA'
Require ((Get-Item -LiteralPath $ModulePath).Length -le 131072 -and (Get-Item -LiteralPath $PomPath).Length -le 131072) 'METADATA_BOUND'
$module = Get-Content -LiteralPath $ModulePath -Raw | ConvertFrom-Json -AsHashtable
Exact-Keys $module @('formatVersion','component','createdBy','variants') 'MODULE_FIELDS'
Require ($module.formatVersion -ceq $contract.formatVersion) 'MODULE_FORMAT'
Exact-Keys $module.component @('group','module','version','attributes') 'COMPONENT_FIELDS'
foreach ($field in @('group','module','version')) { Require ($module.component[$field] -ceq $contract.component[$field]) 'COMPONENT_IDENTITY' }
Exact-Keys $module.component.attributes @('org.gradle.status') 'COMPONENT_ATTRIBUTES'
Require ($module.component.attributes['org.gradle.status'] -ceq 'release') 'COMPONENT_STATUS'
Exact-Keys $module.createdBy @('gradle') 'PRODUCER_FIELDS'
Exact-Keys $module.createdBy.gradle @('version') 'PRODUCER_FIELDS'
Require ($module.createdBy.gradle.version -ceq $contract.gradleVersion) 'PRODUCER_VERSION'
$variants = @($module.variants)
Exact-Set @($variants.name) @('apiElements','runtimeElements','sourcesElements') 'VARIANT_SET'
$artifactRecords = [Collections.Generic.List[object]]::new()
foreach ($variant in $variants) {
    $isSources = $variant.name -ceq 'sourcesElements'
    if ($isSources) {
        Exact-Keys $variant @('name','attributes','files') 'SOURCES_FIELDS'
        Exact-Keys $variant.attributes @('org.gradle.category','org.gradle.dependency.bundling','org.gradle.docstype','org.gradle.usage') 'SOURCES_ATTRIBUTES'
        Require ($variant.attributes['org.gradle.category'] -ceq 'documentation' -and $variant.attributes['org.gradle.docstype'] -ceq 'sources' -and $variant.attributes['org.gradle.usage'] -ceq 'java-runtime') 'SOURCES_ATTRIBUTES'
    } else {
        Exact-Keys $variant @('name','attributes','dependencies','files','capabilities') 'LIBRARY_FIELDS'
        Exact-Keys $variant.attributes @('org.gradle.category','org.gradle.dependency.bundling','org.gradle.jvm.environment','org.gradle.jvm.version','org.gradle.libraryelements','org.gradle.usage','org.jetbrains.kotlin.platform.type') 'LIBRARY_ATTRIBUTES'
        $usage = if ($variant.name -ceq 'apiElements') { 'java-api' } else { 'java-runtime' }
        Require ($variant.attributes['org.gradle.category'] -ceq 'library' -and $variant.attributes['org.gradle.jvm.environment'] -ceq 'standard-jvm' -and $variant.attributes['org.gradle.jvm.version'] -eq $contract.jvmTarget -and $variant.attributes['org.gradle.libraryelements'] -ceq 'jar' -and $variant.attributes['org.gradle.usage'] -ceq $usage -and $variant.attributes['org.jetbrains.kotlin.platform.type'] -ceq 'jvm') 'LIBRARY_ATTRIBUTES'
        $capabilities = @(foreach ($capability in $variant.capabilities) {
            Exact-Keys $capability @('group','name','version') 'CAPABILITY_FIELDS'
            $capability.group + ':' + $capability.name + ':' + $capability.version
        })
        Exact-Set $capabilities @($contract.capabilities) 'CAPABILITY_SET'
        $expectedDependencies = @('org.jetbrains.kotlin:kotlin-stdlib:' + $contract.kotlinVersion)
        if ($variant.name -ceq 'runtimeElements') { $expectedDependencies += 'org.jetbrains.kotlinx:kotlinx-serialization-core:' + $contract.serializationVersion }
        $dependencies = @(foreach ($dependency in $variant.dependencies) {
            Exact-Keys $dependency @('group','module','version') 'DEPENDENCY_FIELDS'
            Exact-Keys $dependency.version @('requires') 'DEPENDENCY_VERSION_FIELDS'
            $dependency.group + ':' + $dependency.module + ':' + $dependency.version.requires
        })
        Exact-Set $dependencies $expectedDependencies 'MODULE_DEPENDENCY_SET'
    }
    Require ($variant.attributes['org.gradle.dependency.bundling'] -ceq 'external') 'BUNDLING'
    $files = @($variant.files)
    Require ($files.Count -eq 1) 'FILE_COUNT'
    $file = $files[0]
    Exact-Keys $file @('name','url','size','sha512','sha256','sha1','md5') 'FILE_FIELDS'
    $suffix = if ($isSources) { '-sources.jar' } else { '.jar' }
    $expectedName = $contract.component.module + '-' + $contract.component.version + $suffix
    Require ($file.name -ceq $expectedName -and $file.url -ceq $expectedName) 'FILE_NAME'
    $path = Join-Path $ArtifactDirectory $expectedName
    Require ((Get-Item -LiteralPath $path).Length -eq $file.size) 'FILE_SIZE'
    foreach ($algorithm in @('SHA512','SHA256','SHA1','MD5')) { Require ((Get-FileHash -LiteralPath $path -Algorithm $algorithm).Hash.ToLowerInvariant() -ceq $file[$algorithm.ToLowerInvariant()]) 'FILE_DIGEST' }
    $archive = [IO.Compression.ZipFile]::OpenRead($path)
    try {
        Require (@($archive.Entries.FullName | Select-Object -Unique).Count -eq $archive.Entries.Count) 'ARCHIVE_DUPLICATES'
        foreach ($pair in @(@('META-INF/LICENSE.xmlutil',"$root/vendor/xmlutil-core/LICENSE"),@('META-INF/kotlinxmlsigner-xmlutil-provenance.properties',"$root/vendor/xmlutil-core/provenance.properties"))) {
            $entries = @($archive.Entries | Where-Object FullName -CEQ $pair[0])
            Require ($entries.Count -eq 1 -and $entries[0].Length -le 131072) 'ARCHIVE_LICENSE_PROVENANCE'
            $stream = $entries[0].Open()
            try { $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant() } finally { $stream.Dispose() }
            Require ($hash -ceq (Get-FileHash -LiteralPath $pair[1] -Algorithm SHA256).Hash.ToLowerInvariant()) 'ARCHIVE_LICENSE_PROVENANCE'
        }
    } finally { $archive.Dispose() }
    $artifactRecords.Add((Record $path))
}
$settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null
$reader = [Xml.XmlReader]::Create([IO.Path]::GetFullPath($PomPath),$settings)
try { $pom = [Xml.XmlDocument]::new(); $pom.XmlResolver = $null; $pom.Load($reader) } finally { $reader.Dispose() }
$ns = [Xml.XmlNamespaceManager]::new($pom.NameTable); $ns.AddNamespace('m','http://maven.apache.org/POM/4.0.0')
Require ($pom.DocumentElement.get_LocalName() -ceq 'project' -and $pom.DocumentElement.NamespaceURI -ceq 'http://maven.apache.org/POM/4.0.0') 'POM_ROOT'
function Child-Text($Node,[string]$Name) {
    $nodes = @($Node.SelectNodes('m:' + $Name,$ns)); Require ($nodes.Count -eq 1) 'POM_REQUIRED_ELEMENT'
    Require (@($nodes[0].SelectNodes('*')).Count -eq 0 -and $nodes[0].Attributes.Count -eq 0) 'POM_SCALAR'
    $nodes[0].InnerText
}
function Exact-Children($Node,[string[]]$Names,[string]$Code) {
    $children = @($Node.SelectNodes('*'))
    Require (@($children | Where-Object NamespaceURI -CNE 'http://maven.apache.org/POM/4.0.0').Count -eq 0) $Code
    Exact-Set @($children | ForEach-Object get_LocalName) $Names $Code
}
$project = $pom.DocumentElement
Exact-Children $project @('modelVersion','groupId','artifactId','version','name','description','licenses','properties','dependencies') 'POM_FIELDS'
Require ((Child-Text $project 'modelVersion') -ceq '4.0.0' -and (Child-Text $project 'groupId') -ceq $contract.component.group -and (Child-Text $project 'artifactId') -ceq $contract.component.module -and (Child-Text $project 'version') -ceq $contract.component.version) 'POM_IDENTITY'
Require ((Child-Text $project 'name') -ceq $contract.pomName -and (Child-Text $project 'description') -ceq $contract.pomDescription) 'POM_DESCRIPTION'
$marker = @($project.ChildNodes | Where-Object { $_.NodeType -eq [Xml.XmlNodeType]::Comment -and $_.Value.Trim() -ceq 'do_not_remove: published-with-gradle-metadata' })
Require ($marker.Count -eq 1) 'POM_GRADLE_MARKER'
$licenses = $project.SelectSingleNode('m:licenses',$ns); Exact-Children $licenses @('license') 'POM_LICENSE_SET'
$license = $licenses.SelectSingleNode('m:license',$ns); Exact-Children $license @('name','url','distribution') 'POM_LICENSE_FIELDS'
foreach ($field in @('name','url','distribution')) { Require ((Child-Text $license $field) -ceq $contract.license[$field]) 'POM_LICENSE_VALUE' }
$properties = $project.SelectSingleNode('m:properties',$ns); Exact-Children $properties @('upstream.coordinate','upstream.commit') 'POM_PROPERTIES'
Require ((Child-Text $properties 'upstream.coordinate') -ceq ($contract.upstream.group + ':core-jvm:' + $contract.upstream.version) -and (Child-Text $properties 'upstream.commit') -ceq $contract.upstream.commit) 'POM_UPSTREAM'
$dependenciesNode = $project.SelectSingleNode('m:dependencies',$ns)
$dependencyNodes = @($dependenciesNode.SelectNodes('m:dependency',$ns))
Require (@($dependenciesNode.SelectNodes('*')).Count -eq $dependencyNodes.Count) 'POM_DEPENDENCY_FIELDS'
$pomDependencies = @(foreach ($dependency in $dependencyNodes) {
    Exact-Children $dependency @('groupId','artifactId','version','scope') 'POM_DEPENDENCY_FIELDS'
    (Child-Text $dependency 'groupId') + ':' + (Child-Text $dependency 'artifactId') + ':' + (Child-Text $dependency 'version') + ':' + (Child-Text $dependency 'scope')
})
Exact-Set $pomDependencies @(('org.jetbrains.kotlin:kotlin-stdlib:' + $contract.kotlinVersion + ':compile'), ('org.jetbrains.kotlinx:kotlinx-serialization-core-jvm:' + $contract.serializationVersion + ':runtime')) 'POM_DEPENDENCY_SET'
. "$root/tooling/detekt-source/Warning-Policy.ps1"
$diagnostics = @(foreach ($path in $DiagnosticPaths) {
    $text = [IO.File]::ReadAllText($path)
    Require (@(Get-EnabledToolWarnings $text).Count -eq 0) 'UNRELATED_WARNING'
    Require ($text -cnotmatch '(?im)pom metadata warnings|Declares capability .+ which cannot be mapped to Maven|^\s*These issues indicate information that is lost') 'UNSUPPRESSED_POM_WARNING'
    Record $path
})
$result = @{
    schema = 'kxs-xmlutil-publication-validation-v1'; passed = $true
    module = (Record $ModulePath); pom = (Record $PomPath); contract = (Record $contractPath)
    artifacts = @($artifactRecords | Sort-Object path -Unique); variants = @('apiElements','runtimeElements','sourcesElements')
    capabilitiesPerLibraryVariant = @($contract.capabilities); apiDependencies = 1; runtimeDependencies = 2; pomDependencies = 2
    pomCapabilitiesRepresentable = $false; gradleModuleCapabilitiesPreserved = $true; publishedWithGradleMetadataMarker = $true
    licenseAndSourceProvenanceVerified = $true; diagnosticFiles = $diagnostics; diagnosticsAssessed = ($DiagnosticPaths.Count -gt 0)
    nativeExecuted = $false; androidExecution = 'NEX'; releaseQualified = $false
}
if ($OutputPath) {
    $full = [IO.Path]::GetFullPath($OutputPath); [void][IO.Directory]::CreateDirectory((Split-Path -Parent $full))
    $stream = [IO.File]::Open($full,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($result | ConvertTo-Json -Depth 30) + "`n"); $stream.Write($bytes) } finally { $stream.Dispose() }
}
$result | ConvertTo-Json -Depth 30
