param(
    [Parameter(Mandatory)][string]$ModulePath,
    [Parameter(Mandatory)][string]$PomPath,
    [Parameter(Mandatory)][string]$DestinationDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath('../..',$PSScriptRoot)
$out = [IO.Path]::GetFullPath($DestinationDirectory)
$ownedRoot = [IO.Path]::GetFullPath("$PSScriptRoot/build/")
$comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
if (!$out.StartsWith($ownedRoot,$comparison) -or (Test-Path -LiteralPath $out)) { throw 'Preserve prior controls; choose a new tooling/artifacts/build directory.' }
$artifactDirectory = Split-Path -Parent ([IO.Path]::GetFullPath($ModulePath))
$moduleText = Get-Content -LiteralPath $ModulePath -Raw
$pomText = Get-Content -LiteralPath $PomPath -Raw
function Node($Context,[string]$Path) {
    $ns = [Xml.XmlNamespaceManager]::new($Context.pom.NameTable); $ns.AddNamespace('m','http://maven.apache.org/POM/4.0.0')
    $Context.pom.SelectSingleNode($Path,$ns)
}
function Add-Element($Context,$Parent,[string]$Name,[string]$Text) {
    $child = $Context.pom.CreateElement($Name,'http://maven.apache.org/POM/4.0.0'); $child.InnerText = $Text; [void]$Parent.AppendChild($child)
}
# The complete shared matrix is defined before any control runs. Each changes one acceptance condition.
$recipes = @(
    @{id='P01';error='CAPABILITY_SET';mutate={param($c) $c.module.variants[0].capabilities=@($c.module.variants[0].capabilities|Select-Object -Skip 1)}},
    @{id='P02';error='CAPABILITY_SET';mutate={param($c) $c.module.variants[1].capabilities=@($c.module.variants[1].capabilities|Select-Object -SkipLast 1)}},
    @{id='P03';error='CAPABILITY_SET';mutate={param($c) $c.module.variants[0].capabilities+=@{group='extra';name='capability';version='1'}}},
    @{id='P04';error='CAPABILITY_SET';mutate={param($c) $c.module.variants[1].capabilities[0].version='1.0.2.2'}},
    @{id='P05';error='CAPABILITY_SET';mutate={param($c) $c.module.variants[0].capabilities[1]=$c.module.variants[0].capabilities[0]}},
    @{id='P06';error='CAPABILITY_FIELDS';mutate={param($c) $c.module.variants[0].capabilities[0].unexpected='extra'}},
    @{id='P07';error='MODULE_DEPENDENCY_SET';mutate={param($c) $c.module.variants[0].dependencies=@()}},
    @{id='P08';error='MODULE_DEPENDENCY_SET';mutate={param($c) $c.module.variants[1].dependencies=@($c.module.variants[1].dependencies|Select-Object -First 1)}},
    @{id='P09';error='MODULE_DEPENDENCY_SET';mutate={param($c) $c.module.variants[0].dependencies+=@{group='extra';module='dependency';version=@{requires='1'}}}},
    @{id='P10';error='MODULE_DEPENDENCY_SET';mutate={param($c) $c.module.variants[0].dependencies[0].version.requires='2.4.20'}},
    @{id='P11';error='MODULE_DEPENDENCY_SET';mutate={param($c) $c.module.variants[1].dependencies[1].version.requires='1.11.0'}},
    @{id='P12';error='DEPENDENCY_VERSION_FIELDS';mutate={param($c) $c.module.variants[0].dependencies[0].version.strictly='2.4.21'}},
    @{id='P13';error='DEPENDENCY_FIELDS';mutate={param($c) $c.module.variants[0].dependencies[0].excludes=@(@{group='any';module='any'})}},
    @{id='P14';error='LIBRARY_FIELDS';mutate={param($c) $c.module.variants[1].dependencyConstraints=@()}},
    @{id='P15';error='VARIANT_SET';mutate={param($c) $c.module.variants=@($c.module.variants|Select-Object -First 2)}},
    @{id='P16';error='VARIANT_SET';mutate={param($c) $c.module.variants+=@{name='unexpectedVariant'}}},
    @{id='P17';error='LIBRARY_ATTRIBUTES';mutate={param($c) $c.module.variants[0].attributes['org.gradle.jvm.version']=17}},
    @{id='P18';error='LIBRARY_ATTRIBUTES';mutate={param($c) $c.module.variants[1].attributes.unexpected='attribute'}},
    @{id='P19';error='SOURCES_FIELDS';mutate={param($c) $c.module.variants[2].capabilities=@()}},
    @{id='P20';error='FILE_NAME';mutate={param($c) $c.module.variants[0].files[0].url='../escape.jar'}},
    @{id='P21';error='FILE_SIZE';mutate={param($c) $c.module.variants[0].files[0].size++}},
    @{id='P22';error='FILE_DIGEST';mutate={param($c) $c.module.variants[0].files[0].sha256=('0'*64)}},
    @{id='P23';error='COMPONENT_IDENTITY';mutate={param($c) $c.module.component.group='wrong.group'}},
    @{id='P24';error='PRODUCER_VERSION';mutate={param($c) $c.module.createdBy.gradle.version='9.9.0'}},
    @{id='P25';error='POM_DEPENDENCY_SET';mutate={param($c) $node=Node $c '/m:project/m:dependencies/m:dependency[1]';[void]$node.ParentNode.RemoveChild($node)}},
    @{id='P26';error='POM_DEPENDENCY_SET';mutate={param($c) $node=Node $c '/m:project/m:dependencies/m:dependency[1]';[void]$node.ParentNode.AppendChild($node.CloneNode($true))}},
    @{id='P27';error='POM_DEPENDENCY_SET';mutate={param($c) (Node $c '/m:project/m:dependencies/m:dependency[1]/m:scope').InnerText='runtime'}},
    @{id='P28';error='POM_DEPENDENCY_SET';mutate={param($c) (Node $c '/m:project/m:dependencies/m:dependency[2]/m:version').InnerText='1.11.0'}},
    @{id='P29';error='POM_DEPENDENCY_SET';mutate={param($c) (Node $c '/m:project/m:dependencies/m:dependency[2]/m:artifactId').InnerText='kotlinx-serialization-core'}},
    @{id='P30';error='POM_DEPENDENCY_FIELDS';mutate={param($c) Add-Element $c (Node $c '/m:project/m:dependencies/m:dependency[1]') 'optional' 'true'}},
    @{id='P31';error='POM_LICENSE_VALUE';mutate={param($c) (Node $c '/m:project/m:licenses/m:license/m:name').InnerText='Unreviewed license'}},
    @{id='P32';error='POM_LICENSE_SET';mutate={param($c) $node=Node $c '/m:project/m:licenses/m:license';[void]$node.ParentNode.AppendChild($node.CloneNode($true))}},
    @{id='P33';error='POM_GRADLE_MARKER';mutate={param($c) $node=@($c.pom.DocumentElement.ChildNodes|Where-Object {$_.NodeType -eq [Xml.XmlNodeType]::Comment -and $_.Value.Contains('do_not_remove:')})[0];[void]$node.ParentNode.RemoveChild($node)}},
    @{id='P34';error='POM_GRADLE_MARKER';mutate={param($c) $node=@($c.pom.DocumentElement.ChildNodes|Where-Object {$_.NodeType -eq [Xml.XmlNodeType]::Comment -and $_.Value.Contains('do_not_remove:')})[0];[void]$node.ParentNode.AppendChild($node.CloneNode($true))}},
    @{id='P35';error='POM_UPSTREAM';mutate={param($c) (Node $c '/m:project/m:properties/m:upstream.commit').InnerText=('0'*40)}},
    @{id='P36';error='POM_FIELDS';mutate={param($c) Add-Element $c $c.pom.DocumentElement 'capabilities' 'POM_HAS_NO_SUCH_MODEL'}},
    @{id='P37';error='UNRELATED_WARNING';mutate={param($c) $c.log='WARNING: unrelated runtime warning'}},
    @{id='P38';error='UNRELATED_WARNING';mutate={param($c) $c.log='Kotlin does not yet support 27 JDK target, falling back to Kotlin JVM_26 JVM target'}},
    @{id='P39';error='UNRELATED_WARNING';mutate={param($c) $c.log='Deprecated Gradle features were used in this build, making it incompatible with Gradle 10.'}},
    @{id='P40';error='UNSUPPRESSED_POM_WARNING';mutate={param($c) $c.log="Maven publication 'corrected' pom metadata warnings (silence with 'suppressPomMetadataWarningsFor(variant)'):"}},
    @{id='P41';error='UNSUPPRESSED_POM_WARNING';mutate={param($c) $c.log='      - Declares capability unrelated:extra:1 which cannot be mapped to Maven'}},
    @{id='P42';error='MODULE_DEPENDENCY_SET';mutate={param($c) $c.module.variants[1].dependencies[1].module='kotlinx-serialization-core-jvm'}}
)
[void][IO.Directory]::CreateDirectory($out)
[IO.File]::WriteAllText("$out/clean.log",'BUILD SUCCESSFUL')
$positive = (& "$PSScriptRoot/Validate-Publication.ps1" -ModulePath $ModulePath -PomPath $PomPath -DiagnosticPaths @("$out/clean.log") | Out-String) | ConvertFrom-Json -AsHashtable
if (!$positive.passed -or !$positive.diagnosticsAssessed) { throw 'Real published metadata positive control did not pass.' }
$rows = @(foreach ($recipe in $recipes) {
    $case = Join-Path $out $recipe.id; [void][IO.Directory]::CreateDirectory($case)
    $context = @{ module = ($moduleText | ConvertFrom-Json -AsHashtable); pom = [xml]$pomText; log = 'BUILD SUCCESSFUL' }
    $null = & $recipe.mutate $context
    [IO.File]::WriteAllText("$case/input.module",($context.module | ConvertTo-Json -Depth 60)+"`n")
    [IO.File]::WriteAllText("$case/input.pom",$context.pom.OuterXml)
    [IO.File]::WriteAllText("$case/diagnostic.log",$context.log)
    $errorCode = $null
    try { $null = & "$PSScriptRoot/Validate-Publication.ps1" -ModulePath "$case/input.module" -PomPath "$case/input.pom" -ArtifactDirectory $artifactDirectory -DiagnosticPaths @("$case/diagnostic.log") } catch { $errorCode = $_.Exception.Message }
    if ($errorCode -cne $recipe.error) { throw "Unexpected diagnostic for $($recipe.id): $errorCode; expected $($recipe.error)" }
    @{ id = $recipe.id; rejected = $true; diagnostic = $errorCode }
})
$result = @{ schema = 'kxs-xmlutil-publication-controls-v1'; passed = $true; positive = $positive; negativeCount = $rows.Count; allRejected = $true; cases = $rows; nativeExecuted = $false; scope = 'IO_METADATA_AND_DIAGNOSTIC_CONTROLS_ONLY'; releaseQualified = $false }
[IO.File]::WriteAllText("$out/result.json",($result | ConvertTo-Json -Depth 40)+"`n",[Text.UTF8Encoding]::new($false))
$result | ConvertTo-Json -Depth 40
