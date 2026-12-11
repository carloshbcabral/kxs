#requires -Version 7.6
param([Alias('Download')][switch]$AllowNetwork)
. (Join-Path $PSScriptRoot 'Common.ps1')
$manifest=Read-ToolJson (Join-Path $PSScriptRoot 'source-manifest.json')
$profile=Read-ToolJson (Join-Path $PSScriptRoot 'manifest.json')
$packaging=Read-ToolJson (Join-Path $PSScriptRoot 'analysis-api-packaging.json')
$cache=Join-Path $script:DetektSharedHome 'cache'
[IO.Directory]::CreateDirectory($cache)|Out-Null
function Get-PinnedDownload([string]$Path,[string]$Url,[string]$Hash){if(!(Test-Path -LiteralPath $Path)){if(!$AllowNetwork){throw ('Pinned cache input absent; rerun Prepare.ps1 -AllowNetwork: '+[IO.Path]::GetFileName($Path))};$temporary=$Path+'.download';if(Test-Path -LiteralPath $temporary){throw 'Preserve a prior incomplete download'};Invoke-WebRequest -Uri $Url -OutFile $temporary;if((Get-ToolHash $temporary) -cne $Hash){throw 'Publisher download checksum differs'};Move-Item -LiteralPath $temporary -Destination $Path};if((Get-ToolHash $Path) -cne $Hash){throw 'Pinned cache checksum differs'}}
$archive=Join-Path $cache 'migration-head.zip'
Get-PinnedDownload $archive $manifest.archiveUrl $manifest.upstreamArchiveSha256
$sourceParent=Join-Path $script:DetektHome 'source'
$source=Join-Path $sourceParent $manifest.archiveRoot
if(!(Test-Path -LiteralPath $source)){
 [IO.Directory]::CreateDirectory($sourceParent)|Out-Null
 $zip=[IO.Compression.ZipFile]::OpenRead($archive)
 try{foreach($entry in $zip.Entries){$null=Assert-ToolPath $sourceParent $entry.FullName}}finally{$zip.Dispose()}
 [IO.Compression.ZipFile]::ExtractToDirectory($archive,$sourceParent)
 foreach($override in $profile.overrides){$path=Assert-ToolPath $source $override.file;if((Get-ToolHash $path) -cne $override.originalUpstreamSha256){throw 'Original upstream override identity differs'};Copy-ToolFile (Assert-ToolPath (Join-Path $PSScriptRoot 'source-overrides') $override.file) $path $override.overrideSha256}
 foreach($record in $manifest.buildProfileDelta){$target=Assert-ToolPath $source $record.path;if($null -ne $record.before -and (Get-ToolHash $target) -cne $record.before){throw 'Original build configuration identity differs'};Copy-ToolFile (Assert-ToolPath (Join-Path $PSScriptRoot 'build-overrides') $record.path) $target $record.after}
 foreach($record in $manifest.locks){Copy-ToolFile (Assert-ToolPath (Join-Path $PSScriptRoot 'locks') $record.file) (Assert-ToolPath $source $record.file) $record.sha256}
}
Assert-SourceTree $source $manifest
foreach($record in $manifest.bootstrap){if(Test-Path -LiteralPath (Assert-ToolPath (Join-Path $script:DetektSharedHome 'bootstrap-repository') $record.file)){if((Get-ToolHash (Assert-ToolPath (Join-Path $script:DetektSharedHome 'bootstrap-repository') $record.file)) -cne $record.sha256){throw 'Shared immutable bootstrap changed'};continue};Copy-ToolFile (Assert-ToolPath (Join-Path $PSScriptRoot 'bootstrap-repository') $record.file) (Assert-ToolPath (Join-Path $script:DetektSharedHome 'bootstrap-repository') $record.file) $record.sha256}
$original=Join-Path $cache 'kotlin-analysis-api-implementation-original.jar'
Get-PinnedDownload $original $packaging.originalJarUrl $packaging.originalJarSha256
$repository=Join-Path $script:DetektSharedHome 'private-maven-dev10/local/kotlinxmlsigner/qualification/kotlin-analysis-api-implementation-local-mr/0.1.0.0-dev-10-local.1'
[IO.Directory]::CreateDirectory($repository)|Out-Null
$jar=Join-Path $repository 'kotlin-analysis-api-implementation-local-mr-0.1.0.0-dev-10-local.1.jar'
if(!(Test-Path -LiteralPath $jar)){& (Join-Path $PSScriptRoot 'New-AnalysisApiDerivative.ps1') -OriginalJar $original -OutputJar $jar}
if((Get-ToolHash $jar) -cne $packaging.derivedJarSha256){throw 'Manifest-only derivative checksum differs'}
if(!(Test-Path -LiteralPath (Join-Path $repository 'kotlin-analysis-api-implementation-local-mr-0.1.0.0-dev-10-local.1.pom'))){Copy-ToolFile (Join-Path $PSScriptRoot 'analysis-api-derived.pom') (Join-Path $repository 'kotlin-analysis-api-implementation-local-mr-0.1.0.0-dev-10-local.1.pom') $packaging.derivedPomSha256}
if((Get-ToolHash (Join-Path $repository 'kotlin-analysis-api-implementation-local-mr-0.1.0.0-dev-10-local.1.pom')) -cne $packaging.derivedPomSha256){throw 'Shared derivative POM changed'}
Write-ToolJson (Join-Path $script:DetektHome 'prepared.json') @{schema='prepared-detekt-source-v1';sourceManifestSha256=(Get-ToolHash (Join-Path $PSScriptRoot 'source-manifest.json'));source=$source;sourceFiles=$manifest.files.Count;sourceAdaptations=35;JVMExecuted=$false;built=$false;integrationQualified=$false}
Write-Output 'Exact source/build profile, immutable bootstrap and manifest-only Analysis API prepared; no JVM was started.'
