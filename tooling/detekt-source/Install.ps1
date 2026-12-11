param([Parameter(Mandatory)][ValidatePattern('^attempt-[0-9]{3}$')][string]$ConstructionAttempt,[Parameter(Mandatory)][ValidatePattern('^attempt-[0-9]{3}$')][string]$InstallAttempt)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Contract.ps1')
. (Join-Path $PSScriptRoot 'Warning-Policy.ps1')
$packageHash=Assert-ToolPackage
$manifest=Read-ToolJson (Join-Path $PSScriptRoot 'source-manifest.json')
$profile=Read-ToolJson (Join-Path $PSScriptRoot 'manifest.json')
$lock=Read-ToolJson (Join-Path $PSScriptRoot 'runtime-lock.json')
Assert-ReferenceRuntime $lock $profile.qualifiedRuntimeOrderSha256
$source=Join-Path $script:DetektHome ('source/'+$manifest.archiveRoot)
Assert-SourceTree $source $manifest
$construction=Join-Path $script:DetektHome ('construction/'+$ConstructionAttempt)
$snapshotPath=Join-Path $construction 'artifacts.json';$receiptPath=Join-Path $construction 'artifact-snapshot-receipt.json'
$snapshotReceipt=Read-ToolJson $receiptPath
if($snapshotReceipt.nativeConstructionExit -ne 0 -or $snapshotReceipt.packageManifestSha256 -cne $packageHash -or $snapshotReceipt.sourceManifestSha256 -cne (Get-ToolHash (Join-Path $PSScriptRoot 'source-manifest.json'))){throw 'Construction package/source/native snapshot differs'}
foreach($entry in @(@{file='command.json';hash=$snapshotReceipt.commandSha256},@{file='build.log';hash=$snapshotReceipt.logSha256},@{file='terminal.json';hash=$snapshotReceipt.terminalSha256},@{file='artifacts.json';hash=$snapshotReceipt.artifactsSha256})){if((Get-ToolHash (Join-Path $construction $entry.file)) -cne $entry.hash){throw 'Construction snapshot binding differs'}}
$command=Read-ToolJson (Join-Path $construction 'command.json');$terminal=Read-ToolJson (Join-Path $construction 'terminal.json')
if(!$terminal.passed -or $terminal.nativeExit -ne 0 -or $terminal.warnings.Count -ne 0 -or $command.packageManifestSha256 -cne $packageHash -or @(Get-EnabledToolWarnings ([IO.File]::ReadAllText((Join-Path $construction 'build.log')))).Count -ne 0){throw 'Construction native/warning/package gate differs'}
$reference=Get-ConstructedReference $lock (Read-ToolJson $snapshotPath)
$recordPath=Join-Path $script:DetektHome 'install/record.json';$output=Join-Path $script:DetektHome ('installation/'+$InstallAttempt)
if((Test-Path -LiteralPath $recordPath) -or (Test-Path -LiteralPath $output)){throw 'Preserve existing installation receipt or attempt'}
[IO.Directory]::CreateDirectory($output)|Out-Null
$distribution=Join-Path $source 'detekt-cli/build/install/detekt-cli';$launcher=Join-Path $distribution 'bin/detekt-cli.bat'
$line=@([IO.File]::ReadAllLines($launcher)|Where-Object {$_ -cmatch '^set CLASSPATH='})
if($line.Count -ne 1){throw 'Generated launcher classpath ambiguous'}
$paths=@($line[0].Substring('set CLASSPATH='.Length).Replace('%APP_HOME%',$distribution).Split(';')|ForEach-Object {[IO.Path]::GetFullPath($_)})
$expectedDirectory=[IO.Path]::GetFullPath((Join-Path $distribution 'lib'))
foreach($path in $paths){if([IO.Path]::GetDirectoryName($path) -cne $expectedDirectory){throw 'Generated artifact path escapes distribution lib'}}
$distributionFiles=@(Get-ChildItem -LiteralPath $expectedDirectory -File -Filter '*.jar')
if($distributionFiles.Count -ne 68 -or @($distributionFiles|Where-Object {$_.FullName -cnotin $paths}).Count -ne 0){throw 'Distribution artifact set differs'}
$selected=@(Select-ConstructedRuntime $paths $reference)
$plugin=Join-Path $source ('detekt-rules-libraries/build/libs/'+[IO.Path]::GetFileName($reference.librariesPlugin.file))
if((Get-ToolHash $plugin) -cne $reference.librariesPlugin.sha256){throw 'Constructed plugin raw hash differs from construction snapshot'}
$records=@(foreach($entry in $selected){Copy-ToolFile $entry.sourcePath (Assert-ToolPath (Join-Path $script:DetektHome 'install') $entry.file) $entry.sha256;@{file=$entry.file;sha256=$entry.sha256;sourceProjectArtifact=$entry.sourceProjectArtifact}})
Copy-ToolFile $plugin (Assert-ToolPath (Join-Path $script:DetektHome 'install') $reference.librariesPlugin.file) $reference.librariesPlugin.sha256
Write-ToolJson (Join-Path $output 'launcher-diagnostic.json') @{launcherSha256=(Get-ToolHash $launcher);generatedLauncherUsed=$false;actualRuntimeOrderUsed='LOCKED_CANONICAL_ORDER';selected=$selected}
$record=@{schema='constructed-detekt-runtime-v2';packageManifestSha256=$packageHash;sourceManifestSha256=(Get-ToolHash (Join-Path $PSScriptRoot 'source-manifest.json'));constructionTerminal=(Join-Path $construction 'terminal.json');constructionTerminalSha256=$snapshotReceipt.terminalSha256;constructionCommandSha256=$snapshotReceipt.commandSha256;constructionLogSha256=$snapshotReceipt.logSha256;constructionArtifacts=$snapshotPath;constructionArtifactsSha256=$snapshotReceipt.artifactsSha256;constructionSnapshotReceipt=$receiptPath;constructionSnapshotReceiptSha256=(Get-ToolHash $receiptPath);canonicalRuntimeOrderSha256=$profile.qualifiedRuntimeOrderSha256;generatedLauncherUsed=$false;runtime=$records;librariesPlugin=$reference.librariesPlugin;integrationQualified=$false;ownArtifacts='23runtime+1libraries raw hashes acquired from official coherent source construction; noV1 identity transfer';externalArtifacts='45 exact preserved raw pins'}
Assert-InstalledRuntime $record $reference (Join-Path $script:DetektHome 'install')
Write-ToolJson (Join-Path $output 'receipt.json') @{schema='detekt-canonical-installation-v2';passed=$true;packageManifestSha256=$packageHash;constructionArtifactsSha256=$record.constructionArtifactsSha256;sourceManifestSha256=$record.sourceManifestSha256;canonicalRuntimeOrderSha256=$profile.qualifiedRuntimeOrderSha256;generatedLauncherUsed=$false;ownRawArtifacts=24;externalRawPins=45;integrationQualified=$false}
$record.installationReceipt=Join-Path $output 'receipt.json';$record.installationReceiptSha256=Get-ToolHash $record.installationReceipt
Write-ToolJson $recordPath $record
Write-Output 'Coherent .2 runtime installed with fresh24 own output hashes and45 unchanged external pins; qualification remains pending.'
