param([switch]$AllowUnqualified)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Contract.ps1')
$packageHash=Assert-ToolPackage
$manifest=Read-ToolJson (Join-Path $PSScriptRoot 'source-manifest.json')
$reference=Read-ToolJson (Join-Path $PSScriptRoot 'runtime-lock.json')
$profile=Read-ToolJson (Join-Path $PSScriptRoot 'manifest.json')
Assert-ReferenceRuntime $reference $profile.qualifiedRuntimeOrderSha256
Assert-SourceTree (Join-Path $script:DetektHome ('source/'+$manifest.archiveRoot)) $manifest
$recordPath=Join-Path $script:DetektHome 'install/record.json'
if(!(Test-Path -LiteralPath $recordPath)){throw 'No integrated construction receipt; run tooling/detekt-source/Build.ps1 in an exclusive tooling window'}
$record=Read-ToolJson $recordPath
if($record.packageManifestSha256 -cne $packageHash -or $record.schema -cne 'constructed-detekt-runtime-v2' -or $record.sourceManifestSha256 -cne (Get-ToolHash (Join-Path $PSScriptRoot 'source-manifest.json')) -or $record.runtime.Count -ne 68){throw 'Tool construction binding differs'}
if((Get-ToolHash $record.constructionTerminal) -cne $record.constructionTerminalSha256){throw 'Construction receipt changed'}
$constructionRoot=Split-Path -Parent $record.constructionTerminal
if((Get-ToolHash (Join-Path $constructionRoot 'command.json')) -cne $record.constructionCommandSha256 -or (Get-ToolHash (Join-Path $constructionRoot 'build.log')) -cne $record.constructionLogSha256){throw 'Construction command/log binding differs'}
$terminal=Read-ToolJson $record.constructionTerminal
if(!$terminal.passed -or $terminal.nativeExit -ne 0 -or $terminal.warnings.Count -ne 0){throw 'Construction warning/native gate has not passed'}
if((Get-ToolHash $record.constructionArtifacts) -cne $record.constructionArtifactsSha256 -or (Get-ToolHash $record.constructionSnapshotReceipt) -cne $record.constructionSnapshotReceiptSha256){throw 'Official construction artifact snapshot changed'}
$reference=Get-ConstructedReference $reference (Read-ToolJson $record.constructionArtifacts)
$names=@($record.runtime|ForEach-Object file)
if(($names -join ';') -cne (@($reference.runtime|ForEach-Object file) -join ';')){throw 'Runtime order/ownership differs'}
$actualNames=@(Get-ChildItem -LiteralPath (Join-Path $script:DetektHome 'install/lib') -File -Filter '*.jar'|ForEach-Object {'lib/'+$_.Name})
if($actualNames.Count -ne 68 -or @($actualNames|Where-Object {$_ -cnotin $names}).Count -ne 0){throw 'Extra/missing installed runtime JAR'}
Assert-InstalledRuntime $record $reference (Join-Path $script:DetektHome 'install')
if($record.canonicalRuntimeOrderSha256 -cne $profile.qualifiedRuntimeOrderSha256 -or $record.generatedLauncherUsed -or (Get-ToolHash $record.installationReceipt) -cne $record.installationReceiptSha256){throw 'Canonical installation receipt differs'}
$installation=Read-ToolJson $record.installationReceipt
if(!$installation.passed -or $installation.generatedLauncherUsed -or $installation.ownRawArtifacts -ne 24 -or $installation.externalRawPins -ne 45 -or $installation.packageManifestSha256 -cne $packageHash){throw 'Canonical installation not accepted'}
if(!$AllowUnqualified){$approvalPath=Join-Path $script:DetektHome 'qualification.json';if(!(Test-Path -LiteralPath $approvalPath)){throw 'Fresh integrated comparison/resource qualification is missing'};$approval=Read-ToolJson $approvalPath;if($approval.packageManifestSha256 -cne $packageHash -or !$approval.selectedAllPassed -or !$approval.actualResourcesPassed -or $approval.installRecordSha256 -cne (Get-ToolHash $recordPath) -or $approval.sourceManifestSha256 -cne (Get-ToolHash (Join-Path $PSScriptRoot 'source-manifest.json'))){throw 'Integrated tool qualification is incomplete or stale'};if((Get-ToolHash $approval.matrixPath) -cne $approval.matrixSha256 -or (Get-ToolHash $approval.resourcePath) -cne $approval.resourceSha256){throw 'Qualified analysis/resource evidence changed'}}
Write-Output 'Constructed analyzer runtime hashes and scoped qualification binding verified.'