#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$PreparedReceipt,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPreparedSha256,
    [Parameter(Mandatory)][string]$PackagingReceipt,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPackagingSha256,
    [Parameter(Mandatory)][string]$SdkAssessment,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedSdkSha256,
    [Parameter(Mandatory)][string]$PrimaryReceipt,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPrimarySha256,
    [Parameter(Mandatory)][string]$AvdSelections,
    [Parameter(Mandatory)][string]$GradleUserHome,
    [Parameter(Mandatory)][string]$SocketDirectory,
    [Parameter(Mandatory)][string]$DestinationFile
)
. "$PSScriptRoot/AppendArt-Common.ps1"
$module=Split-Path -Parent $PSScriptRoot
$repo=[IO.Path]::GetFullPath('../..',$module)
$tools=Join-Path $module 'art-tools'
. (Join-Path $tools 'Append-ArtContext.ps1')
$prep=Record-AppendArt $PreparedReceipt;$packaging=Record-AppendArt $PackagingReceipt;$sdk=Record-AppendArt $SdkAssessment;$primary=Record-AppendArt $PrimaryReceipt
Require-AppendArt ($prep.sha256 -ceq $ExpectedPreparedSha256 -and $packaging.sha256 -ceq $ExpectedPackagingSha256 -and $primary.sha256 -ceq $ExpectedPrimarySha256 -and $sdk.sha256 -ceq $ExpectedSdkSha256) 'APPEND_ART_PREREQUISITE_PINS'
$context=Get-AppendAndroidContext $prep.path $prep.sha256 $packaging.path $packaging.sha256 $sdk.path $sdk.sha256
$inspection=Get-Content -Raw $sdk.path|ConvertFrom-Json -AsHashtable -DateKind String
$parent=$inspection.parentController.parent.records[0]
$sdkAttempt=Split-Path -Leaf (Split-Path -Parent $inspection.nativeResults.path)
$null=Assert-AppendSdkNative (Split-Path -Parent $inspection.plan.path) $sdkAttempt $parent.path
$root=$context.build;$prepared=Get-Content -Raw $prep.path|ConvertFrom-Json -AsHashtable -DateKind String
$copyPath=Join-Path $root 'consumer-inputs.json'
if(Test-Path $copyPath){Require-AppendArt ((Record-AppendArt $copyPath).sha256 -ceq $prepared.inputs.sha256) 'APPEND_ART_EXISTING_INPUT_COPY'}else{[IO.File]::Copy($prepared.inputs.path,$copyPath,$false)}
$inputs=Record-AppendArt $copyPath
$selectionRecord=Record-AppendArt $AvdSelections;$selectionData=Get-Content -Raw $selectionRecord.path|ConvertFrom-Json -AsHashtable -DateKind String
Require-AppendArt ($selectionData.schema -ceq 'append-avd-selections-v1' -and $selectionData.avds.Count -eq 2 -and ($selectionData.avds.api -join ',') -ceq '30,37') 'APPEND_ART_AVD_SELECTIONS'
$avds=@();$avdFiles=@($selectionRecord);$sdkPlan=Get-Content -Raw $inspection.plan.path|ConvertFrom-Json -AsHashtable -DateKind String
foreach($selection in $selectionData.avds){
    Require-AppendArt ($selection.name -cmatch '^[A-Za-z0-9_.-]+$' -and [IO.Path]::IsPathFullyQualified($selection.home) -and (ASdkInteger $selection.port) -and $selection.port -ge 5554 -and $selection.port -le 5682 -and $selection.port%2 -eq 0) 'APPEND_ART_AVD_IDENTITY'
    $ini=Record-AppendArt (Join-Path $selection.home ($selection.name+'.ini'));$lines=[IO.File]::ReadAllLines($ini.path);$paths=@($lines|Where-Object {$_.StartsWith('path=',[StringComparison]::Ordinal)})
    Require-AppendArt ($paths.Count -eq 1) 'APPEND_ART_AVD_PATH'
    $directory=[IO.Path]::GetFullPath($paths[0].Substring(5));Require-AppendArt ($directory -ieq [IO.Path]::GetFullPath((Join-Path $selection.home ($selection.name+'.avd')))) 'APPEND_ART_AVD_EXACT_DIRECTORY'
    $avdConfig=Record-AppendArt (Join-Path $directory 'config.ini');$properties=[IO.File]::ReadAllLines($avdConfig.path);Require-AppendArt ('abi.type=x86_64' -cin $properties) 'APPEND_ART_AVD_ABI'
    $image=@($properties|Where-Object {$_.StartsWith('image.sysdir.1=',[StringComparison]::Ordinal)});Require-AppendArt ($image.Count -eq 1) 'APPEND_ART_IMAGE_PATH'
    $imageDirectory=[IO.Path]::GetFullPath($image[0].Substring('image.sysdir.1='.Length),$sdkPlan.sdkRoot)
    Require-AppendArt ($imageDirectory.StartsWith([IO.Path]::GetFullPath($sdkPlan.sdkRoot).TrimEnd([char[]]@([char]92,[char]47))+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'APPEND_ART_IMAGE_CONFINEMENT'
    $imageProperties=Record-AppendArt (Join-Path $imageDirectory 'source.properties');$apiLines=@([IO.File]::ReadAllLines($imageProperties.path)|Where-Object {$_ -cmatch '^AndroidVersion.ApiLevel\s*=\s*[0-9]+(?:[.]0)?\s*$'})
    Require-AppendArt ($apiLines.Count -eq 1 -and (($apiLines[0]-split '=',2)[1].Trim()) -cin @([string]$selection.api,([string]$selection.api+'.0'))) 'APPEND_ART_IMAGE_API'
    $avdFiles+=@($ini,$avdConfig,$imageProperties);$avds+=@{api=$selection.api;name=$selection.name;home=([IO.Path]::GetFullPath($selection.home));port=$selection.port;memoryMiB=1536;readOnly=$true;ini=$ini;config=$avdConfig;imageDirectory=$imageDirectory;imageProperties=$imageProperties}
}
Require-AppendArt ($avds[0].port -ne $avds[1].port) 'APPEND_ART_DISTINCT_AVD_PORTS'
Require-AppendArt ([IO.Path]::IsPathFullyQualified($SocketDirectory) -and (Test-Path -LiteralPath $SocketDirectory -PathType Container) -and $SocketDirectory -cnotmatch '\s' -and [IO.Path]::IsPathFullyQualified($GradleUserHome) -and (Test-Path -LiteralPath $GradleUserHome -PathType Container)) 'APPEND_ART_EXPLICIT_ENVIRONMENT'
$toolFiles=@(Get-ChildItem $tools -File -Filter '*.ps1'|Sort-Object Name|ForEach-Object{Record-AppendArt $_.FullName})
$wrapperFiles=@(Get-ChildItem $PSScriptRoot -File -Filter '*.ps1'|Sort-Object Name|ForEach-Object{Record-AppendArt $_.FullName})
$external=@(Get-ChildItem (Join-Path $module 'readers') -File -Filter '*.ps1'|ForEach-Object{Record-AppendArt $_.FullName})+@(Get-ChildItem (Join-Path $module 'sdk-tools') -File -Filter '*.ps1'|ForEach-Object{Record-AppendArt $_.FullName})+@(Get-ChildItem (Join-Path $module 'common-controls') -File -Filter '*.ps1'|ForEach-Object{Record-AppendArt $_.FullName})
$contextConfig=@{schema='append-art-tool-context-v1';preparation=$prep;packaging=$packaging;sdk=$sdk;primary=$primary;inputs=$inputs;sources=$toolFiles+$external;nativeExecuted=$false}
Save-AppendArt (Join-Path $root 'art-context.json') $contextConfig
$adbPreparationPath=Join-Path $root 'adb-start-server-inputs.json'
Save-AppendArt $adbPreparationPath @{schema='append-adb-start-server-inputs-v1';adb=Record-AppendArt (Join-Path $sdkPlan.sdkRoot 'platform-tools/adb.exe');sources=@(Record-AppendArt (Join-Path $tools 'Read-AdbStartServer.ps1'))+@(Record-AppendArt (Join-Path $tools 'Run-AdbStartServer.ps1'));nativeExecuted=$false}
$config=@{adbPreparation=Record-AppendArt $adbPreparationPath;schema='append-art-frozen-context-v1';profile='Append';qualificationRoot=$root;prepared=$inputs;preparation=$prep;packaging=$packaging;sdk=$sdk;primary=$primary;context=Record-AppendArt (Join-Path $root 'art-context.json');toolRoot=$tools;toolFiles=$toolFiles;wrapperFiles=$wrapperFiles;externalSources=$external;avds=$avds;avdFiles=$avdFiles;sdkExecutables=@((Record-AppendArt (Join-Path $sdkPlan.sdkRoot 'platform-tools/adb.exe')),(Record-AppendArt (Join-Path $sdkPlan.sdkRoot 'emulator/emulator.exe')));pwsh=Record-AppendArt "$PSHOME/pwsh.exe";common=Record-AppendArt (Join-Path $repo 'tooling/verification-build/Common.ps1');environment=@{javaHome=$sdkPlan.javaHome;androidHome=$sdkPlan.sdkRoot;gradleUserHome=([IO.Path]::GetFullPath($GradleUserHome));socketDirectory=([IO.Path]::GetFullPath($SocketDirectory))};rowsPerCell=43;publicCallsPerCell=88;documentsPerCell=18;referencesPerCell=70;launchContract=@{hiddenShellExecute=$true;redirectedParentStreams=$false;readOnly=$true;memoryMiB=1536;closeInFinally=$true;globalKill=$false};nativeExecution='NOT_EXECUTED';releaseQualified=$false}
Require-AppendArt ([IO.Path]::IsPathFullyQualified($DestinationFile) -and !(Test-Path $DestinationFile)) 'APPEND_ART_PRESERVE_CONFIGURATION'
$null=ASdkContained $DestinationFile $root 'APPEND_ART_CONFIGURATION_OUTPUT'
Save-AppendArt $DestinationFile $config
$record=Record-AppendArt $DestinationFile;$null=Read-AppendArtConfig $record.path $record.sha256;$record|ConvertTo-Json -Compress
