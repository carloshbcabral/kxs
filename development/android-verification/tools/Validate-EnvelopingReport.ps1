param(
    [Parameter(Mandatory)][string]$ReportPath,
    [Parameter(Mandatory)][ValidateSet('api30-debug','api30-r8','api37-debug','api37-r8')][string]$Cell,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedApkSha256,
    [Parameter(Mandatory)][string]$PreparedInputs
)
. "$PSScriptRoot/Common.ps1"
function Require([bool]$Condition,[string]$Code) { if (!$Condition) { throw $Code } }
function IsTrue($Value) { $Value -is [bool] -and $Value }
function HashBytes([byte[]]$Value) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Value)).ToLowerInvariant() }
$prepared=Get-Content -LiteralPath $PreparedInputs -Raw|ConvertFrom-Json -AsHashtable
Require ($prepared.profile -ceq 'Enveloping' -and $prepared.friendCoreAllowed -eq $false -and $prepared.sources.Count -eq 13) 'PREPARATION_PROFILE'
foreach ($record in @($prepared.runtimeBinding,$prepared.hostBinding.inputs,$prepared.hostBinding.controller,$prepared.hostBinding.observations,$prepared.hostBinding.sharedSourceManifest,$prepared.hostBinding.classesJar) + @($prepared.assets)) { $null=Assert-Record $record $PSScriptRoot }
foreach ($mapping in $prepared.sourceOriginMap) { $null=Assert-Record $mapping.origin $PSScriptRoot; $null=Assert-Record $mapping.staged $PSScriptRoot }
$binding=Get-Content -LiteralPath $prepared.runtimeBinding.path -Raw|ConvertFrom-Json -AsHashtable
$expected=@(foreach ($line in [IO.File]::ReadAllLines($prepared.hostBinding.observations.path)) {
    $parts=$line.Split([char]9)
    Require ($parts.Count -eq 2) 'HOST_OBSERVATIONS'
    @{id=$parts[0];observation=if($parts[0] -ceq 'EE092'){'ANDROID_KEYSTORE_ENVELOPING_VALID'}else{$parts[1]}}
})
Require ($expected.Count -eq 92 -and @($expected.id|Select-Object -Unique).Count -eq 92) 'HOST_OBSERVATIONS'
$report=Get-Content -LiteralPath $ReportPath -Raw|ConvertFrom-Json -AsHashtable
$names=@('envelopingReport','mainReport','deviceReport','providerReport','generatedArtifacts')
Require ($report.Count -eq 5 -and @($report.Keys|Where-Object {$_ -cnotin $names}).Count -eq 0) 'REPORT_MEMBERSHIP'
$shared=$report.envelopingReport
Require ($shared.schema -ceq 'enveloping-actual-android-probe-v1' -and (IsTrue $shared.completed) -and (IsTrue $shared.allPassed) -and $shared.count -eq 92 -and $shared.passed -eq 92 -and $shared.notExecuted -eq 0) 'ENVELOPING_TOTALS'
Require ($shared.hostObservationsSha256 -ceq $binding.hostObservationsSha256 -and $shared.classesJarSha256 -ceq $binding.classesJarSha256 -and $shared.sharedSourceManifestSha256 -ceq $binding.sharedSourceManifestSha256) 'ENVELOPING_BINDING'
Require ($shared.trust -ceq 'NOT_ASSESSED' -and $shared.profile -ceq 'NOT_ASSESSED' -and $shared.releaseQualified -is [bool] -and !$shared.releaseQualified -and $shared.keystoreRule -ceq 'EE092_REQUIRES_ACTUAL_OPAQUE_ANDROID_RSA2048') 'ENVELOPING_SCOPE'
Require ($shared.cases.Count -eq 92) 'ENVELOPING_ROWS_COUNT'
for ($index=0; $index -lt 92; $index++) {
    $row=$shared.cases[$index]
    Require ($row.id -is [string] -and $row.id -ceq $expected[$index].id) 'ENVELOPING_ROW_ID'
    Require ($row.status -is [string] -and $row.status -ceq 'PASS') 'ENVELOPING_ROW_STATUS'
    Require ($row.observation -is [string] -and $row.observation -ceq $expected[$index].observation) 'ENVELOPING_ROW_OBSERVATION'
}
$main=$report.mainReport
Require ((IsTrue $main.completed) -and (IsTrue $main.allPassed) -and $main.sharedCaseContinuationsOnMain -eq 92 -and $main.observedWorkerCalls -eq 2 -and ($main.cancellationCases -join ',') -ceq 'EE087,EE088' -and $main.scope -ceq 'ENTRY_RESUMPTION_AND_OBSERVED_DISPATCH_NOT_TRANSITIVE_PROVIDER_PURITY') 'MAIN_PROOF'
$device=$report.deviceReport
Require ($device.schema -ceq 'enveloping-actual-android-device-v1' -and (IsTrue $device.completed) -and (IsTrue $device.allPassed)) 'DEVICE_TOTALS'
$api=if($Cell.StartsWith('api30',[StringComparison]::Ordinal)){30}else{37}
Require ($device.cell -ceq $Cell -and $device.api -eq $api -and $device.abi -ceq 'x86_64') 'DEVICE_CONDITION'
Require ($device.debuggable -is [bool] -and $device.debuggable -eq $Cell.EndsWith('debug',[StringComparison]::Ordinal)) 'DEVICE_DEBUG'
Require ($device.installedApkSha256 -ceq $ExpectedApkSha256) 'DEVICE_APK'
$provider=$report.providerReport
Require ((IsTrue $provider.completed) -and (IsTrue $provider.allPassed) -and (IsTrue $provider.identityAndOrderUnchanged)) 'PROVIDER_CHANGED'
$artifacts=$report.generatedArtifacts
Require ($artifacts.schema -ceq 'enveloping-android-generated-public-fixtures-v1' -and $artifacts.count -eq 40 -and $artifacts.originalCaptures -eq 20) 'ARTIFACT_HEADER'
Require ($artifacts.privateKeyMaterialIncluded -is [bool] -and !$artifacts.privateKeyMaterialIncluded -and $artifacts.independentFullXmlVerification -ceq 'PENDING') 'ARTIFACT_SCOPE'
$bytes=[Convert]::FromBase64String($artifacts.zipBase64)
Require ($bytes.Length -eq $artifacts.bytes -and $bytes.Length -le 131072 -and (HashBytes $bytes) -ceq $artifacts.sha256) 'ARTIFACT_ZIP_HASH'
$required=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($index in 1..20) { [void]$required.Add(('EE'+$index.ToString('D3')+'/document.xml')); [void]$required.Add(('EE'+$index.ToString('D3')+'/public-key.x509')) }
$entries=@($artifacts.entries)
Require ($entries.Count -eq 40) 'ARTIFACT_MANIFEST_COUNT'
$memory=[IO.MemoryStream]::new($bytes,$false)
$archive=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Read)
try {
    Require ($archive.Entries.Count -eq 40) 'ARTIFACT_ZIP_COUNT'
    foreach ($entry in $archive.Entries) {
        Require ($required.Remove($entry.FullName) -and $entry.Length -gt 0 -and $entry.Length -le 65536) 'ARTIFACT_ZIP_NAME'
        $matches=@($entries|Where-Object name -CEQ $entry.FullName)
        Require ($matches.Count -eq 1) 'ARTIFACT_ENTRY_MEMBERSHIP'
        $input=$entry.Open(); $value=[byte[]]::new([int]$entry.Length)
        try { $input.ReadExactly($value); Require ($input.ReadByte() -eq -1) 'ARTIFACT_ENTRY_LENGTH' } finally { $input.Dispose() }
        Require ($value.Length -eq $matches[0].bytes -and (HashBytes $value) -ceq $matches[0].sha256) 'ARTIFACT_ENTRY_HASH'
    }
    Require ($required.Count -eq 0) 'ARTIFACT_MISSING'
} finally { $archive.Dispose(); $memory.Dispose() }
@{schema='enveloping-android-report-readback-v1';passed=$true;cell=$Cell;sharedCases=92;hostSharedCases=91;actualKeystoreCase='EE092';originalPublicCaptures=20;generatedPublicArtifacts=40;mainContinuationObservations=92;observedWorkerCalls=2;independentFullXmlVerification='PENDING';trust='NOT_ASSESSED';hardwareOrPhysicalDeviceQualification='NOT_CLAIMED';releaseQualified=$false}|ConvertTo-Json
