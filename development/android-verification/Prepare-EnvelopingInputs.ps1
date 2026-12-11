param(
    [Parameter(Mandatory)][string]$ArtifactManifest,
    [Parameter(Mandatory)][string]$RepoRoot,
    [Parameter(Mandatory)][string]$PairedFixtureDirectory,
    [Parameter(Mandatory)][string]$ExpectedObservations,
    [Parameter(Mandatory)][string]$HostInputsManifest,
    [Parameter(Mandatory)][string]$HostControllerReceipt,
    [Parameter(Mandatory)][object[]]$SourceMappings
)
. "$PSScriptRoot/tools/Common.ps1"
$producer = Get-Content -LiteralPath $ArtifactManifest -Raw | ConvertFrom-Json -AsHashtable
$hostInputs = Get-Content -LiteralPath $HostInputsManifest -Raw | ConvertFrom-Json -AsHashtable
$controller = Get-Content -LiteralPath $HostControllerReceipt -Raw | ConvertFrom-Json -AsHashtable
if ($hostInputs.schema -cne 'kxs-enveloping-behavior-inputs-v1' -or $hostInputs.compileNoFriend -ne $true -or @($hostInputs.sourceRecords).Count -ne 8 -or @($hostInputs.runtimeJars).Count -ne 7) { throw 'Actual eight-input public host compilation is required.' }
if ($controller.passed -isnot [bool] -or $controller.passed -ne $true -or $controller.nativeExit -ne 0 -or $controller.exited -isnot [bool] -or !$controller.exited -or $controller.timedOut -isnot [bool] -or $controller.timedOut -or @($controller.warnings).Count -ne 0) { throw 'Actual successful host behavior controller is required.' }
$controllerRoot=Split-Path -Parent ([IO.Path]::GetFullPath($HostControllerReceipt))
$launchPath=Join-Path $controllerRoot 'launch.json'
$launch=Get-Content -LiteralPath $launchPath -Raw|ConvertFrom-Json -AsHashtable
if ($launch.pid -ne $controller.pid -or $launch.arguments.Count -ne 1 -or !$launch.arguments[0].StartsWith('@',[StringComparison]::Ordinal)) { throw 'Actual host argument-file launch is required.' }
foreach ($stream in @('stdout','stderr')) { if ([IO.File]::ReadAllText((Join-Path $controllerRoot ($stream+'.log'))) -cne $controller[$stream]) { throw 'Host controller stream differs from the actual owned record.' } }
$argumentPath=$launch.arguments[0].Substring(1)
$hostArguments=@(foreach ($line in [IO.File]::ReadAllLines($argumentPath)) {
    if ($line -cnotmatch '^"(?:[^"\\]|\\[\\"])*"$') { throw 'Unknown host argument-file encoding.' }
    $line.Substring(1,$line.Length-2).Replace('\"','"').Replace('\\','\')
})
if ($hostArguments.Count -lt 5 -or $hostArguments[-4] -cne 'kotlinxmlsigner.privatefixtures.enveloping.EnvelopingHostProbe' -or [IO.Path]::GetFullPath($hostArguments[-3]) -ine [IO.Path]::GetFullPath("$RepoRoot/verification/test-inputs") -or [IO.Path]::GetFullPath($hostArguments[-2]) -ine [IO.Path]::GetFullPath((Split-Path -Parent $ExpectedObservations)) -or [IO.Path]::GetFullPath($hostArguments[-1]) -ine [IO.Path]::GetFullPath($PairedFixtureDirectory)) { throw 'Host data/output/key launch arguments differ from the Android input binding.' }
foreach ($row in @($hostInputs.sourceRecords) + @($hostInputs.outputFiles) + @($hostInputs.runtimeJars) + @($hostInputs.productJar,$hostInputs.sourceManifest)) { $null = Assert-Record $row $RepoRoot }
$core = Assert-Record $producer.artifacts.classesJar (Split-Path -Parent ([IO.Path]::GetFullPath($ArtifactManifest)))
if ($core.sha256 -cne $hostInputs.productJar.sha256) { throw 'Host behavior and Android must consume the same actual core classes JAR.' }
$sourceManifest = Get-FileRecord "$RepoRoot/verification/test-inputs/enveloping/source-manifest.json"
if ($sourceManifest.sha256 -cne $hostInputs.sourceManifest.sha256) { throw 'The current shared-source manifest differs from the actual host compiler inputs.' }
foreach ($mapping in $SourceMappings) {
    if ($mapping.origin.path.StartsWith([IO.Path]::GetFullPath("$RepoRoot/verification/src/enveloping/"),[StringComparison]::OrdinalIgnoreCase)) {
        $matched = @($hostInputs.sourceRecords | Where-Object { [IO.Path]::GetFullPath($_.path) -ieq [IO.Path]::GetFullPath($mapping.origin.path) })
        if ($matched.Count -ne 1 -or $matched[0].sha256 -cne $mapping.origin.sha256) { throw 'The Android shared cases differ from the actual host compiler source bytes.' }
    }
}
$expected = Get-FileRecord $ExpectedObservations
if ($expected.bytes -le 0 -or $expected.bytes -gt 8192) { throw 'Host observations exceed their bound.' }
$observations = [ordered]@{}
foreach ($line in [IO.File]::ReadAllLines($expected.path)) {
    $fields = $line.Split([char]9)
    if ($fields.Count -ne 2 -or $fields[0] -cnotmatch '^EE[0-9]{3}$' -or $observations.Contains($fields[0])) { throw 'Malformed or duplicate host observation.' }
    $observations[$fields[0]] = $fields[1]
}
if ($observations.Count -ne 92 -or $observations.EE092 -cne 'NEX_ANDROID_KEYSTORE' -or @($observations.Values | Where-Object { $_.StartsWith('NEX_',[StringComparison]::Ordinal) }).Count -ne 1) { throw 'The actual host observations must retain exactly the Android Keystore NEX.' }
foreach ($index in 1..92) { if (!$observations.Contains(('EE'+$index.ToString('D3')))) { throw 'A required host case is missing.' } }
$keys = [IO.Path]::GetFullPath($PairedFixtureDirectory)
$keyManifest = Get-FileRecord (Join-Path $keys 'SYNTHETIC-KEYS.tsv')
$usage = Get-FileRecord (Join-Path (Split-Path -Parent $expected.path) 'paired-key-usage.tsv')
$roles = @('EC_256_01','EC_384_01','EC_521_01','RSA_2048_01','EC_256_02','RSA_2048_02','EC_256_03')
$expectedUsage = @('manifestSha256'+[char]9+$keyManifest.sha256) + @($roles | ForEach-Object { 'key'+[char]9+$_ })
if ([IO.File]::ReadAllText($usage.path).Replace("`r`n","`n") -cne (($expectedUsage -join "`n")+"`n")) { throw 'Android key bytes must match the exact key manifest consumed by the host.' }
$keyRows = [IO.File]::ReadAllLines($keyManifest.path)
if ($keyRows.Count -ne 7) { throw 'Exactly seven synthetic key pairs are required.' }
$assets = @()
for ($index=0; $index -lt 7; $index++) {
    $fields = $keyRows[$index].Split([char]9)
    if ($fields.Count -ne 5 -or $fields[0] -cne $roles[$index]) { throw 'Synthetic key manifest identity/order differs.' }
    foreach ($pair in @(@('.public.x509',3),@('.SYNTHETIC.private.pk8',4))) {
        $name = $fields[0]+$pair[0]
        $record = Get-FileRecord (Join-Path $keys $name)
        if ($record.bytes -le 0 -or $record.bytes -gt 8192 -or $record.sha256 -cne $fields[$pair[1]]) { throw 'A bound synthetic key differs from its manifest.' }
        $record.asset = 'paired/'+$name; $assets += $record
    }
}
$keyManifest.asset = 'paired/SYNTHETIC-KEYS.tsv'; $assets += $keyManifest
foreach ($name in @('a','b')) {
    $record = Get-FileRecord "$RepoRoot/verification/test-inputs/enveloping/$name.xml"
    if ($record.bytes -le 0 -or $record.bytes -gt 8192) { throw 'Enveloping XML fixture exceeds its bound.' }
    $record.asset = "enveloping/$name.xml"; $assets += $record
}
$expected.asset = 'enveloping/observations.tsv'; $assets += $expected
if ($assets.Count -ne 18) { throw 'Exactly eighteen enveloping assets are required.' }
$hostBinding = @{ inputs=(Get-FileRecord $HostInputsManifest); controller=(Get-FileRecord $HostControllerReceipt); launch=(Get-FileRecord $launchPath); argumentFile=(Get-FileRecord $argumentPath); observations=$expected; keyUsage=$usage; sharedSourceManifest=$sourceManifest; classesJar=$core }
$binding = [ordered]@{ schema='enveloping-android-runtime-v1'; profile='Enveloping'; coordinate=$producer.coordinate; aarSha256=$producer.artifacts.aar.sha256; classesJarSha256=$core.sha256; hostObservationsSha256=$expected.sha256; sharedSourceManifestSha256=$sourceManifest.sha256; pairedKeyManifestSha256=$keyManifest.sha256; assetSha256=[ordered]@{} }
foreach ($asset in $assets) { $binding.assetSha256[$asset.asset]=$asset.sha256 }
@{ assets=$assets; binding=$binding; hostBinding=$hostBinding }
