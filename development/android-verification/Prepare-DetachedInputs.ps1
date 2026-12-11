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
if ($hostInputs.schema -cne 'kxs-detached-behavior-inputs-v1' -or $hostInputs.compileNoFriend -isnot [bool] -or $hostInputs.compileNoFriend -ne $true -or @($hostInputs.sourceRecords).Count -ne 24 -or @($hostInputs.runtimeJars).Count -ne 7) { throw 'Actual twenty-four-input public host compilation is required.' }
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
if ($hostArguments.Count -lt 5 -or $hostArguments[-4] -cne 'kotlinxmlsigner.privatefixtures.detached.DetachedHostProbe' -or [IO.Path]::GetFullPath($hostArguments[-3]) -ine [IO.Path]::GetFullPath("$RepoRoot/verification/test-inputs/detached/assets") -or [IO.Path]::GetFullPath($hostArguments[-2]) -ine [IO.Path]::GetFullPath((Split-Path -Parent $ExpectedObservations)) -or [IO.Path]::GetFullPath($hostArguments[-1]) -ine [IO.Path]::GetFullPath($PairedFixtureDirectory)) { throw 'Host data/output/key launch arguments differ from the Android input binding.' }
foreach ($row in @($hostInputs.sourceRecords) + @($hostInputs.outputFiles) + @($hostInputs.runtimeJars) + @($hostInputs.productJar,$hostInputs.sourceManifest)) { $null = Assert-Record $row $RepoRoot }
$core = Assert-Record $producer.artifacts.classesJar (Split-Path -Parent ([IO.Path]::GetFullPath($ArtifactManifest)))
if ($core.sha256 -cne $hostInputs.productJar.sha256) { throw 'Host behavior and Android must consume the same actual core classes JAR.' }
$sourceManifest = Get-FileRecord "$RepoRoot/verification/test-inputs/detached/source-manifest.json"
if ($sourceManifest.sha256 -cne $hostInputs.sourceManifest.sha256) { throw 'The current shared-source manifest differs from the actual host compiler inputs.' }
foreach ($mapping in $SourceMappings) {
    if ($mapping.origin.path.StartsWith([IO.Path]::GetFullPath("$RepoRoot/verification/src/detached/"),[StringComparison]::OrdinalIgnoreCase)) {
        $matched = @($hostInputs.sourceRecords | Where-Object { [IO.Path]::GetFullPath($_.path) -ieq [IO.Path]::GetFullPath($mapping.origin.path) })
        if ($matched.Count -ne 1 -or $matched[0].sha256 -cne $mapping.origin.sha256) { throw 'The Android shared cases differ from the actual host compiler source bytes.' }
    }
}
$matrix = Get-FileRecord "$RepoRoot/verification/test-inputs/detached/matrix.json"
$planned = Get-Content -LiteralPath $matrix.path -Raw | ConvertFrom-Json -AsHashtable
if ($planned.schema -cne 'kxs-detached-predeclared-matrix-v1' -or $planned.id -cne 'detached-public192-v1' -or $planned.executionState -cne 'NOT_EXECUTED' -or @($planned.sharedRows).Count -ne 192) { throw 'The predeclared unchanged detached matrix is required.' }
$expected = Get-FileRecord $ExpectedObservations
if ($expected.bytes -le 0 -or $expected.bytes -gt 131072) { throw 'Host observations exceed their bound.' }
$lines = [IO.File]::ReadAllLines($expected.path)
if ($lines.Count -ne 192) { throw 'The actual host wire must retain all 192 rows.' }
for ($index=0; $index -lt 192; $index++) {
    $fields = $lines[$index].Split([char]9)
    $id = 'DD'+($index+1).ToString('D3')
    $row = $planned.sharedRows[$index]
    if ($fields.Count -ne 7 -or $fields[0] -cne $id -or $row.id -cne $id -or $fields[1] -cne $row.expectedStatus -or $fields[2] -cne $row.observation) { throw 'Actual host identity/status/outcome differs from the frozen matrix.' }
    foreach ($pair in @(@(3,'operations'),@(4,'resolverCalls'),@(5,'deliveries'))) {
        if ($fields[$pair[0]] -cne [string]$row[$pair[1]]) { throw 'Actual host operations/callback/delivery counts differ from the frozen matrix.' }
    }
}
if ($planned.sharedRows[-1].expectedStatus -cne 'NOT_EXECUTED' -or $planned.sharedRows[-1].observation -cne 'NEX_ANDROID_KEYSTORE' -or @($planned.sharedRows | Where-Object expectedStatus -CEQ 'NOT_EXECUTED').Count -ne 1) { throw 'Only DD192 must remain NEX on host.' }
if ($controller.stdout.TrimEnd([char]13,[char]10) -cne 'DETACHED_HOST_REQUIRED191_PASS_ROW192_KEYSTORE_NEX') { throw 'The actual host completion marker differs.' }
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
foreach ($name in @('empty.bin','all256.bin','bom-crlf.bin','opaque-xml.bin')) {
    $record = Get-FileRecord "$RepoRoot/verification/test-inputs/detached/assets/detached/$name"
    if (($record.bytes -eq 0 -and $name -cne 'empty.bin') -or $record.bytes -gt 8192) { throw 'Raw fixture exceeds its declared bound.' }
    $record.asset = "detached/$name"; $assets += $record
}
foreach ($name in @('canonical-signed-info.xml','placeholder-document.xml')) {
    $record = Get-FileRecord "$RepoRoot/verification/test-inputs/detached/fixtures/$name"
    if ($record.bytes -le 0 -or $record.bytes -gt 8192) { throw 'Independent template exceeds its bound.' }
    $record.asset = "detached/$name"; $assets += $record
}
$matrix.asset = 'detached/matrix.json'; $assets += $matrix
$expected.asset = 'detached/host-observations.tsv'; $assets += $expected
if ($assets.Count -ne 23) { throw 'Exactly twenty-three detached assets are required.' }
$hostBinding = @{ inputs=(Get-FileRecord $HostInputsManifest); controller=(Get-FileRecord $HostControllerReceipt); launch=(Get-FileRecord $launchPath); argumentFile=(Get-FileRecord $argumentPath); observations=$expected; keyUsage=$usage; sharedSourceManifest=$sourceManifest; classesJar=$core }
$binding = [ordered]@{ schema='detached-android-runtime-v1'; profile='Detached'; coordinate=$producer.coordinate; aarSha256=$producer.artifacts.aar.sha256; classesJarSha256=$core.sha256; hostObservationsSha256=$expected.sha256; sharedSourceManifestSha256=$sourceManifest.sha256; pairedKeyManifestSha256=$keyManifest.sha256; matrixSha256=$matrix.sha256; assetSha256=[ordered]@{} }
foreach ($asset in $assets) { $binding.assetSha256[$asset.asset]=$asset.sha256 }
@{ assets=$assets; binding=$binding; hostBinding=$hostBinding }
