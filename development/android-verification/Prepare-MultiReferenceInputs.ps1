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
. "$PSScriptRoot/tools/Assert-MultiReferenceQualificationRoot.ps1"
$producer = Get-Content -LiteralPath $ArtifactManifest -Raw | ConvertFrom-Json -AsHashtable
$hostInputs = Get-Content -LiteralPath $HostInputsManifest -Raw | ConvertFrom-Json -AsHashtable
$controller = Get-Content -LiteralPath $HostControllerReceipt -Raw | ConvertFrom-Json -AsHashtable
if ($hostInputs.schema -cne 'kxs-multireference-behavior-inputs-v1' -or $hostInputs.compileNoFriend -isnot [bool] -or $hostInputs.compileNoFriend -ne $true -or @($hostInputs.sourceRecords).Count -ne 34 -or @($hostInputs.runtimeJars).Count -ne 7) { throw 'Actual thirty-four-input public host compilation is required.' }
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
if ($hostArguments.Count -lt 5 -or $hostArguments[-4] -cne 'kotlinxmlsigner.privatefixtures.multireference.MultiHostProbe' -or [IO.Path]::GetFullPath($hostArguments[-3]) -ine [IO.Path]::GetFullPath("$RepoRoot/verification/test-inputs/multireference") -or [IO.Path]::GetFullPath($hostArguments[-2]) -ine [IO.Path]::GetFullPath((Split-Path -Parent $ExpectedObservations)) -or [IO.Path]::GetFullPath($hostArguments[-1]) -ine [IO.Path]::GetFullPath($PairedFixtureDirectory)) { throw 'Host data/output/key launch arguments differ from the Android input binding.' }
if ($hostArguments.Count -ne 8 -or $hostArguments[0] -cne '-Xmx256m' -or $hostArguments[1] -cne '-XX:ActiveProcessorCount=1' -or $hostArguments[2] -cne '-cp') { throw 'MULTIREFERENCE_HOST_EXACT_JVM_ARGUMENTS' }
$classpath = @($hostInputs.classDirectories) + @($hostInputs.productJar.path) + @($hostInputs.runtimeJars.path)
$actualClasspath = $hostArguments[3].Split([IO.Path]::PathSeparator)
if ($actualClasspath.Count -ne $classpath.Count) { throw 'MULTIREFERENCE_HOST_EXACT_NO_FRIEND_CLASSPATH' }
for ($index=0; $index -lt $classpath.Count; $index++) {
    if (![IO.Path]::IsPathFullyQualified($actualClasspath[$index]) -or [IO.Path]::GetFullPath($actualClasspath[$index]) -ine [IO.Path]::GetFullPath($classpath[$index])) { throw 'MULTIREFERENCE_HOST_EXACT_NO_FRIEND_CLASSPATH' }
}
if (@($hostInputs.compilerArguments | Where-Object { $_ -cmatch '^-Xfriend-paths(?:=|$)' }).Count -ne 0 -or $hostInputs.jvmTarget -cne '17') { throw 'MULTIREFERENCE_HOST_EXACT_NO_FRIEND_CLASSPATH' }
if ($launch.arguments[0].Substring(1) -cnotmatch '^[A-Za-z]:[\\/]' -or $launch.arguments[0].Substring(1).Contains('@') -or ![IO.Path]::IsPathFullyQualified($launch.arguments[0].Substring(1))) { throw 'MULTIREFERENCE_HOST_ARGUMENT_FILE_ABSOLUTE' }
foreach ($row in @($hostInputs.inputFiles) + @($hostInputs.sourceRecords) + @($hostInputs.outputFiles) + @($hostInputs.runtimeJars) + @($hostInputs.productJar,$hostInputs.sourceManifest)) { Assert-MultiReferenceBoundFile $row }
$core = Assert-Record $producer.artifacts.classesJar (Split-Path -Parent ([IO.Path]::GetFullPath($ArtifactManifest)))
if ($core.sha256 -cne $hostInputs.productJar.sha256) { throw 'Host behavior and Android must consume the same actual core classes JAR.' }
$sourceManifest = Get-FileRecord "$RepoRoot/verification/test-inputs/multireference/source-manifest.json"
if ($sourceManifest.sha256 -cne $hostInputs.sourceManifest.sha256) { throw 'The current shared-source manifest differs from the actual host compiler inputs.' }
foreach ($mapping in $SourceMappings) {
    if ($mapping.origin.path.StartsWith([IO.Path]::GetFullPath("$RepoRoot/verification/src/multireference/"),[StringComparison]::OrdinalIgnoreCase)) {
        $matched = @($hostInputs.sourceRecords | Where-Object { [IO.Path]::GetFullPath($_.path) -ieq [IO.Path]::GetFullPath($mapping.origin.path) })
        if ($matched.Count -ne 1 -or $matched[0].sha256 -cne $mapping.origin.sha256) { throw 'The Android shared cases differ from the actual host compiler source bytes.' }
    }
}
$matrix = Get-FileRecord "$RepoRoot/verification/test-inputs/multireference/matrix.json"
$planned = Get-Content -LiteralPath $matrix.path -Raw | ConvertFrom-Json -AsHashtable
if ($planned.schema -cne 'same-document-multireference-behavior-matrix-v1' -or @($planned.cases).Count -ne 88 -or $planned.sharedTotals.creationCalls -ne 70 -or $planned.sharedTotals.verificationCalls -ne 73 -or $planned.sharedTotals.constructorChecks -ne 2 -or $planned.androidTotalsPerCell.publicSignatureCallAttempts -ne 146) { throw 'MULTIREFERENCE_MATRIX_ACCOUNTING' }
$expected = Get-FileRecord $ExpectedObservations
if ($expected.bytes -le 0 -or $expected.bytes -gt 131072) { throw 'MULTIREFERENCE_HOST_WIRE_SIZE' }
$lines = [IO.File]::ReadAllLines($expected.path)
if ($lines.Count -ne 89) { throw 'MULTIREFERENCE_HOST_WIRE_ROWS' }
for ($index=0; $index -lt 88; $index++) {
    $row = $planned.cases[$index]
    $fields = $lines[$index].Split([char]9)
    if ($fields.Count -ne 7 -or $fields[0] -cne $row.id -or $fields[1] -cne 'PASS' -or $fields[2] -cne [string]$row.creationCalls -or $fields[3] -cne [string]$row.verificationCalls -or $fields[4] -cne [string]$row.constructorChecks -or $fields[5] -cne [string]($row.creationCalls+$row.verificationCalls)) { throw 'MULTIREFERENCE_HOST_WIRE_IDENTITY_OR_ACCOUNTING' }
}
if ($lines[-1] -cne ('K01'+[char]9+'NOT_EXECUTED_PLATFORM_CAPABILITY'+[char]9+'0'+[char]9+'0'+[char]9+'0'+[char]9+'0'+[char]9)) { throw 'MULTIREFERENCE_HOST_K01_NEX' }
if ($controller.stdout.TrimEnd([char]13,[char]10) -cne 'MULTIREFERENCE_HOST_SHARED88_PASS_K01_ANDROID_OPAQUE_NEX') { throw 'MULTIREFERENCE_HOST_COMPLETION_MARKER' }
$keys = [IO.Path]::GetFullPath($PairedFixtureDirectory)
$keyManifest = Get-FileRecord (Join-Path $keys 'SYNTHETIC-KEYS.tsv')
$hostRoot = Split-Path -Parent $expected.path
$usage = Get-FileRecord (Join-Path $hostRoot 'paired-key-usage.tsv')
$roles = @('EC_256_01','EC_384_01','EC_521_01','RSA_2048_01','EC_256_02','RSA_2048_02','EC_256_03')
$expectedUsage = @('manifestSha256'+[char]9+$keyManifest.sha256) + @($roles | ForEach-Object { 'key'+[char]9+$_ })
if ([IO.File]::ReadAllText($usage.path).Replace("`r`n","`n") -cne (($expectedUsage -join "`n")+"`n")) { throw 'MULTIREFERENCE_HOST_KEY_USAGE' }
$keyRows = [IO.File]::ReadAllLines($keyManifest.path)
if ($keyRows.Count -ne 7) { throw 'MULTIREFERENCE_KEY_ROLE_COUNT' }
$assets = @()
for ($index=0; $index -lt 7; $index++) {
    $fields = $keyRows[$index].Split([char]9)
    if ($fields.Count -ne 5 -or $fields[0] -cne $roles[$index]) { throw 'MULTIREFERENCE_KEY_ROLE_IDENTITY' }
    foreach ($pair in @(@('.public.x509',3),@('.SYNTHETIC.private.pk8',4))) {
        $name = $fields[0]+$pair[0]
        $record = Get-FileRecord (Join-Path $keys $name)
        if ($record.bytes -le 0 -or $record.bytes -gt 8192 -or $record.sha256 -cne $fields[$pair[1]]) { throw 'MULTIREFERENCE_KEY_BYTES_CHANGED' }
        $record.asset = 'paired/'+$name
        $assets += $record
    }
}
$keyManifest.asset = 'paired/SYNTHETIC-KEYS.tsv'
$assets += $keyManifest
$declaredInputs = Get-Content -LiteralPath $sourceManifest.path -Raw | ConvertFrom-Json -AsHashtable
if (@($declaredInputs.inputFiles).Count -ne 15 -or @($hostInputs.inputFiles).Count -ne 15) { throw 'MULTIREFERENCE_TECHNICAL_INPUT_COUNT' }
foreach ($declared in $declaredInputs.inputFiles) {
    $relative = $declared.path.Replace('verification/test-inputs/multireference/','')
    if ($relative -cnotmatch '^(?:assets/[A-Za-z0-9-]+[.]xml|goldens/(?:manifest[.]json|[A-Za-z0-9-]+[.]xml)|matrix[.]json)$') { throw 'MULTIREFERENCE_TECHNICAL_INPUT_PATH' }
    $record = Get-FileRecord (Join-Path $RepoRoot $declared.path)
    $compilerRecord = @($hostInputs.inputFiles | Where-Object { [IO.Path]::GetFullPath($_.path) -ieq $record.path })
    if ($record.sha256 -cne $declared.sha256 -or $record.bytes -ne $declared.bytes -or $compilerRecord.Count -ne 1 -or $compilerRecord[0].sha256 -cne $record.sha256 -or $record.bytes -le 0 -or $record.bytes -gt 131072) { throw 'MULTIREFERENCE_TECHNICAL_INPUT_CHANGED' }
    $record.asset = $relative
    $assets += $record
}
$publicDeclaration = Get-FileRecord (Join-Path $hostRoot 'public-fixture-declaration.tsv')
$originalDeclaration = Get-FileRecord (Join-Path (Split-Path -Parent $keys) 'public-fixture-declaration.tsv')
if ($publicDeclaration.sha256 -cne $originalDeclaration.sha256 -or $publicDeclaration.bytes -le 0 -or $publicDeclaration.bytes -gt 16384) { throw 'MULTIREFERENCE_PUBLIC_DECLARATION_CHANGED' }
$publicDeclaration.asset = 'public-fixture-declaration.tsv'
$expected.asset = 'host-observations.tsv'
$assets += $publicDeclaration,$expected
if ($assets.Count -ne 32 -or @($assets.asset | Select-Object -Unique).Count -ne 32) { throw 'MULTIREFERENCE_BOUND_ASSET_INVENTORY' }
$hostBinding = @{ inputs=(Get-FileRecord $HostInputsManifest); controller=(Get-FileRecord $HostControllerReceipt); launch=(Get-FileRecord $launchPath); argumentFile=(Get-FileRecord $argumentPath); observations=$expected; keyUsage=$usage; sharedSourceManifest=$sourceManifest; classesJar=$core; publicDeclaration=$publicDeclaration }
$binding = [ordered]@{ schema='multireference-android-runtime-v1'; profile='MultiReference'; coordinate=$producer.coordinate; aarSha256=$producer.artifacts.aar.sha256; classesJarSha256=$core.sha256; hostObservationsSha256=$expected.sha256; sharedSourceManifestSha256=$sourceManifest.sha256; pairedKeyManifestSha256=$keyManifest.sha256; publicDeclarationSha256=$publicDeclaration.sha256; matrixSha256=$matrix.sha256; assetSha256=[ordered]@{} }
foreach ($asset in $assets) { $binding.assetSha256[$asset.asset]=$asset.sha256 }
@{ assets=$assets; binding=$binding; hostBinding=$hostBinding }
