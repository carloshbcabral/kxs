param(
    [Parameter(Mandatory)][string]$PackagingReadback,
    [Parameter(Mandatory)][string]$DestinationDirectory,
    [string]$BuildToolsVersion = '37.0.0',
    [string]$CommandLineToolsVersion = 'latest'
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/Detached-SdkFunctions.ps1"
. "$PSScriptRoot/MultiReference-SdkFunctions.ps1"
if (!$env:ANDROID_HOME -or !$env:JAVA_HOME) { throw 'Set explicit ANDROID_HOME and JAVA_HOME prerequisites.' }
$root = [IO.Path]::GetFullPath('..',$PSScriptRoot)
$packaging = Get-Content -LiteralPath $PackagingReadback -Raw | ConvertFrom-Json -AsHashtable
$build = Split-Path -Parent ([IO.Path]::GetFullPath($packaging.preparedInputs.path))
if ($packaging.profile -ceq 'Detached') { $null=Get-DdContext $packaging.preparedInputs.path; Assert-Dd ((Test-DdTrue $packaging.passed)) 'DD_SDK_PACKAGING' }
if ($packaging.profile -ceq 'MultiReference') { $null=Get-MrContext $packaging.preparedInputs.path; Assert-Dd ((Test-DdTrue $packaging.passed)) 'MR_SDK_PACKAGING' }
$out = Assert-NewOutput $DestinationDirectory $build
$appBuild = if ($build -ine [IO.Path]::GetFullPath("$root/build")) { "$build/app" } else { "$root/app/build" }
if (!$packaging.passed -or $packaging.variants.Count -ne 2) { throw 'Current complete APK packaging readback is required.' }
$sdk = [IO.Path]::GetFullPath($env:ANDROID_HOME); $jdk = [IO.Path]::GetFullPath($env:JAVA_HOME)
$exe = if ($IsWindows) { '.exe' } else { '' }
$java = "$jdk/bin/java$exe"
$buildTools = "$sdk/build-tools/$BuildToolsVersion"
$commandTools = "$sdk/cmdline-tools/$CommandLineToolsVersion"
$apksigner = "$buildTools/lib/apksigner.jar"; $dexdump = "$buildTools/dexdump$exe"
$analyzer = "$commandTools/lib/apkanalyzer-classpath.jar"
$tools = @($java,"$jdk/release",$apksigner,$dexdump,"$buildTools/source.properties","$commandTools/source.properties") + @(Get-ChildItem "$commandTools/lib" -Recurse -File | ForEach-Object FullName)
$toolFiles = @($tools | Select-Object -Unique | ForEach-Object { Get-FileRecord $_ })
if (!(Test-Path -LiteralPath $analyzer)) { throw 'Installed command-line APK analyzer is required.' }
[void][IO.Directory]::CreateDirectory($out)
$variants = @(); $negativeControls = @()
foreach ($variant in $packaging.variants) {
    $null = Assert-Record $variant.apk $root
    $dex = @(foreach ($record in $variant.dex) {
        $checked = Assert-Record $record $root; $checked.name = [IO.Path]::GetFileName($checked.path); $checked
    })
    $variants += @{ variant = $variant.variant; apk = $variant.apk.path; apkSha256 = $variant.apk.sha256; dex = $dex }
    $primary = @($dex | Where-Object name -CEQ 'classes.dex')
    if ($primary.Count -ne 1) { throw 'Expected one primary DEX per APK.' }
    $payload = [IO.File]::ReadAllBytes($primary[0].path); $bytes = [IO.File]::ReadAllBytes($variant.apk.path)
    if ($payload.Length -lt 128 -or $bytes.Length -gt 33554432) { throw 'Bounded APK/DEX payload required.' }
    $locations = [Collections.Generic.List[int]]::new()
    $start = [Array]::IndexOf($bytes,$payload[0])
    while ($start -ge 0) {
        $equal = $start + $payload.Length -le $bytes.Length
        for ($index = 1; $equal -and $index -lt 64; $index++) { $equal = $bytes[$start+$index] -eq $payload[$index] }
        if ($equal) {
            $window = [IO.MemoryStream]::new($bytes,$start,$payload.Length,$false)
            try { $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($window)).ToLowerInvariant() } finally { $window.Dispose() }
            if ($hash -ceq $primary[0].sha256) { $locations.Add($start) }
        }
        $start = [Array]::IndexOf($bytes,$payload[0],$start+1)
    }
    if ($locations.Count -ne 1) { throw 'Exact stored DEX payload not found once. Do not repack the signature negative.' }
    $offset = $locations[0] + $payload.Length - 1; $original = $bytes[$offset]; $bytes[$offset] = [byte]($original -bxor 1)
    $path = "$out/$($variant.variant)-signed-content-damaged.apk"; [IO.File]::WriteAllBytes($path,$bytes)
    $negative = @{ variant = $variant.variant; original = $variant.apk; mutated = $path; mutatedSha256 = (Get-Sha256 $path); changedOffset = $offset; bytesChanged = 1; lengthUnchanged = $true; originalRepacked = $false; storedEntrySha256 = $primary[0].sha256 }
    Write-NewJson "$out/$($variant.variant)-negative-control.json" $negative
    $negativeControls += "$out/$($variant.variant)-negative-control.json"
}
$plan = @{
    profile = if ($packaging.ContainsKey('profile')) { $packaging.profile } else { 'EcdsaEngine' }
    sdkRoot = $sdk; java = $java; javaHome = $jdk; buildToolsRoot = $buildTools; commandToolsRoot = $commandTools
    apksigner = $apksigner; dexdump = $dexdump; analyzer = $analyzer
    toolFiles = $toolFiles; variants = $variants; negativeControls = $negativeControls
    packagingReadback = (Get-FileRecord $PackagingReadback); mappingPath = "$appBuild/outputs/mapping/release/mapping.txt"
    nativeProcessesExpected = 6 + @($variants | ForEach-Object dex).Count; androidExecution = 'NEX'
}
Write-NewJson "$out/inspection-plan.json" $plan
$files = @($toolFiles) + @(Get-FileRecord $PackagingReadback) + @(Get-FileRecord $plan.mappingPath) + @(Get-FileRecord "$out/inspection-plan.json") + @($packaging.variants | ForEach-Object { $_.apk; $_.dex })
foreach ($path in $negativeControls) { $negative = Get-Content $path -Raw | ConvertFrom-Json -AsHashtable; $files += @(Get-FileRecord $path); $files += @(Get-FileRecord $negative.mutated) }
foreach ($name in @('Run-SdkInspection.ps1','Assess-SdkOutputs.ps1')) { $files += @(Get-FileRecord "$PSScriptRoot/$name") }
if ($packaging.profile -ceq 'Detached') {
    foreach ($name in @('Detached-SdkFunctions.ps1','Detached-NativeFunctions.ps1','Detached-AndroidReport.ps1','Detached-CaptureFunctions.ps1','Detached-AndroidFunctions.ps1','Common.ps1','Assert-DetachedQualificationRoot.ps1')) { $files += Get-FileRecord (Join-Path $PSScriptRoot $name) }
}
if ($packaging.profile -ceq 'MultiReference') {
    foreach ($name in @('MultiReference-SdkFunctions.ps1','MultiReference-NativeFunctions.ps1','MultiReference-AndroidReport.ps1','MultiReference-CaptureFunctions.ps1','MultiReference-AndroidFunctions.ps1','Assert-MultiReferenceQualificationRoot.ps1','Detached-AndroidFunctions.ps1','Common.ps1','Assert-DetachedQualificationRoot.ps1')) { $files += Get-FileRecord (Join-Path $PSScriptRoot $name) }
    $files += Get-FileRecord (Join-Path (Split-Path -Parent $PSScriptRoot) 'Prepare-MultiReferenceInputs.ps1')
    $files += Get-FileRecord (Join-Path (Split-Path -Parent $PSScriptRoot) 'multireference-source-selection.json')
}
Write-NewJson "$out/preexecution-freeze.json" @{ files = $files; nativeExecuted = $false }
@{ scope = 'IO_PREFLIGHT_ONLY'; SDK = 'NEX'; preparation = $out; freeze = (Get-FileRecord "$out/preexecution-freeze.json"); plannedNativeOperations = $plan.nativeProcessesExpected } | ConvertTo-Json -Depth 10
