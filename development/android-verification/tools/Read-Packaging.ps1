param(
    [Parameter(Mandatory)][string]$BuildTerminal,
    [Parameter(Mandatory)][string]$DestinationDirectory,
    [string]$PreparedInputs = "$PSScriptRoot/../build/consumer-inputs.json"
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/Detached-AndroidFunctions.ps1"
. "$PSScriptRoot/MultiReference-AndroidFunctions.ps1"
$root = [IO.Path]::GetFullPath('..', $PSScriptRoot)
$build = Split-Path -Parent ([IO.Path]::GetFullPath($PreparedInputs))
$out = Assert-NewOutput $DestinationDirectory $build
$prepared = Get-Content -LiteralPath $PreparedInputs -Raw | ConvertFrom-Json -AsHashtable
$isEnveloping = $prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Enveloping'
$isDetached = $prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Detached'
$isMultiReference = $prepared.ContainsKey('profile') -and $prepared.profile -ceq 'MultiReference'
$isPublicProfile = $isEnveloping -or $isDetached -or $isMultiReference
if ($isDetached) { $detachedContext = Get-DdContext $PreparedInputs; $root=$detachedContext.toolProjectRoot }
if ($isMultiReference) { $multiReferenceContext = Get-MrContext $PreparedInputs; $root=$multiReferenceContext.toolProjectRoot }
$expectedAssets = if ($isMultiReference) { 33 } elseif ($isDetached) { 24 } elseif ($isPublicProfile) { 19 } else { 76 }
$expectedProductClasses = if ($prepared.ContainsKey('productClassFiles')) { $prepared.productClassFiles } else { 271 }
$terminal = Get-Content -LiteralPath $BuildTerminal -Raw | ConvertFrom-Json -AsHashtable
$commonController = $null
if ($terminal.stdout -is [string]) {
    if (!$isPublicProfile -or $terminal.exited -isnot [bool] -or !$terminal.exited -or $terminal.pid -le 0) { throw 'An actual successful public-profile Common controller is required.' }
    $controllerRoot = Split-Path -Parent ([IO.Path]::GetFullPath($BuildTerminal))
    $launchPath = Join-Path $controllerRoot 'launch.json'
    $launch = Get-Content -LiteralPath $launchPath -Raw | ConvertFrom-Json -AsHashtable
    $expectedArguments = @('-NoLogo','-NoProfile','-File',"$root/tools/Build-Child.ps1",'-QualificationRoot',$build)
    if ($launch.pid -ne $terminal.pid -or $launch.arguments.Count -ne $expectedArguments.Count) { throw 'Actual build launch/result identity differs.' }
    foreach ($index in 0..($expectedArguments.Count - 1)) {
        if ($index -cin @(3,5)) {
            if ([IO.Path]::GetFullPath($launch.arguments[$index]) -ine [IO.Path]::GetFullPath($expectedArguments[$index])) { throw 'Actual build script or qualification root differs.' }
        } elseif ($launch.arguments[$index] -cne $expectedArguments[$index]) { throw 'Actual build arguments differ.' }
    }
    $null = Assert-Record $launch.executable $controllerRoot
    $stdoutPath = Join-Path $controllerRoot 'stdout.log'
    $stderrPath = Join-Path $controllerRoot 'stderr.log'
    if ([IO.File]::ReadAllText($stdoutPath) -cne $terminal.stdout -or [IO.File]::ReadAllText($stderrPath) -cne $terminal.stderr) { throw 'Actual build streams differ from the native result.' }
    $commonController = @{ profile = 'ACTUAL_COMMON_LAUNCH_RESULT_AND_STREAMS'; launch = Get-FileRecord $launchPath; nativeResult = Get-FileRecord $BuildTerminal; originalNativeOutcomeRewritten = $false }
    $terminal.stdout = Get-FileRecord $stdoutPath
    $terminal.stderr = Get-FileRecord $stderrPath
    $terminal.arguments = $launch.arguments
}
if ($terminal.passed -isnot [bool] -or !$terminal.passed -or $terminal.nativeExit -ne 0 -or $terminal.timedOut -isnot [bool] -or $terminal.timedOut -or $terminal.warnings.Count -ne 0) { throw 'A completed strict warning-free build is required.' }
$null = Assert-Record $terminal.stdout (Split-Path -Parent $BuildTerminal)
$null = Assert-Record $terminal.stderr (Split-Path -Parent $BuildTerminal)
if ([IO.File]::ReadAllText($terminal.stdout.path) -cnotmatch '(?m)^KXS_ANDROID_BUILD_STRICT_PASS\r?$') { throw 'Missing completed strict metadata/locks admission.' }
if (@($terminal.arguments | Where-Object { $_ -cin @('--write-locks','-WriteLocks') }).Count -gt 0) { throw 'Admission requires a completed strict build without --write-locks.' }
$null = Assert-Record $prepared.runtimeBinding $root
$null = Assert-Record $prepared.dependencyVerification $root
if ($prepared.ContainsKey('globalDependencyVerification')) { $null = Assert-Record $prepared.globalDependencyVerification $root }
foreach ($mapping in $prepared.sourceOriginMap) {
    $null = Assert-Record $mapping.origin $root; $null = Assert-Record $mapping.staged $root
    if ($mapping.origin.sha256 -cne $mapping.staged.sha256) { throw 'Staged caller differs.' }
}
$lint = (& "$PSScriptRoot/Verify-LintSourceModel.ps1" -PreparedInputs $PreparedInputs | Out-String) | ConvertFrom-Json -AsHashtable
$bridgeBuild = if ($build -ine [IO.Path]::GetFullPath("$root/build")) { "$build/bridge" } else { "$root/bridge/build" }
$appBuild = if ($build -ine [IO.Path]::GetFullPath("$root/build")) { "$build/app" } else { "$root/app/build" }
$typed = Get-Content "$bridgeBuild/reports/typed-inputs.json" -Raw | ConvertFrom-Json -AsHashtable
$runtime = Get-Content "$appBuild/reports/runtime-inputs.json" -Raw | ConvertFrom-Json -AsHashtable
$product = [IO.Compression.ZipFile]::OpenRead($prepared.friendClassesJar)
try { $productNames = @($product.Entries | Where-Object { $_.FullName.EndsWith('.class',[StringComparison]::Ordinal) } | ForEach-Object FullName) } finally { $product.Dispose() }
if ((Get-Sha256 $prepared.friendClassesJar) -cne $prepared.friendClassesJarSha256 -or $productNames.Count -ne $expectedProductClasses -or @($productNames | Select-Object -Unique).Count -ne $expectedProductClasses) { throw 'The admitted actual product class inventory differs.' }
if ($isPublicProfile) {
    $null = Assert-Record $prepared.hostBinding.classesJar $root
    if ($typed.compileNoFriend -ne $true -or $prepared.friendCoreAllowed -ne $false) { throw 'Enveloping must use the actual no-friend compiler profile.' }
}
if ($isDetached) {
    Assert-Dd ((Test-DdInteger $terminal.nativeExit) -and (Test-DdInteger $terminal.pid)) 'DD_PACKAGING_NATIVE_IDENTITY'
    Assert-Dd ((Test-DdTrue $typed.compileNoFriend) -and (Test-DdFalse $prepared.friendCoreAllowed) -and $typed.profile -ceq 'Detached' -and (Test-DdFalse $typed.incrementalCompilation) -and $typed.incrementalReason -ceq 'DISABLED_WINDOWS_CROSS_DRIVE_SOURCE_RELATIVIZATION') 'DD_PACKAGING_PROFILE'
    Assert-Dd (@($typed.sources).Count -eq 29 -and @($typed.exactSourceOriginMap).Count -eq 29 -and [IO.Path]::GetFullPath($typed.normalAndroidSourceRoot) -ieq [IO.Path]::GetFullPath($prepared.sourceStageRoot)) 'DD_PACKAGING_SOURCES'
    Assert-Dd ((@($typed.sources | Sort-Object) -join '|') -ceq (@($prepared.sources.path | Sort-Object) -join '|')) 'DD_PACKAGING_SOURCES'
    Assert-Dd ((Test-DdTrue $typed.lintCheckGeneratedSources) -and $expectedProductClasses -eq $prepared.productClassFiles) 'DD_PACKAGING_PROFILE'
}
if ($isMultiReference) {
    Assert-Dd ((Test-DdInteger $terminal.nativeExit) -and (Test-DdInteger $terminal.pid)) 'MR_PACKAGING_NATIVE_IDENTITY'
    Assert-Dd ((Test-DdTrue $typed.compileNoFriend) -and (Test-DdFalse $prepared.friendCoreAllowed) -and $typed.profile -ceq 'MultiReference' -and (Test-DdFalse $typed.incrementalCompilation) -and $typed.incrementalReason -ceq 'DISABLED_WINDOWS_CROSS_DRIVE_SOURCE_RELATIVIZATION') 'MR_PACKAGING_PROFILE'
    Assert-Dd (@($typed.sources).Count -eq 34 -and @($typed.exactSourceOriginMap).Count -eq 34 -and [IO.Path]::GetFullPath($typed.normalAndroidSourceRoot) -ieq [IO.Path]::GetFullPath($prepared.sourceStageRoot)) 'MR_PACKAGING_SOURCES'
    Assert-Dd ((@($typed.sources | Sort-Object) -join '|') -ceq (@($prepared.sources.path | Sort-Object) -join '|')) 'MR_PACKAGING_SOURCES'
    Assert-Dd ((Test-DdTrue $typed.lintCheckGeneratedSources) -and $expectedProductClasses -eq $prepared.productClassFiles) 'MR_PACKAGING_PROFILE'
}
[void][IO.Directory]::CreateDirectory($out)
$variants = @(foreach ($variant in @('debug','release')) {
    $compiler = $typed.variants[$variant]
    if ($compiler.jvmTarget -cne '17' -or !$compiler.warningsAsErrors -or @($compiler.libraries).Count -ne 9) { throw 'Compiler target/warnings/classpath changed.' }
    if ($isDetached -or $isMultiReference) {
        Assert-Dd ((Test-DdTrue $compiler.warningsAsErrors) -and (@($compiler.freeCompilerArgs | Sort-Object) -join '|') -ceq (@('-Xexplicit-api=strict','-Xjsr305=strict') -join '|')) 'DD_PACKAGING_COMPILER'
        $destination=[IO.Path]::GetFullPath($compiler.destination)
        Assert-Dd ($destination.StartsWith([IO.Path]::GetFullPath("$build/bridge/").TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'DD_PACKAGING_OUTPUT_PATH'
        Assert-DetachedNoReparse $destination
    }
    $ownFiles = @(Get-ChildItem -LiteralPath $compiler.destination -Recurse -File)
    $ownClassCount = @($ownFiles | Where-Object Extension -CEQ '.class').Count
    if ($isPublicProfile) {
        if ($ownClassCount -le 0 -or $ownFiles.Count -ne $ownClassCount + 1 -or @($compiler.freeCompilerArgs | Where-Object { $_.StartsWith('-Xfriend-paths',[StringComparison]::Ordinal) }).Count -ne 0) { throw 'Actual no-friend public-profile class/module inventory differs.' }
    } elseif ($ownClassCount -ne 90 -or $ownFiles.Count -ne 91) { throw 'Own compiled class/metadata inventory changed; requalify explicitly.' }
    $ownNames = @($ownFiles | ForEach-Object { [IO.Path]::GetRelativePath($compiler.destination,$_.FullName).Replace([char]92,[char]47) })
    if (@($ownNames | Where-Object { $_ -cin $productNames }).Count -gt 0) { throw 'Caller shadows a product class.' }
    $rows = @($runtime.variants[$variant])
    if ($rows.Count -ne 9 -or @($rows.coordinate | Select-Object -Unique).Count -ne 9) { throw 'Normal runtime graph differs from the shared qualification.' }
    foreach ($row in $rows) { $null = Assert-Record $row $root; if ($row.coordinate -cmatch 'bouncycastle|spongycastle') { throw 'Forbidden runtime provider.' } }
    $core = @($rows | Where-Object coordinate -CEQ $prepared.coordinate)
    if ($core.Count -ne 1 -or $core[0].sha256 -cne $prepared.aarSha256) { throw 'App did not resolve the pinned normal AAR.' }
    $bridge = @($rows | Where-Object coordinate -CEQ 'project :bridge')
    if ($bridge.Count -ne 1) { throw 'Expected the normal bridge artifact.' }
    $aar = [IO.Compression.ZipFile]::OpenRead($bridge[0].path)
    try {
        $entries = @($aar.Entries | Where-Object FullName -CEQ 'classes.jar')
        if ($entries.Count -ne 1) { throw 'Bridge classes.jar inventory.' }
        $stream = $entries[0].Open(); $memory = [IO.MemoryStream]::new()
        try { $stream.CopyTo($memory); $memory.Position = 0; $jar = [IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Read,$true)
            try {
                $files = @($jar.Entries | Where-Object { !$_.FullName.EndsWith('/') })
                if ($files.Count -ne $ownFiles.Count -or @($jar.Entries.FullName | Select-Object -Unique).Count -ne $jar.Entries.Count) { throw 'Bridge resource inventory differs.' }
                foreach ($file in $files) {
                    if ($file.FullName -cnotin $ownNames) { throw 'Unexpected bridge resource.' }
                    $input = $file.Open()
                    try { $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($input)).ToLowerInvariant() } finally { $input.Dispose() }
                    if ($hash -cne (Get-Sha256 (Join-Path $compiler.destination $file.FullName))) { throw 'Bridge resource differs from the typed caller output.' }
                }
            } finally { $jar.Dispose() }
        } finally { $stream.Dispose(); $memory.Dispose() }
    } finally { $aar.Dispose() }
    $apkPath = "$appBuild/outputs/apk/$variant/app-$variant.apk"
    $apk = Get-FileRecord $apkPath
    $zip = [IO.Compression.ZipFile]::OpenRead($apkPath)
    try {
        if (@($zip.Entries.FullName | Select-Object -Unique).Count -ne $zip.Entries.Count) { throw 'APK has duplicate archive names.' }
        $assets = @($zip.Entries | Where-Object { $_.FullName.StartsWith('assets/') -and !$_.FullName.EndsWith('/') })
        if ($assets.Count -ne $expectedAssets) { throw 'APK bound asset inventory differs.' }
        foreach ($entry in $assets) {
            $name = $entry.FullName.Substring(7)
            $expected = if ($name -ceq 'runtime-binding.json') { $prepared.runtimeBinding.sha256 } else { @($prepared.assets | Where-Object asset -CEQ $name).sha256 }
            if (@($expected).Count -ne 1 -or $entry.Length -gt 131072) { throw 'APK asset is unexpected or unbounded.' }
            if ($isMultiReference) {
                $bound=if($name -ceq 'runtime-binding.json'){$prepared.runtimeBinding}else{@($prepared.assets | Where-Object asset -CEQ $name)[0]}
                Assert-Dd ($entry.Length -gt 0 -and $entry.Length -eq $bound.bytes) 'MR_PACKAGING_ASSET_LENGTH'
            }
            if ($isDetached) {
                $bound=if($name -ceq 'runtime-binding.json'){$prepared.runtimeBinding}else{@($prepared.assets | Where-Object asset -CEQ $name)[0]}
                Assert-Dd ($entry.Length -eq $bound.bytes -and ($entry.Length -gt 0 -or ($name -ceq 'detached/empty.bin' -and $bound.sha256 -ceq 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'))) 'DD_PACKAGING_ASSET_LENGTH'
            }
            $input = $entry.Open()
            try { $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($input)).ToLowerInvariant() } finally { $input.Dispose() }
            if ($hash -cne $expected) { throw 'APK bound asset changed.' }
        }
        $dex = @(foreach ($entry in $zip.Entries | Where-Object FullName -CMatch '^classes(?:[2-9][0-9]*)?[.]dex$') {
            $path = Join-Path "$out/$variant" $entry.FullName
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $path))
            $input = $entry.Open(); $output = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try { $input.CopyTo($output) } finally { $input.Dispose(); $output.Dispose() }
            Get-FileRecord $path
        })
        if ($dex.Count -lt 1) { throw 'No real APK DEX payloads.' }
    } finally { $zip.Dispose() }
    @{ variant = $variant; apk = $apk; dex = $dex; runtime = $rows; callerClassFiles = $ownClassCount; productClassFiles = $expectedProductClasses; boundApkAssets = $expectedAssets }
})
$result = @{
    schema = 'kxs-android-packaging-v1'; passed = $true; variants = $variants
    profile = if ($isMultiReference) { 'MultiReference' } elseif ($isDetached) { 'Detached' } elseif ($isEnveloping) { 'Enveloping' } else { 'EcdsaEngine' }
    preparedInputs = (Get-FileRecord $PreparedInputs); buildTerminal = (Get-FileRecord $BuildTerminal)
    commonControllerReadback = $commonController
    typedInputs = (Get-FileRecord "$bridgeBuild/reports/typed-inputs.json"); runtimeInputs = (Get-FileRecord "$appBuild/reports/runtime-inputs.json")
    lintModel = $lint; localAnalyzerExceptionStillRequired = $true; androidExecution = 'NEX'; releaseQualified = $false
}
if ($isDetached) {
    $result.readerSource=Get-FileRecord $PSCommandPath
    $result.readerSupportSources=@('Common.ps1','Assert-DetachedQualificationRoot.ps1','Detached-AndroidFunctions.ps1','Verify-LintSourceModel.ps1') | ForEach-Object { Get-FileRecord (Join-Path $PSScriptRoot $_) }
    $result.detachedEvidence=@{sourceCount=29;dataAssets=23;apkAssets=24;compileNoFriend=$true;incrementalCompilation=$false;scope='ACTUAL_APK_COMPILER_RUNTIME_LINT_BYTES_NOT_ANDROID_EXECUTION'}
    $result.compilerFiles=@{}
    foreach($variant in @('debug','release')) {
        $compiler=$typed.variants[$variant]
        $result.compilerFiles[$variant]=@{libraries=@($compiler.libraries | ForEach-Object { Get-FileRecord $_ });outputs=@(Get-ChildItem -LiteralPath $compiler.destination -Recurse -File | Sort-Object FullName | ForEach-Object { Get-FileRecord $_.FullName })}
    }
}
if ($isMultiReference) {
    $result.readerSource=Get-FileRecord $PSCommandPath
    $result.readerSupportSources=@('Common.ps1','Assert-DetachedQualificationRoot.ps1','Detached-AndroidFunctions.ps1','Assert-MultiReferenceQualificationRoot.ps1','MultiReference-AndroidFunctions.ps1','Verify-LintSourceModel.ps1') | ForEach-Object { Get-FileRecord (Join-Path $PSScriptRoot $_) }
    $result.readerSupportSources += Get-FileRecord (Join-Path (Split-Path -Parent $PSScriptRoot) 'Prepare-MultiReferenceInputs.ps1')
    $result.readerSupportSources += Get-FileRecord (Join-Path (Split-Path -Parent $PSScriptRoot) 'multireference-source-selection.json')
    $result.multireferenceEvidence=@{sourceCount=34;dataAssets=32;apkAssets=33;compileNoFriend=$true;incrementalCompilation=$false;scope='ACTUAL_APK_COMPILER_RUNTIME_LINT_BYTES_NOT_ANDROID_EXECUTION'}
    $result.compilerFiles=@{}
    foreach($variant in @('debug','release')) {
        $compiler=$typed.variants[$variant]
        $result.compilerFiles[$variant]=@{libraries=@($compiler.libraries | ForEach-Object { Get-FileRecord $_ });outputs=@(Get-ChildItem -LiteralPath $compiler.destination -Recurse -File | Sort-Object FullName | ForEach-Object { Get-FileRecord $_.FullName })}
    }
}
Write-NewJson "$out/result.json" $result
$result | ConvertTo-Json -Depth 30
