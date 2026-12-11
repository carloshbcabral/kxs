Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$InteropRoot = [IO.Path]::GetFullPath('..', $PSScriptRoot)
function Require([bool]$Condition, [string]$Message) { if (!$Condition) { throw $Message } }
function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Record([string]$Path) {
    $file = Get-Item -LiteralPath $Path
    Require (!$file.PSIsContainer) 'Expected a regular file.'
    @{ path = $file.FullName; bytes = $file.Length; sha256 = Hash $file.FullName }
}
function Resolve-Bound($Value, [string]$Base) {
    Require (![string]::IsNullOrWhiteSpace($Value.path)) 'Missing bound path.'
    $path = [IO.Path]::GetFullPath($Value.path, $Base)
    Require ($Value.sha256 -cmatch '^[a-f0-9]{64}$' -and (Hash $path) -ceq $Value.sha256) 'Bound file changed.'
    $file = Record $path
    Require ($Value.bytes -eq $file.bytes) 'Bound file size differs.'
    $file
}
function Read-Json([string]$Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -AsHashtable }
function Save-New([string]$Path, $Value) {
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write([Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 90) + "`n")) }
    finally { $stream.Dispose() }
}
function New-Output([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $owned = [IO.Path]::GetFullPath("$InteropRoot/build/")
    $comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    Require ($full.StartsWith($owned, $comparison) -and !(Test-Path -LiteralPath $full)) 'Use a new directory under this module build/.'
    $ancestor = [IO.DirectoryInfo]::new($full).Parent
    while ($null -ne $ancestor) {
        Require (!$ancestor.Exists -or !($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Output reparse ancestor.'
        $ancestor = $ancestor.Parent
    }
    [void][IO.Directory]::CreateDirectory($full)
    $full
}
function Assert-Package {
    $manifest = Read-Json "$InteropRoot/package-files.json"
    $actual = @(Get-ChildItem -LiteralPath $InteropRoot -Recurse -File | ForEach-Object { [IO.Path]::GetRelativePath($InteropRoot, $_.FullName).Replace('\','/') } | Where-Object { !($_.StartsWith('build/', [StringComparison]::OrdinalIgnoreCase) -or $_.StartsWith('.gradle/', [StringComparison]::OrdinalIgnoreCase) -or $_.StartsWith('.kotlin/', [StringComparison]::OrdinalIgnoreCase)) -and $_ -cne 'package-files.json' })
    Require ($actual.Count -eq $manifest.files.Count) 'Tool package membership differs.'
    foreach ($file in $manifest.files) {
        Require ($file.path -cin $actual -and $file.path -cnotmatch '(^/|(^|/)\.\.(/|$)|:)') 'Unsafe package path.'
        $null = Resolve-Bound $file $InteropRoot
    }
    Record "$InteropRoot/package-files.json"
}
function Assert-Runtime([string]$Path) {
    $base = Split-Path -Parent ([IO.Path]::GetFullPath($Path))
    $runtime = Read-Json $Path
    Require ($runtime.schema -ceq 'kxs-independent-interop-runtime-v1' -and !$runtime.productDependency -and $runtime.friendFlags.Count -eq 0) 'Independent runtime contract differs.'
    Require ($runtime.entryClass -ceq 'kotlinxmlsigner.laboratory.ecdsainterop.CreationReceipts') 'Unexpected entry class.'
    $java = Resolve-Bound $runtime.java $base
    $pins = Read-Json "$InteropRoot/dependencies.json"
    Require ($runtime.dependencies.Count -eq 2) 'Exactly the two pinned runtime dependencies are required.'
    $dependencies = @(foreach ($pin in $pins.runtime) {
        $match = @($runtime.dependencies | Where-Object coordinate -CEQ $pin.coordinate)
        Require ($match.Count -eq 1 -and $match[0].sha256 -ceq $pin.sha256) 'Runtime dependency identity differs.'
        Resolve-Bound $match[0] $base
    })
    $classes = [IO.Path]::GetFullPath($runtime.classesDirectory, $base)
    $resources = @(Get-ChildItem -LiteralPath $classes -Recurse -File)
    Require ($resources.Count -eq 57 -and $runtime.resources.Count -eq 57) 'Compiled oracle must have exactly fifty-seven resources.'
    $expectedClasses = @('CreationAlgorithms','CreationColumn','CreationFiles','CreationInput','CreationIntegrity','CreationModelKt','CreationObservation','CreationReceipts','CreationReceiptsKt','CreationScenario','CreationVerificationKt','CreationVerificationKt$WhenMappings','InteropXmlKt','NativeObservation','RejectingXmlErrors','EnvelopingOracleMain','EnvelopingVerificationKt','EnvelopingVerificationKt$WhenMappings','EnvelopingNativeObservation','EnvelopingScenario','DetachedOracleMain','DetachedOracleMode','DetachedKeyRecipe','DetachedPayloadRecipe','DetachedRecipe','DetachedCaptureFiles','DetachedCaptureHashes','DetachedCapture','DetachedOracleWork','DetachedVerificationKt','DetachedVerificationKt$WhenMappings','ClosedDetachedResolver','DetachedScenario','DetachedNativeOperation','DetachedNativeCheck','DetachedResolverReceipt','DetachedNativeObservation','MultiClosedResolver','MultiOracleCapture','MultiOracleInputsKt','MultiOracleVerificationKt','MultiReferenceOracleMain','MultiReferenceOracleMainKt','AppendOracleCapture','AppendOracleFacts','AppendOracleGolden','AppendOracleInputsKt','AppendOracleMain','AppendOracleMainKt','AppendOracleModelKt','AppendOracleRecipe','AppendOracleResolver','AppendOracleResolverKt','AppendOracleShapeKt','AppendOracleSigner','AppendOracleVerificationKt')
    $expectedResources = @($expectedClasses | ForEach-Object { 'kotlinxmlsigner/laboratory/ecdsainterop/' + $_ + '.class' }) + @('META-INF/ecdsa_independent_creation.kotlin_module')
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($resource in $runtime.resources) {
        Require ($resource.path -cnotmatch '(^/|(^|/)\.\.(/|$)|:|\\)' -and $seen.Add($resource.path)) 'Invalid or duplicate class resource.'
        Require ($resource.path -cin $expectedResources) 'Unexpected independent class owner.'
        $null = Resolve-Bound $resource $classes
    }
    Require ($seen.SetEquals([string[]]$expectedResources)) 'The exact compiled oracle resource set differs.'
    foreach ($resource in $resources) { Require ($seen.Contains([IO.Path]::GetRelativePath($classes, $resource.FullName).Replace('\','/'))) 'Unlisted runtime class.' }
    $sourceRoot = "$InteropRoot/src/main/kotlin/kotlinxmlsigner/laboratory/ecdsainterop"
    $expectedSources = @('CreationModel.kt','CreationReceipts.kt','CreationVerification.kt','InteropXml.kt','EnvelopingOracleMain.kt','EnvelopingVerification.kt','DetachedOracleMain.kt','DetachedVerification.kt','MultiOracleInputs.kt','MultiOracleVerification.kt','MultiReferenceOracleMain.kt','AppendOracleInputs.kt','AppendOracleMain.kt','AppendOracleModel.kt','AppendOracleResolver.kt','AppendOracleShape.kt','AppendOracleVerification.kt')
    $sourceFiles = @(Get-ChildItem -LiteralPath $sourceRoot -File)
    Require ($runtime.sources.Count -eq 17 -and $sourceFiles.Count -eq 17 -and @($sourceFiles | Where-Object Name -CNotIn $expectedSources).Count -eq 0) 'Exactly seventeen declared source bindings required.'
    foreach ($source in $sourceFiles) {
        $relative = [IO.Path]::GetRelativePath($InteropRoot, $source.FullName).Replace('\','/')
        $row = @($runtime.sources | Where-Object path -CEQ $relative)
        Require ($row.Count -eq 1 -and $row[0].sha256 -ceq (Hash $source.FullName) -and $row[0].bytes -eq $source.Length) 'Runtime is not bound to the seventeen current sources.'
    }
    foreach ($name in @('compile','primary','format')) {
        $record = Resolve-Bound $runtime.quality[$name] $base
        $gate = Read-Json $record.path
        Require ($gate.schema -ceq 'kxs-independent-interop-quality-v1' -and $gate.gate -ceq $name -and $gate.passed -and $gate.nativeExit -eq 0 -and $gate.enabledWarnings.Count -eq 0 -and $gate.findings -eq 0) 'A fresh local oracle quality gate failed.'
        Require ($gate.sourceFingerprint -ceq $runtime.sourceFingerprint -and $gate.classesFingerprint -ceq $runtime.classesFingerprint) 'Quality receipts refer to different source/classes.'
    }
    [string[]]$sourceLines = @($runtime.sources | ForEach-Object { $_.path + "`t" + $_.sha256 + "`n" })
    [string[]]$classLines = @($runtime.resources | ForEach-Object { $_.path + "`t" + $_.sha256 + "`n" })
    [Array]::Sort($sourceLines, [StringComparer]::Ordinal)
    [Array]::Sort($classLines, [StringComparer]::Ordinal)
    $sourceText = $sourceLines -join ''
    $classText = $classLines -join ''
    foreach ($pair in @(@($sourceText,$runtime.sourceFingerprint),@($classText,$runtime.classesFingerprint))) {
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($pair[0]))).ToLowerInvariant()
        Require ($hash -ceq $pair[1]) 'Source/class fingerprint differs.'
    }
    @{ manifest = Record $Path; java = $java; classesDirectory = $classes; dependencies = $dependencies; value = $runtime }
}
