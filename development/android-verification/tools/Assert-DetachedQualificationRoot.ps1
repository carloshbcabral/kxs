# IO-only confinement for the separately selected Detached Android profile.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-DetachedQualificationPath([string]$Path) {
    if (![IO.Path]::IsPathFullyQualified($Path)) { throw 'DETACHED_QUALIFICATION_ABSOLUTE_PATH_REQUIRED' }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd([IO.Path]::DirectorySeparatorChar)
    $configuredRoot = [Environment]::GetEnvironmentVariable('KXS_ANDROID_QUALIFICATION_ROOT')
    if ([string]::IsNullOrWhiteSpace($configuredRoot) -or ![IO.Path]::IsPathFullyQualified($configuredRoot)) { throw 'KXS_ANDROID_QUALIFICATION_ROOT_ABSOLUTE_PATH_REQUIRED' }
    $privateBase = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($configuredRoot))
    $directory = [IO.DirectoryInfo]::new($full)
    if ($directory.Parent.FullName -ine $privateBase -or $directory.Name -cnotmatch '^detached-android-[0-9]{3}$') { throw 'DETACHED_QUALIFICATION_OWNED_LEAF_REQUIRED' }
    $full
}

function Assert-DetachedNoReparse([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    while ($null -ne $item) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'DETACHED_QUALIFICATION_REPARSE_REJECTED' }
        $item = if ($item -is [IO.FileInfo]) { $item.Directory } else { $item.Parent }
    }
}

function Assert-DetachedBoundFile($Record) {
    if (![IO.Path]::IsPathFullyQualified($Record.path)) { throw 'DETACHED_BOUND_ABSOLUTE_FILE_REQUIRED' }
    Assert-DetachedNoReparse $Record.path
    $file = Get-Item -LiteralPath $Record.path
    if ($file.PSIsContainer -or $Record.bytes -ne $file.Length -or $Record.sha256 -cnotmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Record.sha256) { throw 'DETACHED_BOUND_FILE_CHANGED' }
}

function Assert-DetachedQualificationRoot([string]$Path) {
    $full = Resolve-DetachedQualificationPath $Path
    Assert-DetachedNoReparse $full
    $preparedPath = Join-Path $full 'consumer-inputs.json'
    Assert-DetachedNoReparse $preparedPath
    $preparedFile = Get-Item -LiteralPath $preparedPath
    if ($preparedFile.PSIsContainer) { throw 'DETACHED_PREPARED_INPUT_FILE_REQUIRED' }
    $prepared = Get-Content -LiteralPath $preparedPath -Raw | ConvertFrom-Json -AsHashtable
    if ($prepared.schema -cne 'kxs-android-consumer-inputs-v1' -or $prepared.profile -cne 'Detached' -or $prepared.sourceCount -ne 29 -or $prepared.friendCoreAllowed -isnot [bool] -or $prepared.friendCoreAllowed -or @($prepared.sources).Count -ne 29 -or @($prepared.sourceOriginMap).Count -ne 29 -or @($prepared.assets).Count -ne 23) { throw 'DETACHED_PREPARED_PROFILE_REQUIRED' }
    if (![IO.Path]::IsPathFullyQualified($prepared.qualificationRoot) -or [IO.Path]::GetFullPath($prepared.qualificationRoot) -ine $full) { throw 'DETACHED_PREPARED_ROOT_BINDING_REQUIRED' }
    $stage = Join-Path $full 'staged-source'
    if ([IO.Path]::GetFullPath($prepared.sourceStageRoot) -ine $stage) { throw 'DETACHED_PREPARED_SOURCE_ROOT_REQUIRED' }
    $paths = @($prepared.sources.path | ForEach-Object { [IO.Path]::GetFullPath($_) })
    if (@($paths | Select-Object -Unique).Count -ne 29) { throw 'DETACHED_PREPARED_SOURCE_DUPLICATE' }
    foreach ($source in $prepared.sources) {
        if (![IO.Path]::GetFullPath($source.path).StartsWith($stage+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) { throw 'DETACHED_PREPARED_SOURCE_ESCAPE' }
        Assert-DetachedBoundFile $source
    }
    $actual = @(Get-ChildItem -LiteralPath $stage -Recurse -Force)
    if (@($actual | Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 }).Count -ne 0) { throw 'DETACHED_QUALIFICATION_REPARSE_REJECTED' }
    if (@($actual | Where-Object { !$_.PSIsContainer }).Count -ne 29) { throw 'DETACHED_PREPARED_SOURCE_INVENTORY' }
    $mappedPaths = @($prepared.sourceOriginMap | ForEach-Object { [IO.Path]::GetFullPath($_.staged.path) })
    if (@($mappedPaths | Select-Object -Unique).Count -ne 29 -or @($paths | Where-Object { $_ -notin $mappedPaths }).Count -ne 0) { throw 'DETACHED_PREPARED_SOURCE_MAPPING' }
    foreach ($mapping in $prepared.sourceOriginMap) {
        Assert-DetachedBoundFile $mapping.origin
        Assert-DetachedBoundFile $mapping.staged
        if ($mapping.origin.sha256 -cne $mapping.staged.sha256 -or $mapping.staged.path -notin $paths) { throw 'DETACHED_PREPARED_SOURCE_MAPPING' }
    }
    Assert-DetachedBoundFile $prepared.runtimeBinding
    if ([IO.Path]::GetFullPath($prepared.runtimeBinding.path) -ine (Join-Path $full 'runtime-binding.json')) { throw 'DETACHED_PREPARED_RUNTIME_BINDING_PATH' }
    $binding = Get-Content -LiteralPath $prepared.runtimeBinding.path -Raw | ConvertFrom-Json -AsHashtable
    if ($binding.schema -cne 'detached-android-runtime-v1' -or $binding.profile -cne 'Detached' -or $binding.assetSha256.psbase.Count -ne 23) { throw 'DETACHED_PREPARED_RUNTIME_PROFILE' }
    $assetNames = @($prepared.assets.asset)
    if (@($assetNames | Select-Object -Unique).Count -ne 23 -or @($assetNames | Where-Object { !$binding.assetSha256.Contains($_) }).Count -ne 0) { throw 'DETACHED_PREPARED_ASSET_INVENTORY' }
    foreach ($asset in $prepared.assets) {
        Assert-DetachedBoundFile $asset
        if ($binding.assetSha256[$asset.asset] -cne $asset.sha256) { throw 'DETACHED_PREPARED_ASSET_HASH' }
    }
    $full
}
