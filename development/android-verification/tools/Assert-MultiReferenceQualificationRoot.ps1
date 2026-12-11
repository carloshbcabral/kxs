# IO-only confinement for the separately selected MultiReference Android profile.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-MultiReferenceQualificationPath([string]$Path) {
    if (![IO.Path]::IsPathFullyQualified($Path)) { throw 'MULTIREFERENCE_QUALIFICATION_ABSOLUTE_PATH_REQUIRED' }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd([IO.Path]::DirectorySeparatorChar)
    $configuredRoot = [Environment]::GetEnvironmentVariable('KXS_ANDROID_QUALIFICATION_ROOT')
    if ([string]::IsNullOrWhiteSpace($configuredRoot) -or ![IO.Path]::IsPathFullyQualified($configuredRoot)) { throw 'KXS_ANDROID_QUALIFICATION_ROOT_ABSOLUTE_PATH_REQUIRED' }
    $privateBase = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($configuredRoot))
    $directory = [IO.DirectoryInfo]::new($full)
    if ($directory.Parent.FullName -ine $privateBase -or $directory.Name -cnotmatch '^multireference-android-[0-9]{3}$') { throw 'MULTIREFERENCE_QUALIFICATION_OWNED_LEAF_REQUIRED' }
    $full
}

function Assert-MultiReferenceNoReparse([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    while ($null -ne $item) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'MULTIREFERENCE_QUALIFICATION_REPARSE_REJECTED' }
        $item = if ($item -is [IO.FileInfo]) { $item.Directory } else { $item.Parent }
    }
}

function Assert-MultiReferenceBoundFile($Record) {
    if (![IO.Path]::IsPathFullyQualified($Record.path)) { throw 'MULTIREFERENCE_BOUND_ABSOLUTE_FILE_REQUIRED' }
    Assert-MultiReferenceNoReparse $Record.path
    $file = Get-Item -LiteralPath $Record.path
    if ($file.PSIsContainer -or $Record.bytes -ne $file.Length -or $Record.sha256 -cnotmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Record.sha256) { throw 'MULTIREFERENCE_BOUND_FILE_CHANGED' }
}

function Assert-MultiReferenceQualificationRoot([string]$Path) {
    $full = Resolve-MultiReferenceQualificationPath $Path
    Assert-MultiReferenceNoReparse $full
    $preparedPath = Join-Path $full 'consumer-inputs.json'
    Assert-MultiReferenceNoReparse $preparedPath
    $preparedFile = Get-Item -LiteralPath $preparedPath
    if ($preparedFile.PSIsContainer) { throw 'MULTIREFERENCE_PREPARED_INPUT_FILE_REQUIRED' }
    $prepared = Get-Content -LiteralPath $preparedPath -Raw | ConvertFrom-Json -AsHashtable
    if ($prepared.schema -cne 'kxs-android-consumer-inputs-v1' -or $prepared.profile -cne 'MultiReference' -or $prepared.sourceCount -ne 34 -or $prepared.friendCoreAllowed -isnot [bool] -or $prepared.friendCoreAllowed -or @($prepared.sources).Count -ne 34 -or @($prepared.sourceOriginMap).Count -ne 34 -or @($prepared.assets).Count -ne 32) { throw 'MULTIREFERENCE_PREPARED_PROFILE_REQUIRED' }
    if (![IO.Path]::IsPathFullyQualified($prepared.qualificationRoot) -or [IO.Path]::GetFullPath($prepared.qualificationRoot) -ine $full) { throw 'MULTIREFERENCE_PREPARED_ROOT_BINDING_REQUIRED' }
    $stage = Join-Path $full 'staged-source'
    if ([IO.Path]::GetFullPath($prepared.sourceStageRoot) -ine $stage) { throw 'MULTIREFERENCE_PREPARED_SOURCE_ROOT_REQUIRED' }
    $paths = @($prepared.sources.path | ForEach-Object { [IO.Path]::GetFullPath($_) })
    if (@($paths | Select-Object -Unique).Count -ne 34) { throw 'MULTIREFERENCE_PREPARED_SOURCE_DUPLICATE' }
    foreach ($source in $prepared.sources) {
        if (![IO.Path]::GetFullPath($source.path).StartsWith($stage+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) { throw 'MULTIREFERENCE_PREPARED_SOURCE_ESCAPE' }
        Assert-MultiReferenceBoundFile $source
    }
    $actual = @(Get-ChildItem -LiteralPath $stage -Recurse -Force)
    if (@($actual | Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 }).Count -ne 0) { throw 'MULTIREFERENCE_QUALIFICATION_REPARSE_REJECTED' }
    if (@($actual | Where-Object { !$_.PSIsContainer }).Count -ne 34) { throw 'MULTIREFERENCE_PREPARED_SOURCE_INVENTORY' }
    $mappedPaths = @($prepared.sourceOriginMap | ForEach-Object { [IO.Path]::GetFullPath($_.staged.path) })
    if (@($mappedPaths | Select-Object -Unique).Count -ne 34 -or @($paths | Where-Object { $_ -notin $mappedPaths }).Count -ne 0) { throw 'MULTIREFERENCE_PREPARED_SOURCE_MAPPING' }
    foreach ($mapping in $prepared.sourceOriginMap) {
        Assert-MultiReferenceBoundFile $mapping.origin
        Assert-MultiReferenceBoundFile $mapping.staged
        if ($mapping.origin.sha256 -cne $mapping.staged.sha256 -or $mapping.staged.path -notin $paths) { throw 'MULTIREFERENCE_PREPARED_SOURCE_MAPPING' }
    }
    Assert-MultiReferenceBoundFile $prepared.runtimeBinding
    if ([IO.Path]::GetFullPath($prepared.runtimeBinding.path) -ine (Join-Path $full 'runtime-binding.json')) { throw 'MULTIREFERENCE_PREPARED_RUNTIME_BINDING_PATH' }
    $binding = Get-Content -LiteralPath $prepared.runtimeBinding.path -Raw | ConvertFrom-Json -AsHashtable
    if ($binding.schema -cne 'multireference-android-runtime-v1' -or $binding.profile -cne 'MultiReference' -or @($binding.assetSha256.psbase.Keys).Count -ne 32) { throw 'MULTIREFERENCE_PREPARED_RUNTIME_PROFILE' }
    $assetNames = @($prepared.assets.asset)
    if (@($assetNames | Select-Object -Unique).Count -ne 32 -or @($assetNames | Where-Object { !$binding.assetSha256.Contains($_) }).Count -ne 0) { throw 'MULTIREFERENCE_PREPARED_ASSET_INVENTORY' }
    foreach ($asset in $prepared.assets) {
        Assert-MultiReferenceBoundFile $asset
        if ($binding.assetSha256[$asset.asset] -cne $asset.sha256) { throw 'MULTIREFERENCE_PREPARED_ASSET_HASH' }
    }
    $full
}
