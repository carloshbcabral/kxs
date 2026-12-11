# Shared IO-only helpers. Native execution is isolated in Invoke-OwnedProcess.ps1.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Get-Sha256([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Get-FileRecord([string]$Path) {
    $item = Get-Item -LiteralPath $Path
    if ($item.PSIsContainer) { throw 'Expected a regular file.' }
    @{ path = $item.FullName; bytes = $item.Length; sha256 = (Get-Sha256 $item.FullName) }
}
function Write-NewJson([string]$Path, $Value) {
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Path)))
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 90) + "`n")
        $stream.Write($bytes)
    } finally { $stream.Dispose() }
}
function Resolve-InputPath([string]$Base, [string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'Missing input path.' }
    [IO.Path]::GetFullPath($Path, $Base)
}
function Assert-Record($Record, [string]$Base) {
    $path = Resolve-InputPath $Base $Record.path
    if ($Record.sha256 -cnotmatch '^[a-f0-9]{64}$' -or (Get-Sha256 $path) -cne $Record.sha256) { throw 'Pinned artifact changed.' }
    Get-FileRecord $path
}
function Assert-NewOutput([string]$Path, [string]$OwnedRoot) {
    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetFullPath($OwnedRoot).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    $comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    if (!$full.StartsWith($root, $comparison) -or (Test-Path -LiteralPath $full)) { throw 'Use a new directory inside the owned build root.' }
    $ancestor = [IO.DirectoryInfo]::new($full).Parent
    while ($null -ne $ancestor) {
        if ($ancestor.Exists -and ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Output reparse ancestor.' }
        $ancestor = $ancestor.Parent
    }
    $full
}
