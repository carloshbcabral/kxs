param([string]$Archive, [switch]$AllowNetwork)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') { throw 'Only the qualified Windows x86_64 native formatter is supported by this recipe.' }
$manifest = Get-Content -Raw -LiteralPath "$PSScriptRoot/manifest.json" | ConvertFrom-Json -AsHashtable
$root = [IO.Path]::GetFullPath('../..', $PSScriptRoot)
$destination = Join-Path $root '.tools/ktfmt-0.65'
$executable = Join-Path $destination $manifest.executable
function Assert-Hash([string]$Path, [string]$Expected) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf) -or (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Expected) { throw "Formatter checksum mismatch: $Path" }
}
Assert-Hash "$PSScriptRoot/LICENSE" $manifest.licenseSha256
if (Test-Path -LiteralPath $executable) { Assert-Hash $executable $manifest.executableSha256; return }
if (Test-Path -LiteralPath $destination) { throw 'Incomplete formatter directory exists; preserve and inspect it before preparing a successor.' }
if (!$Archive) {
    if (!$AllowNetwork) { throw 'Provide the pinned local archive or explicitly use -AllowNetwork.' }
    $Archive = Join-Path $root '.tools/downloads/ktfmt-windows-x86_64-0.65.zip'
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Archive))
    if (!(Test-Path -LiteralPath $Archive)) { Invoke-WebRequest -Uri $manifest.archiveUrl -OutFile $Archive }
}
$Archive = [IO.Path]::GetFullPath($Archive)
Assert-Hash $Archive $manifest.archiveSha256
$zip = [IO.Compression.ZipFile]::OpenRead($Archive)
try {
    $entries = @($zip.Entries | Where-Object { $_.Name -ceq $manifest.executable })
    if ($entries.Count -ne 1) { throw 'Pinned archive must contain exactly one formatter executable.' }
    [void][IO.Directory]::CreateDirectory($destination)
    $inputStream = $entries[0].Open()
    $outputStream = [IO.File]::Open($executable, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $inputStream.CopyTo($outputStream) } finally { $outputStream.Dispose(); $inputStream.Dispose() }
} finally { $zip.Dispose() }
Assert-Hash $executable $manifest.executableSha256
@{ prepared = $true; version = $manifest.version; path = $executable; sha256 = $manifest.executableSha256 } | ConvertTo-Json
