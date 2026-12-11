# Managed IO helpers. This file never starts a native process.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Get-AppendRecord([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $ancestor = [IO.FileInfo]::new($full)
    while ($null -ne $ancestor) {
        if ($ancestor.Exists -and ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'APPEND_REPARSE_INPUT' }
        $ancestor = if ($ancestor -is [IO.FileInfo]) { $ancestor.Directory } else { $ancestor.Parent }
    }
    $item = Get-Item -LiteralPath $full
    if ($item.PSIsContainer -or $item.Length -le 0) { throw 'APPEND_NONEMPTY_REGULAR_INPUT' }
    return @{path=$item.FullName;bytes=$item.Length;sha256=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()}
}
function Read-AppendJson([string]$Path) { return Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -AsHashtable -DateKind String }
function Assert-AppendRecord($Record, [string]$Base = '') {
    if ($Record -isnot [Collections.IDictionary] -or $Record.sha256 -cnotmatch '^[a-f0-9]{64}$' -or ($Record.bytes -isnot [int] -and $Record.bytes -isnot [long]) -or $Record.bytes -le 0) { throw 'APPEND_FILE_RECORD' }
    $path = if ([IO.Path]::IsPathFullyQualified($Record.path)) { $Record.path } elseif ($Base) { [IO.Path]::GetFullPath($Record.path,$Base) } else { throw 'APPEND_RELATIVE_RECORD_WITHOUT_BASE' }
    $actual = Get-AppendRecord $path
    if ($actual.bytes -ne $Record.bytes -or $actual.sha256 -cne $Record.sha256) { throw 'APPEND_BOUND_BYTES' }
    return $actual
}
function Write-AppendJson([string]$Path, $Value) {
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Path)))
    $stream = [IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 70)+"`n");$stream.Write($bytes) } finally { $stream.Dispose() }
}
function Copy-AppendFile([string]$Source,[string]$Destination) {
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Destination))
    [IO.File]::Copy($Source,$Destination,$false)
    $sourceRecord=Get-AppendRecord $Source;$copied=Get-AppendRecord $Destination
    if ($sourceRecord.sha256 -cne $copied.sha256 -or $sourceRecord.bytes -ne $copied.bytes) { throw 'APPEND_STAGE_BYTES' }
    return $copied
}
function Assert-AppendFreshRoot([string]$Path) {
    if (![IO.Path]::IsPathFullyQualified($Path) -or (Test-Path -LiteralPath $Path)) { throw 'APPEND_FRESH_ABSOLUTE_OUTPUT_REQUIRED' }
    $full=[IO.Path]::GetFullPath($Path)
    $ancestor=[IO.DirectoryInfo]::new($full).Parent
    while ($null -ne $ancestor) { if ($ancestor.Exists -and ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'APPEND_REPARSE_OUTPUT' };$ancestor=$ancestor.Parent }
    return $full
}
function Test-AppendSamePath([string]$Left,[string]$Right) {
    return [IO.Path]::IsPathFullyQualified($Left) -and [IO.Path]::IsPathFullyQualified($Right) -and [IO.Path]::GetFullPath($Left).Equals([IO.Path]::GetFullPath($Right),$(if($IsWindows){[StringComparison]::OrdinalIgnoreCase}else{[StringComparison]::Ordinal}))
}
function Normalize-AppendJson($Value) {
    if ($Value -is [Collections.IDictionary]) { $result=[ordered]@{};[string[]]$keys=@($Value.Keys);[Array]::Sort($keys,[StringComparer]::Ordinal);foreach($key in $keys){$result[$key]=Normalize-AppendJson $Value[$key]};return $result }
    if ($Value -is [Collections.IEnumerable] -and $Value -isnot [string]) { return ,@(foreach($item in $Value){Normalize-AppendJson $item}) }
    return $Value
}
function Bytes-AppendJson($Value) {
    # Unary comma preserves a single Byte[] instead of pipeline-unrolling its bytes.
    return ,([Text.UTF8Encoding]::new($false).GetBytes(((Normalize-AppendJson $Value)|ConvertTo-Json -Depth 60 -Compress)))
}