Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Require([bool]$Condition, [string]$Message) { if (!$Condition) { throw $Message } }
function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Json([string]$Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json }
function Properties([string]$Path) {
    Require (Test-Path -LiteralPath $Path -PathType Leaf) 'Native summary absent.'
    $fields = [ordered]@{}
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        $at = $line.IndexOf('=')
        Require ($at -gt 0 -and $at -lt $line.Length - 1) 'Malformed native summary.'
        $key = $line.Substring(0, $at)
        Require (!$fields.Contains($key)) 'Duplicate native summary key.'
        $fields[$key] = $line.Substring($at + 1)
    }
    return $fields
}
function Record([string]$Path) {
    $file = Get-Item -LiteralPath $Path
    Require (!$file.PSIsContainer -and $file.Length -gt 0) 'Nonempty reporting input required.'
    return [ordered]@{ path = $file.FullName; bytes = $file.Length; sha256 = Hash $file.FullName }
}
function Assert-Record($Value) {
    $actual = Record $Value.path
    Require ($actual.sha256 -ceq $Value.sha256 -and $actual.bytes -eq $Value.bytes) 'Reporting input bytes changed.'
}
function Same-ReportingPath([string]$Left, [string]$Right) {
    $comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    return [string]::Equals([IO.Path]::GetFullPath($Left), [IO.Path]::GetFullPath($Right), $comparison)
}
function Save-NewJson([string]$Path, $Value) {
    Require (!(Test-Path -LiteralPath $Path)) 'Preserve the existing reporting output.'
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent ([IO.Path]::GetFullPath($Path))))
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 30) + "`n", [Text.UTF8Encoding]::new($false))
}
function Initialize-ReportingContext([string]$IdentityDirectory, [string]$OwnershipInputs) {
    $script:reportingIdentities = [ordered]@{ core = [IO.Path]::GetFullPath((Join-Path $IdentityDirectory 'core.identity')); vendor = [IO.Path]::GetFullPath((Join-Path $IdentityDirectory 'vendor.identity')) }
    foreach ($kind in @('core', 'vendor')) { $fields = Properties $script:reportingIdentities[$kind]; Require ($fields.schema -ceq 'coverage-identity-v1' -and $fields.kind -ceq $kind) 'Reporting identity schema/scope differs.' }
    $inputs = Json $OwnershipInputs
    Require ($inputs.schema -ceq 'coverage-patch-ownership-inputs-v1') 'Current patch ownership inputs are required.'
    foreach ($record in @($inputs.source, $inputs.map, $inputs.policy)) { Assert-Record $record }
    Require (Same-ReportingPath $inputs.policy.path (Join-Path $PSScriptRoot 'ownership-policy.json')) 'Patch ownership policy path differs.'
    $policy = Json $inputs.policy.path
    Require ($policy.schema -ceq 'coverage-patch-ownership-policy-v1' -and $policy.sourceLineCount -eq 72 -and $policy.executableRows -eq 51 -and $policy.requiredLinePercent -eq 95 -and $policy.requiredBranchPercent -eq 90) 'Patch ownership policy scope differs.'
    Require ($inputs.source.sha256 -ceq $policy.sourceSha256 -and $inputs.map.sha256 -ceq $policy.mapSha256 -and $inputs.csv -ceq $policy.csv -and $inputs.sourceLineCount -eq $policy.sourceLineCount) 'Patch ownership policy binding differs.'
    $script:collectionInputs = [pscustomobject]@{ patchOwnership = $inputs }
    . (Join-Path $PSScriptRoot 'Patch-Ownership.ps1')
    Assert-CurrentPatchOwnership (Properties $script:reportingIdentities.vendor)
}
function Get-ReporterDiagnostics([string]$LogPath, [string]$SocketDirectory) {
    Require (Test-Path -LiteralPath $LogPath -PathType Leaf) 'Reporter diagnostic log absent.'
    $option = $null
    if ($SocketDirectory) {
        Require ([IO.Path]::IsPathFullyQualified($SocketDirectory) -and $SocketDirectory -notmatch '\s') 'One explicit absolute socket option is required.'
        $option = 'Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=' + $SocketDirectory
    }
    $lines = @([IO.File]::ReadAllLines($LogPath) | Where-Object { $_ -ne '' -and ($null -eq $option -or $_ -cne $option) })
    $pattern = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../detekt-source/warnings-regex.txt')).TrimEnd()
    $text = $lines -join "`n"
    $warnings = [regex]::IsMatch($text, $pattern, [Text.RegularExpressions.RegexOptions]::Multiline) -or $text -match '(?im)Some classes do not match with execution data|Execution data for class .+ does not match|For report generation the same class files must be used|pom metadata warnings'
    return [pscustomobject]@{ lines = $lines; blocking = [bool]$warnings; unexpectedSocketOption = @($lines | Where-Object { $_ -cmatch 'Picked up (?:JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS|_JAVA_OPTIONS):' }).Count -gt 0 }
}
. (Join-Path $PSScriptRoot 'Patch-Ownership.ps1')
. (Join-Path $PSScriptRoot 'Native-Summary.ps1')
