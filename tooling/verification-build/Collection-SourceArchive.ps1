# Explicit legacy tool-source admission. Product, data and execution evidence never fall back.
function Initialize-CollectionSourceArchive([string]$AdmissionPath, [string]$AdmissionSha256) {
    $script:CollectionSourceMap = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
    $script:CollectionArchiveRecord = $null
    if ([string]::IsNullOrEmpty($AdmissionPath)) {
        if (![string]::IsNullOrEmpty($AdmissionSha256)) { throw 'SOURCE_ARCHIVE_PAIR_REQUIRED' }
        return
    }
    if ($AdmissionSha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'SOURCE_ARCHIVE_PIN_REQUIRED' }
    $admissionFile = Get-Item -LiteralPath $AdmissionPath
    $actualAdmissionHash = (Get-FileHash -LiteralPath $admissionFile.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualAdmissionHash -cne $AdmissionSha256) { throw 'SOURCE_ARCHIVE_PIN_MISMATCH' }
    $admittedSources = Get-Content -LiteralPath $admissionFile.FullName -Raw | ConvertFrom-Json
    $allowed = @(
        'tooling/verification-build/Common.ps1', 'tooling/verification-build/Gradle-Child.ps1',
        'tooling/verification-build/Read-Collection.ps1', 'tooling/verification-build/Read-CollectionIdentity.ps1',
        'tooling/verification-build/Report-Coverage.ps1', 'tooling/verification-build/Report-CoverageInputs.ps1',
        'tooling/verification-runner/ArgumentFile.ps1', 'tooling/verification-runner/Bootstrap.ps1',
        'tooling/verification-runner/Checks.ps1', 'tooling/verification-runner/Collectors.ps1',
        'tooling/verification-runner/Export-Inputs.ps1', 'tooling/verification-runner/Primary.ps1',
        'tooling/verification-runner/Process.ps1', 'tooling/verification-runner/README.md',
        'tooling/verification-runner/recipe-manifest.json', 'tooling/verification-runner/Run.ps1',
        'tooling/verification-runner/Test-Inputs.ps1'
    )
    if ($admittedSources.schema -cne 'frozen-verification-source-archive-v1' -or $admittedSources.scope -cne 'EXACT_TOOL_SOURCES_ONLY_NOT_PRODUCT_DATA_REPORTS_OR_RECEIPTS' -or $admittedSources.dataFallbackPermitted -ne $false -or $admittedSources.oldInputsRewritten -ne $false -or $admittedSources.allBytesIdentical -ne $true -or $admittedSources.files.Count -ne 17) { throw 'SOURCE_ARCHIVE_SCOPE_INVALID' }
    foreach ($binding in @($admittedSources.collectionInputs, $admittedSources.collectionAssessment)) {
        if ((Get-Item -LiteralPath $binding.path).Length -ne $binding.bytes -or (Get-FileHash -LiteralPath $binding.path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $binding.sha256) { throw 'SOURCE_ARCHIVE_EVIDENCE_CHANGED' }
    }
    if ($admittedSources.collectionInputs.sha256 -cne $expectedRunnerInputHash -or [IO.Path]::GetFullPath($admittedSources.collectionInputs.path) -ine $runnerInputPath -or $admittedSources.sourceRecipeSha256 -cne $runnerInputs.runnerRecipe.sha256) { throw 'SOURCE_ARCHIVE_INPUT_MISMATCH' }
    $archiveRoot = Split-Path -Parent $admissionFile.FullName
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($entry in $admittedSources.files) {
        Assert-CollectionArchiveEntry $entry $allowed $names $archiveRoot $runnerInputs.repositoryRoot
        $script:CollectionSourceMap.Add([IO.Path]::GetFullPath($entry.original.path), $entry)
    }
    $script:CollectionArchiveRecord = @{ path = $admissionFile.FullName; bytes = $admissionFile.Length; sha256 = $actualAdmissionHash }
}
function Assert-CollectionArchiveEntry($Entry, [string[]]$Allowed, [Collections.Generic.HashSet[string]]$Names, [string]$ArchiveRoot, [string]$RepositoryRoot) {
    if ($Entry.relativePath -cnotin $Allowed -or !$Names.Add($Entry.relativePath) -or $Entry.kind -cne 'RETIRED_TOOL_SOURCE_OR_RECIPE' -or [IO.Path]::GetFullPath($Entry.original.path) -ine [IO.Path]::GetFullPath((Join-Path $RepositoryRoot $Entry.relativePath)) -or [IO.Path]::GetFullPath($Entry.archived.path) -ine [IO.Path]::GetFullPath((Join-Path $ArchiveRoot $Entry.relativePath)) -or $Entry.original.sha256 -cnotmatch '^[a-f0-9]{64}$' -or $Entry.original.bytes -le 0 -or $Entry.original.sha256 -cne $Entry.archived.sha256 -or $Entry.original.bytes -ne $Entry.archived.bytes) { throw 'SOURCE_ARCHIVE_ENTRY_INVALID' }
    if ((Get-Item -LiteralPath $Entry.archived.path).Length -ne $Entry.original.bytes -or (Get-FileHash -LiteralPath $Entry.archived.path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Entry.original.sha256) { throw 'SOURCE_ARCHIVE_BYTES_CHANGED' }
}
function Resolve-CollectionToolPath([string]$Path) {
    $fullPath = [IO.Path]::GetFullPath($Path)
    if ($script:CollectionSourceMap.ContainsKey($fullPath)) { return $script:CollectionSourceMap[$fullPath].archived.path }
    return $fullPath
}
function Resolve-CollectionBoundRecord($Record) {
    $fullPath = [IO.Path]::GetFullPath($Record.path)
    if ($script:CollectionSourceMap.ContainsKey($fullPath)) {
        $entry = $script:CollectionSourceMap[$fullPath]
        if ($entry.original.sha256 -ceq $Record.sha256 -and $entry.original.bytes -eq $Record.bytes) { return $entry.archived.path }
    }
    return $fullPath
}
function Install-CollectionArchiveReaders {
    if ($script:CollectionSourceMap.Count -eq 0) { return }
    # Scoped to this reader invocation; only the explicit seventeen tool paths are resolved.
    function script:Hash([string]$Path) { (Get-FileHash -LiteralPath (Resolve-CollectionToolPath $Path) -Algorithm SHA256).Hash.ToLowerInvariant() }
    function script:Json([string]$Path) { Get-Content -LiteralPath (Resolve-CollectionToolPath $Path) -Raw | ConvertFrom-Json }
    function script:Assert-FileRecord($Record) {
        Require ($null -ne $Record -and $Record.path -is [string] -and [IO.Path]::IsPathFullyQualified($Record.path) -and $Record.sha256 -cmatch '^[0-9a-f]{64}$' -and $Record.bytes -gt 0) 'An absolute generated file identity is required.'
        $resolved = Resolve-CollectionBoundRecord $Record
        Require ((Get-Item -LiteralPath $resolved).Length -eq $Record.bytes -and (Hash $resolved) -ceq $Record.sha256) 'Generated file bytes changed.'
    }
    function script:Assert-BootstrapFiles {
        foreach ($binding in @(@{ record = $runnerInputs.runnerRecipe; root = Split-Path -Parent (Resolve-CollectionToolPath $runnerInputs.runnerRecipe.path) }, @{ record = $runnerInputs.testInputs; root = $runnerInputs.repositoryRoot })) {
            Assert-FileRecord $binding.record
            $manifest = Json $binding.record.path
            foreach ($file in $manifest.files) {
                Require (![IO.Path]::IsPathRooted($file.path) -and '..' -cnotin $file.path.Split('/')) 'Unsafe bootstrap file path.'
                Assert-FileRecord ([pscustomobject]@{ path = Join-Path $binding.root $file.path; bytes = $file.bytes; sha256 = $file.sha256 })
            }
        }
    }
}
