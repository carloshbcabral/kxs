param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [switch]$UpdateLocks,
    [string]$R70DeclarationDirectory,
    [string]$GradleInitScript,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedGradleInitSha256,
    [ValidatePattern('^attempt-[0-9]{3}$')][string]$CoreVerificationAttempt,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$CoreVerificationScopeSha256
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/../verification-runner/Checks.ps1"
function Assert-CallerProducerManifest($Value) {
    $as4Pools = (Get-CallerAs4Selection $Value).pools
    $names = @(Get-ClosedCallerPoolNames $as4Pools)
    if ($Value.schema -cne 'kxs-packaged-caller-inputs-v1' -or ($Value.pools.name -join '|') -cne ($names -join '|')) {
        throw 'Current exact caller pool inputs required.'
    }
    Assert-ClosedCallerProfiles $Value.runtimeProfiles $as4Pools
    $as4Bridge = @($Value.pools | Where-Object name -CEQ 'as4-bridge')
    if ($as4Pools -and ($as4Bridge.Count -ne 1 -or $as4Bridge[0].kind -cne 'JAR' -or
        (Get-BuildRecord $as4Bridge[0].path).sha256 -cne $as4Bridge[0].sha256)) { throw 'The AS4 bridge archive differs.' }
    if ($Value.runtimeJars.Count -ne 7 -or $Value.analysisClasspath.Count -eq 0) { throw 'Current real runtime and legacy analysis classpaths required.' }
    foreach ($pool in $Value.pools) {
        $friend = $pool.name -cnotin @('public','enveloping','detached','multireference','multisignature','as4-transport')
        if ($pool.friend -isnot [bool] -or $pool.friend -ne $friend) { throw 'Caller friendship differs from its explicit pool policy.' }
        $expectedClasspath = if ($pool.name -ceq 'as4-transport') { @($Value.productJar) + @($Value.runtimeJars) + @($as4Bridge[0]) }
        elseif ($pool.name -cin @('enveloping','detached','multireference','multisignature','as4-bridge')) { @($Value.productJar) + @($Value.runtimeJars) }
        else { @($Value.analysisClasspath) }
        if ($pool.analysisClasspath.Count -ne $expectedClasspath.Count) { throw 'Caller analysis classpath population differs.' }
        $expectedPaths = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $expectedClasspath) {
            $path = [IO.Path]::GetFullPath($entry.path)
            if (!$expectedPaths.TryAdd($path, $entry)) { throw 'Duplicate expected analysis classpath input.' }
        }
        foreach ($entry in $pool.analysisClasspath) {
            $path = [IO.Path]::GetFullPath($entry.path)
            if (!$expectedPaths.ContainsKey($path)) { throw 'Unexpected caller analysis classpath input.' }
            $expected = $expectedPaths[$path]
            if ($entry.sha256 -cne $expected.sha256 -or $entry.bytes -ne $expected.bytes) { throw 'Caller analysis classpath identity differs.' }
            [void]$expectedPaths.Remove($path)
        }
        if ($expectedPaths.Count -ne 0) { throw 'Missing caller analysis classpath input.' }
    }
}
function Resolve-CallerR70Directory([string]$Directory) {
    if (![IO.Path]::IsPathFullyQualified($Directory)) { throw 'An explicit R70 declaration directory must be absolute.' }
    $selected = [IO.Path]::GetFullPath($Directory)
    $buildRoot = [IO.Path]::GetFullPath((Join-Path $script:VerificationProject 'build')).TrimEnd('\', '/')
    if (!$selected.StartsWith($buildRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'An explicit R70 declaration directory must stay inside the project build root.' }
    $ancestor = [IO.DirectoryInfo]::new($selected)
    while ($null -ne $ancestor) {
        $item = try { Get-Item -LiteralPath $ancestor.FullName -Force -ErrorAction Stop } catch [Management.Automation.ItemNotFoundException] { $null }
        if ($null -ne $item -and (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint))) { throw 'R70 declaration ancestors must be ordinary directories without reparse points.' }
        $ancestor = $ancestor.Parent
    }
    return $selected
}
$r70Directory = if ([string]::IsNullOrEmpty($R70DeclarationDirectory)) { $null } else { Resolve-CallerR70Directory $R70DeclarationDirectory }
$gradleInit = $null
if ($GradleInitScript -or $ExpectedGradleInitSha256) {
    if (!$GradleInitScript -or !$ExpectedGradleInitSha256 -or ![IO.Path]::IsPathFullyQualified($GradleInitScript)) {
        throw 'An explicit absolute Gradle init script and SHA256 are required together.'
    }
    $gradleInit = Get-BuildRecord $GradleInitScript
    if ($gradleInit.sha256 -cne $ExpectedGradleInitSha256) { throw 'The explicit Gradle init script hash differs.' }
}
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Preserve the previous caller build attempt.' }
[void][IO.Directory]::CreateDirectory($output)
$arguments = @(':verification:exportPackagedCallerInputs', '--offline', '--no-daemon', '--no-build-cache', '--max-workers=1', '--console=plain', '--warning-mode=fail', '--dependency-verification=strict')
if ($null -ne $gradleInit) { $arguments += @('--init-script', $gradleInit.path) }
if ($UpdateLocks) { $arguments += '--write-locks' }
if ($null -ne $r70Directory) { $arguments += '-Pr70DeclarationDirectory=' + $r70Directory }
$corePrefix = ''
$hasConstructorProbe = $false
if ($CoreVerificationAttempt) {
    $arguments += '-PcoreVerificationAttempt=' + $CoreVerificationAttempt
    $corePrefix = "core-verification/$CoreVerificationAttempt/"
}
$hasAs4OdfScope = $false
$hasAs4OrdinaryScope = $false
$hasOdfReadScope = $false
$hasFiscalStandaloneScope = $false
$hasFiscalProfile076Scope = $false
$hasFiscalScope = $false
if ($CoreVerificationScopeSha256) {
    if (!$CoreVerificationAttempt) { throw 'An explicit coverage scope requires a numbered core attempt.' }
    $arguments += '-PcoreVerificationScopeSha256=' + $CoreVerificationScopeSha256
    $scope = Get-BuildRecord "$script:VerificationProject/build/${corePrefix}scope/scope.json"
    if ($scope.sha256 -cne $CoreVerificationScopeSha256) { throw 'The caller coverage scope hash differs.' }
    $scopeDeclaration = Get-Content -LiteralPath $scope.path -Raw | ConvertFrom-Json -AsHashtable
    $hasAs4OdfScope = $null -ne $scopeDeclaration['as4OdfBinding']
    $hasAs4OrdinaryScope = $null -ne $scopeDeclaration['as4OrdinaryBinding']
    $hasOdfReadScope = $null -ne $scopeDeclaration['odfReadBinding']
    $hasFiscalStandaloneScope = $null -ne $scopeDeclaration['fiscalStandaloneBinding']
    $hasFiscalProfile076Scope = $null -ne $scopeDeclaration['fiscalProfile076Binding']
    $hasFiscalScope = $null -ne $scopeDeclaration['fiscalExpandedBinding']
    $hasConstructorProbe = $scopeDeclaration['internalSignatureLimits'] -eq $true
}
Write-BuildJson "$output/gradle-arguments.json" $arguments
$native = Invoke-VerificationChild (Get-Process -Id $PID).Path @('-NoLogo', '-NoProfile', '-File', "$PSScriptRoot/Gradle-Child.ps1", '-ArgumentsFile', "$output/gradle-arguments.json") "$output/controller"
if (!$native.passed) { throw 'The current caller controller failed or warned.' }
if ($null -ne $gradleInit -and (Get-BuildRecord $gradleInit.path).sha256 -cne $gradleInit.sha256) {
    throw 'The explicit Gradle init script changed during the caller build.'
}
$manifestPath = "$script:VerificationProject/verification/build/${corePrefix}reports/caller-inputs.json"
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -AsHashtable
if ($hasAs4OdfScope -ne ($manifest['as4OdfCollector'] -eq $true)) { throw 'Caller producer scope and AS4/ODF admission differ.' }
if ($hasAs4OrdinaryScope -ne ($manifest['as4OrdinaryCollector'] -eq $true)) { throw 'Caller producer scope and AS4-only admission differ.' }
if ($hasOdfReadScope -ne ($manifest['odfReadCollector'] -eq $true)) { throw 'Caller producer scope and ODF reader admission differ.' }
if ($hasFiscalStandaloneScope -ne (Get-CallerFiscalStandaloneSelection $manifest)) { throw 'Caller producer scope and fiscal standalone admission differ.' }
if ($hasFiscalProfile076Scope -ne (Get-CallerFiscalProfile076Selection $manifest)) { throw 'Caller producer scope and fiscal 076 admission differ.' }
Assert-CallerProducerManifest $manifest
$receipts = @(foreach ($pool in $manifest.pools) {
    $lines = @($native.stdout -split '\r?\n' | Where-Object { $_ -cmatch ('^> Task ' + [regex]::Escape($pool.taskPath) + '(?: |$)') })
    if ($lines.Count -ne 1 -or $lines[0] -match '\b(?:FAILED|SKIPPED|NO-SOURCE|FROM-CACHE)\b' -or $lines[0] -cnotmatch ('^> Task ' + [regex]::Escape($pool.taskPath) + '(?: UP-TO-DATE)?$')) { throw 'Actual compiler task outcome is missing or outside the admitted executed/up-to-date profile.' }
    $outcome = if ($lines[0].EndsWith(' UP-TO-DATE', [StringComparison]::Ordinal)) { 'UP_TO_DATE' } else { 'EXECUTED' }
    $receipt = @{ schema = 'gradle-kgp-pool-receipt-v1'; scope = 'GRADLE_KGP_POOL'; pool = $pool.name; taskPath = $pool.taskPath; taskOutcome = $outcome; controllerReceipt = Get-BuildRecord "$output/controller/result.json"; controllerLog = Get-BuildRecord "$output/controller/stdout.log"; sourceInputs = $pool.sourceInputs; outputs = $pool.resources; productJar = $manifest.productJar; friend = $pool.friend; analysisClasspath = $pool.analysisClasspath; passed = $true; nativeExit = $native.nativeExit; exited = $native.exited; timedOut = $native.timedOut; warnings = $native.warnings; compilerIsSeparateProcess = $false; callerManifest = Get-BuildRecord $manifestPath; lockUpdateRequested = [bool]$UpdateLocks }
    $receipt.r70DeclarationDirectory = $r70Directory
    if ($pool.name -ceq 'internal') {
        $replacementPath = ':verification:compileR70DeclarationKotlin'
        $replacement = @($native.stdout -split '\r?\n' | Where-Object { $_ -cmatch ('^> Task ' + [regex]::Escape($replacementPath) + '(?: |$)') })
        if ($replacement.Count -ne 1 -or $replacement[0] -cnotmatch ('^> Task ' + [regex]::Escape($replacementPath) + '(?: UP-TO-DATE)?$')) { throw 'Actual generated declaration compiler outcome is missing or inadmissible.' }
        $receipt.replacementTaskPath = $replacementPath
        $receipt.replacementTaskOutcome = $(if ($replacement[0].EndsWith(' UP-TO-DATE', [StringComparison]::Ordinal)) { 'UP_TO_DATE' } else { 'EXECUTED' })
        $classes = @($pool.resources | Where-Object resource -CLike '*.class')
        $metadata = @($pool.resources | Where-Object resource -CLike '*.kotlin_module')
        $constructorProbe = 'kotlinxmlsigner/qualification/limits/SignatureLimitConstructorProbeKt.class'
        $expectedClasses = 845 + [int]$hasConstructorProbe + [int]$hasFiscalScope * 22 + [int]($hasAs4OdfScope -or $hasOdfReadScope) * 3
        if (($constructorProbe -cin $classes.resource) -ne $hasConstructorProbe -or
            $classes.Count -ne $expectedClasses -or $metadata.Count -ne 1 -or
            $pool.resources.Count -ne ($expectedClasses + 1)) {
            throw 'Current internal caller archive class and metadata scope differs.'
        }
        $receipt.replacementClasses = 3
        $receipt.preservedClasses = $classes.Count - $receipt.replacementClasses
        $receipt.preservedMetadata = $metadata.Count
    }
    $path = "$output/$($pool.name).json"
    Write-BuildJson $path $receipt
    Get-BuildRecord $path
})
Write-BuildJson "$output/summary.json" @{ schema = 'packaged-caller-build-summary-v1'; passed = $true; controller = Get-BuildRecord "$output/controller/result.json"; callerManifest = Get-BuildRecord $manifestPath; compileReceipts = $receipts; r70DeclarationDirectory = $r70Directory; productRecompiledIntoCallers = $false; behaviorExecuted = $false }
@{ passed = $true; summary = "$output/summary.json"; poolReceipts = $receipts } | ConvertTo-Json -Depth 6
