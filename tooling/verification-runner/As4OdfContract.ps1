function Get-As4OdfGroups {
    @(
        @{ name = 'as4PublicEnvelope9'; entry = 'kotlinxmlsigner.verification.as4.pinned.As4PublicEnvelopeCoverage'; pool = 'public'; profile = 'legacy'; prefix = 'AS4PUB'; cases = 9; fixtureCount = 10; arguments = 4 },
        @{ name = 'as4MultipartInternal13'; entry = 'kotlinxmlsigner.qualification.as4.transport.As4MultipartHostCoverage'; pool = 'as4-transport'; profile = 'as4-multipart'; prefix = 'AS4INT'; cases = 13; fixtureCount = 15; arguments = 1 },
        @{ name = 'odfPublicConformance22'; entry = 'kotlinxmlsigner.verification.odf.OdfPublicConformanceCoverage'; pool = 'public'; profile = 'legacy'; prefix = 'ODFCONF'; cases = 22; fixtureCount = 24; arguments = 4 },
        @{ name = 'odfInternalSignatureLimits5'; entry = 'kotlinxmlsigner.verification.odf.OdfSignatureBudgetCoverage'; pool = 'internal'; profile = 'legacy'; prefix = 'ODFSIGLIMIT'; cases = 5; fixtureCount = 2; arguments = 2 },
        @{ name = 'odfPublicPositive3'; entry = 'kotlinxmlsigner.verification.odf.OdfPublicBoundedCoverage'; pool = 'public'; profile = 'legacy'; prefix = 'ODFPO'; cases = 3; fixtureCount = 5; arguments = 6; mode = 'positive' },
        @{ name = 'odfPublicBounds2'; entry = 'kotlinxmlsigner.verification.odf.OdfPublicBoundedCoverage'; pool = 'public'; profile = 'legacy'; prefix = 'ODFBOUND'; cases = 2; fixtureCount = 2; arguments = 3; mode = 'bounds' }
    )
}

function Get-As4OdfCallerRoles {
    [ordered]@{
        'verification/src/as4public/kotlin/kotlinxmlsigner/verification/as4/pinned/PinnedAs4Consumer.kt' = 'public'
        'verification/src/as4public/kotlin/kotlinxmlsigner/verification/as4/pinned/As4PublicEnvelopeCoverage.kt' = 'public'
        'verification/src/as4bridge/kotlin/kotlinxmlsigner/qualification/as4/bridge/As4AndroidProbe.kt' = 'as4-bridge'
        'verification/src/as4transport/kotlin/kotlinxmlsigner/qualification/as4/transport/As4MultipartHostCoverage.kt' = 'as4-transport'
        'verification/src/odfpublic/kotlin/kotlinxmlsigner/verification/odf/OdfPublicConformanceCoverage.kt' = 'public'
        'verification/src/odfpublic/kotlin/kotlinxmlsigner/verification/odf/OdfPublicBoundedCoverage.kt' = 'public'
        'verification/src/odfinternal/kotlin/kotlinxmlsigner/verification/odf/OdfSignatureBudgetCoverage.kt' = 'internal'
    }
}

function Assert-As4OdfExternalFile($Record, [string]$RepositoryRoot) {
    Assert-FileRecord $Record
    $root = [IO.Path]::GetFullPath($RepositoryRoot).TrimEnd([char]92,[char]47) + [IO.Path]::DirectorySeparatorChar
    $path = [IO.Path]::GetFullPath($Record.path)
    if ($path.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)) { throw 'AS4/ODF external inputs must stay outside the repository.' }
    $node = Get-Item -LiteralPath $path -Force
    while ($null -ne $node) {
        if ($node.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'AS4/ODF external inputs cannot traverse a reparse point.' }
        $node = if ($node -is [IO.FileInfo]) { $node.Directory } else { $node.Parent }
    }
    $path
}

function Read-As4OdfBinding($Record, [string]$RepositoryRoot) {
    $null = Assert-As4OdfExternalFile $Record $RepositoryRoot
    $binding = Get-Content -LiteralPath $Record.path -Raw | ConvertFrom-Json -AsHashtable
    if ($binding.schema -cne 'private-as4-odf-collector-binding-v1' -or
        ($binding.Keys -join '|') -cne 'schema|productClassesSha256|callers|groups' -or
        $binding.productClassesSha256 -cnotin @(
            '9dfaf1ea551ece85ad4ce5d28df098d1f5ff06b3282a94654e06f9d63f429207',
            'f7abd86cbe39d0d3ca359ddda6beb89fbdd9b8eb8b4f3b472e232cb23e6be874'
        )) {
        throw 'Expected the exact private AS4/ODF binding schema and product classes.'
    }
    $roles = Get-As4OdfCallerRoles
    if (($binding.callers.path -join '|') -cne ($roles.Keys -join '|')) { throw 'AS4/ODF caller source closure differs.' }
    foreach ($caller in $binding.callers) {
        if ($caller.pool -cne $roles[$caller.path]) { throw 'AS4/ODF caller role differs.' }
        Assert-FileRecord ([pscustomobject]@{ path = Join-Path $RepositoryRoot $caller.path; bytes = $caller.bytes; sha256 = $caller.sha256 })
    }
    $definitions = @(Get-As4OdfGroups)
    if (($binding.groups.name -join '|') -cne ($definitions.name -join '|')) { throw 'AS4/ODF group ordering differs.' }
    foreach ($definition in $definitions) {
        $group = @($binding.groups | Where-Object name -CEQ $definition.name)[0]
        if ($group.rows.Count -ne $definition.cases -or $group.fixtures.Count -ne $definition.fixtureCount -or
            $group.arguments.Count -ne $definition.arguments) { throw 'AS4/ODF group population or arguments differ.' }
        $allowed = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($fixture in $group.fixtures) {
            $path = Assert-As4OdfExternalFile $fixture $RepositoryRoot
            if (!$allowed.Add($path)) { throw 'AS4/ODF fixture paths repeat within one group.' }
        }
        $covered = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        for ($index = 0; $index -lt $group.arguments.Count; $index++) {
            $argument = $group.arguments[$index]
            if ($index -eq 0 -and $definition.ContainsKey('mode')) {
                if ($argument -cne $definition.mode) { throw 'AS4/ODF fixed workload selector differs.' }
                continue
            }
            if (!$argument -or ![IO.Path]::IsPathFullyQualified($argument)) { throw 'AS4/ODF runtime fixture argument must be absolute.' }
            $argument = [IO.Path]::GetFullPath($argument)
            if ($allowed.Contains($argument)) { [void]$covered.Add($argument); continue }
            $children = @($allowed | Where-Object { [IO.Path]::GetDirectoryName($_) -ieq $argument })
            if (!$children.Count -or !(Test-Path -LiteralPath $argument -PathType Container)) {
                throw 'AS4/ODF runtime fixture argument lacks matching pins.'
            }
            foreach ($file in $children) { [void]$covered.Add($file) }
        }
        if (!$covered.SetEquals($allowed)) { throw 'AS4/ODF fixture pins differ from argument closure.' }
        for ($index = 0; $index -lt $group.rows.Count; $index++) {
            $id = '{0}{1:000}' -f $definition.prefix, ($index + 1)
            $row = $group.rows[$index]
            if ($row.id -cne $id -or $row.stdout -cnotmatch '\APASS [^\r\n]+\z') { throw 'AS4/ODF native row identity differs.' }
        }
    }
    return $binding
}

function New-As4OdfSpec($Group, $Definition, [string]$BindingSha256) {
    [ordered]@{
        group = $Definition.name; matrix = $Definition.name + '-v1'; entrypoint = $Definition.entry
        pool = $Definition.pool; callerRuntimeProfile = $Definition.profile; arguments = @()
        argumentMode = 'PINNED_AS4_ODF_READ_ONLY'; collectionProtocol = 'AS4_ODF_ORDERED_NATIVE_ROWS'
        expectedNativeExit = 0; expectedAllPassed = $true; matrixSha256 = $BindingSha256
        populations = @([ordered]@{ label = 'cases'; count = $Definition.cases; ids = @($Group.rows.id) })
    }
}

function Assert-As4OdfSpec($Spec, $Expected) {
    foreach ($name in @('group','matrix','entrypoint','pool','callerRuntimeProfile','argumentMode','collectionProtocol','expectedNativeExit','expectedAllPassed','matrixSha256')) {
        if ($Spec.$name -cne $Expected.$name) { throw 'AS4/ODF group does not match the closed scope.' }
    }
    if ($Spec.arguments.Count -ne 0 -or $Spec.populations.Count -ne 1 -or
        $Spec.populations[0].label -cne 'cases' -or $Spec.populations[0].count -ne $Expected.populations[0].count -or
        ($Spec.populations[0].ids -join '|') -cne ($Expected.populations[0].ids -join '|')) {
        throw 'AS4/ODF case identifiers differ.'
    }
}

function Read-As4OdfReport($Spec, $Group, $Native, [string]$SocketDirectory) {
    $lf = [string][char]10
    $crlf = [string][char]13 + $lf
    $launcher = 'Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=' + $SocketDirectory
    if ($Native.nativeExit -ne 0 -or $Native.stdout -isnot [string] -or
        $Native.stderr -cnotin @('', ($launcher + $lf), ($launcher + $crlf)) -or
        $Native.stdout.Replace($crlf,$lf) -cne (($Group.rows.stdout -join $lf) + $lf)) {
        throw 'AS4/ODF native observations differ.'
    }
    [ordered]@{
        schema = 'as4-odf-derived-report-v1'; matrix = $Spec.matrix; matrixSha256 = $Spec.matrixSha256
        completed = $true; allPassed = $true
        cases = @($Group.rows | ForEach-Object { [ordered]@{ id = $_.id; status = 'PASS'; observation = $_.stdout } })
    }
}
