#requires -Version 7.6

function Get-As4OrdinaryGroups {
    @(
        @{ name='as4PublicEnvelope9'; entry='kotlinxmlsigner.verification.as4.pinned.As4PublicEnvelopeCoverage'; pool='public'; profile='legacy'; cases=9; fixtureCount=10; arguments=4
            ids=@(1..9 | ForEach-Object { 'AS4PUB{0:D3}' -f $_ }) },
        @{ name='as4MultipartOrdinary11'; entry='kotlinxmlsigner.qualification.as4.transport.OrdinaryMultipartReplay'; pool='as4-transport'; profile='as4-multipart'; cases=11; fixtureCount=13; arguments=1
            ids=@((1..10 + @(13)) | ForEach-Object { 'AS4INT{0:D3}' -f $_ }) }
    )
}

function Get-As4OrdinaryCallerRoles {
    [ordered]@{
        'verification/src/as4public/kotlin/kotlinxmlsigner/verification/as4/pinned/PinnedAs4Consumer.kt'='public'
        'verification/src/as4public/kotlin/kotlinxmlsigner/verification/as4/pinned/As4PublicEnvelopeCoverage.kt'='public'
        'verification/src/as4bridge/kotlin/kotlinxmlsigner/qualification/as4/bridge/As4AndroidProbe.kt'='as4-bridge'
        'verification/src/as4transportordinary/kotlin/kotlinxmlsigner/qualification/as4/transport/OrdinaryMultipartReplay.kt'='as4-transport'
    }
}

function Assert-As4OrdinaryScopeMode($Scope) {
    Require ($null -ne (Get-DeclaredCoverageScopeKey $Scope 'as4OrdinaryBinding') -and $null -ne $Scope.as4OrdinaryBinding -and
        $null -eq (Get-DeclaredCoverageScopeKey $Scope 'as4OdfBinding')) 'AS4_ORDINARY_MODE'
}

function Assert-As4OrdinaryFields($Value,[string[]]$Fields,[string]$ErrorCode) {
    Require ($Value -is [Collections.IDictionary] -and $Value.Count -eq $Fields.Count -and
        @($Value.Keys | Where-Object { $_ -cnotin $Fields }).Count -eq 0) $ErrorCode
}

function Assert-As4OrdinaryUniqueJsonFields([System.Text.Json.JsonElement]$Element) {
    switch ($Element.ValueKind) {
        Object {
            $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach($property in $Element.EnumerateObject()){
                Require ($names.Add($property.Name)) 'AS4_ORDINARY_DUPLICATE_FIELD'
                Assert-As4OrdinaryUniqueJsonFields $property.Value
            }
        }
        Array {
            foreach($item in $Element.EnumerateArray()){ Assert-As4OrdinaryUniqueJsonFields $item }
        }
    }
}

function Assert-As4OrdinaryExpectedPin($Record,$Expected,[string]$ErrorCode) {
    Assert-As4OrdinaryFields $Record @('path','bytes','sha256') $ErrorCode
    Require ($Record.path -is [string] -and [IO.Path]::IsPathFullyQualified($Record.path) -and
        [IO.Path]::GetFullPath($Record.path) -ceq [IO.Path]::GetFullPath($Expected.path) -and
        ($Record.bytes -is [int] -or $Record.bytes -is [long]) -and
        $Record.bytes -eq $Expected.bytes -and $Record.sha256 -ceq $Expected.sha256) $ErrorCode
    Assert-FileRecord $Record
}

function Assert-As4OrdinaryFixtureDirectory([string]$Directory,[object[]]$Pins,[string]$RepositoryRoot) {
    Require ($Pins.Count -gt 0 -and [IO.Path]::IsPathFullyQualified($Directory)) 'AS4_ORDINARY_FIXTURE_DIRECTORY'
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($pin in $Pins){
        $file=Assert-As4OdfExternalFile $pin $RepositoryRoot
        Require ((Split-Path -Parent $file) -ceq [IO.Path]::GetFullPath($Directory) -and
            $seen.Add((Split-Path -Leaf $file))) 'AS4_ORDINARY_FIXTURE_DIRECTORY'
    }
    $entries=@(Get-ChildItem -LiteralPath $Directory -Force)
    Require ($entries.Count -eq $seen.Count -and @($entries | Where-Object {
        $_.PSIsContainer -or $_.Attributes -band [IO.FileAttributes]::ReparsePoint -or !$seen.Contains($_.Name)
    }).Count -eq 0) 'AS4_ORDINARY_FIXTURE_MEMBERSHIP'
}

function Assert-As4OrdinaryProduct($Producer,$ProductAar,$ProductClasses,$SealedProducer) {
    foreach($record in @($Producer,$ProductAar,$ProductClasses,$SealedProducer)){ Assert-FileRecord $record }
    Require ($SealedProducer.sha256 -ceq '0201797ce84a07e47a3f859b7d8b1599dff56d9c63a1760e4127e22bc3dfbb10' -and
        $ProductAar.sha256 -ceq '9799ca9711955ebd19ffab91811601030b419d807ab07f7f115908a12885e8ca' -and
        $ProductClasses.sha256 -ceq 'fd3078a8b5343baf3a51cdb3bb2ac2c472d3eded42dded3b3e3697be433b5475') 'AS4_ORDINARY_PRODUCT'
    $manifest=Get-Content -LiteralPath $Producer.path -Raw|ConvertFrom-Json -AsHashtable
    $baseline=Get-Content -LiteralPath $SealedProducer.path -Raw|ConvertFrom-Json -AsHashtable
    Require ($manifest.schema -ceq $baseline.schema -and $manifest.coordinate -ceq $baseline.coordinate -and
        $manifest.sourceIdentity.Count -eq 323 -and $manifest.runtimeLibraries.Count -eq 7 -and
        $manifest.artifacts.aar.sha256 -ceq $ProductAar.sha256 -and $manifest.artifacts.aar.bytes -eq $ProductAar.bytes -and
        $manifest.artifacts.classesJar.sha256 -ceq $ProductClasses.sha256 -and
        $manifest.artifacts.classesJar.bytes -eq $ProductClasses.bytes) 'AS4_ORDINARY_PRODUCT_MANIFEST'
    Require (($manifest.sourceIdentity.path -join '|') -ceq ($baseline.sourceIdentity.path -join '|') -and
        ($manifest.sourceIdentity.sha256 -join '|') -ceq ($baseline.sourceIdentity.sha256 -join '|')) 'AS4_ORDINARY_PRODUCT_SOURCES'
    Require (($manifest.runtimeLibraries.coordinate -join '|') -ceq ($baseline.runtimeLibraries.coordinate -join '|') -and
        ($manifest.runtimeLibraries.implementation.sha256 -join '|') -ceq ($baseline.runtimeLibraries.implementation.sha256 -join '|') -and
        ($manifest.runtimeLibraries.implementation.bytes -join '|') -ceq ($baseline.runtimeLibraries.implementation.bytes -join '|')) 'AS4_ORDINARY_PRODUCT_RUNTIME'
    foreach($kind in 'sourcesJar','pom','module'){
        $current=$manifest.artifacts[$kind]
        $prior=$baseline.artifacts[$kind]
        Require ($null -ne $current -and $current.sha256 -ceq $prior.sha256 -and $current.bytes -eq $prior.bytes) 'AS4_ORDINARY_PRODUCT_METADATA'
        Assert-FileRecord $current
    }
    foreach($library in $manifest.runtimeLibraries){ Assert-FileRecord $library.implementation }
    $archive=[IO.Compression.ZipFile]::OpenRead($ProductAar.path)
    try{
        $entries=@($archive.Entries | Where-Object FullName -CEQ 'classes.jar')
        Require ($entries.Count -eq 1 -and $entries[0].Length -eq $ProductClasses.bytes) 'AS4_ORDINARY_PRODUCT_ARCHIVE'
        $stream=$entries[0].Open()
        try { $embedded=[Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($stream)) }
        finally { $stream.Dispose() }
        Require ($embedded -ceq $ProductClasses.sha256) 'AS4_ORDINARY_PRODUCT_ARCHIVE'
    } finally { $archive.Dispose() }
}

function Read-As4OrdinaryBinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Record,
        [Parameter(Mandatory)][string]$RepositoryRoot,
        $Producer,
        $ProductAar,
        $ProductClasses,
        [switch]$RequireIntegratedCaller
    )
    $path=Assert-As4OdfExternalFile $Record $RepositoryRoot
    $raw=[IO.File]::ReadAllText($path)
    $document=[System.Text.Json.JsonDocument]::Parse($raw)
    try { Assert-As4OrdinaryUniqueJsonFields $document.RootElement }
    finally { $document.Dispose() }
    $binding=$raw | ConvertFrom-Json -AsHashtable
    Assert-As4OrdinaryFields $binding @('schema','proposedScopeKey','exactProduct','sourceCount','classCount',
        'publicAndBridgeHostProof','historicalExpectationSource','inheritedScope','callers','groups','runtimeProfiles',
        'unexecutedLegacyIds','claimsHistoricalFull','claimsOdf','collectorAdmitted') 'AS4_ORDINARY_FIELDS'
    Require (($binding.sourceCount -is [int] -or $binding.sourceCount -is [long]) -and $binding.sourceCount -eq 323 -and
        ($binding.classCount -is [int] -or $binding.classCount -is [long]) -and $binding.classCount -eq 1040) 'AS4_ORDINARY_PRODUCT'
    Require ($binding.schema -ceq 'private-as4-ordinary-323-candidate-v1' -and
        $binding.proposedScopeKey -ceq 'as4OrdinaryBinding' -and
        $binding.claimsHistoricalFull -is [bool] -and !$binding.claimsHistoricalFull -and
        $binding.claimsOdf -is [bool] -and !$binding.claimsOdf -and
        $binding.collectorAdmitted -is [bool] -and !$binding.collectorAdmitted) 'AS4_ORDINARY_MODE'
    Require ($binding.unexecutedLegacyIds -is [array] -and
        ($binding.unexecutedLegacyIds -join '|') -ceq 'AS4INT011|AS4INT012') 'AS4_ORDINARY_EXCLUSIONS'
    Assert-As4OrdinaryFields $binding.exactProduct @('producer','aar','classes') 'AS4_ORDINARY_PRODUCT'
    Require ($binding.publicAndBridgeHostProof.sha256 -ceq '20a87504f530bf6ca4487148eb672941fc8f950b9e118f6a34e975977acd21ab' -and
        $binding.historicalExpectationSource.sha256 -ceq '60cf8e9ce633ad00b12b6d0c196152c7557ed6f2749f234ce17deb244e709cf0' -and
        $binding.inheritedScope.sha256 -ceq '5898423d89328d6494ff23e56e94246588e02ba62ee96555d042898b164dbcf8') 'AS4_ORDINARY_PROVENANCE'
    foreach ($pin in @($binding.publicAndBridgeHostProof,$binding.historicalExpectationSource,$binding.inheritedScope)){
        Assert-As4OrdinaryFields $pin @('path','bytes','sha256') 'AS4_ORDINARY_PROVENANCE'
        Assert-FileRecord $pin
    }
    $null=Assert-As4OdfExternalFile $binding.publicAndBridgeHostProof $RepositoryRoot
    $null=Assert-As4OdfExternalFile $binding.historicalExpectationSource $RepositoryRoot
    $proof=Get-Content -LiteralPath $binding.publicAndBridgeHostProof.path -Raw | ConvertFrom-Json -AsHashtable
    $legacy=Get-Content -LiteralPath $binding.historicalExpectationSource.path -Raw | ConvertFrom-Json -AsHashtable
    $products=@(@($Producer,$ProductAar,$ProductClasses) | Where-Object { $null -ne $_ })
    Require ($products.Count -cin @(0,3)) 'AS4_ORDINARY_PRODUCT'
    if($products.Count -eq 0){
        $Producer=$proof.producer
        $ProductAar=$proof.aar
        $ProductClasses=$proof.classes
    }
    Assert-As4OrdinaryProduct $Producer $ProductAar $ProductClasses $proof.producer
    Require ($binding.exactProduct.producer -ceq $proof.producer.sha256 -and $binding.exactProduct.aar -ceq $ProductAar.sha256 -and
        $binding.exactProduct.classes -ceq $ProductClasses.sha256) 'AS4_ORDINARY_PRODUCT'
    Require ($proof.passedEligibleRows -eq $true -and $proof.aggregateEligibleRows -eq 20 -and
        !$proof.fullHistoricalBindingReady -and !$proof.coverageExecuted -and
        ($proof.outsideScope.id -join '|') -ceq ($binding.unexecutedLegacyIds -join '|') -and
        !$proof.outsideScope[0].coverageCredit -and !$proof.outsideScope[1].coverageCredit -and
        $proof.aar.sha256 -ceq $ProductAar.sha256 -and
        $proof.classes.sha256 -ceq $ProductClasses.sha256) 'AS4_ORDINARY_PROVENANCE'
    Assert-As4OrdinaryExpectedPin $binding.historicalExpectationSource $proof.historicalBinding 'AS4_ORDINARY_PROVENANCE'

    $roles=Get-As4OrdinaryCallerRoles
    $sources=@($proof.publicAndBridgeSources)+@($proof.safeTransportAdapter)
    Require ($binding.callers -is [array] -and $binding.callers.Count -eq 4 -and
        ($binding.callers.path -join '|') -ceq ($roles.Keys -join '|')) 'AS4_ORDINARY_CALLERS'
    $callers=@(for($i=0;$i -lt $binding.callers.Count;$i++){
        $caller=$binding.callers[$i]
        Assert-As4OrdinaryFields $caller @('path','pool','source','friend') 'AS4_ORDINARY_CALLERS'
        Require ($caller.pool -ceq $roles[$caller.path] -and $caller.friend -is [bool] -and
            $caller.friend -eq ($caller.pool -ceq 'as4-bridge')) 'AS4_ORDINARY_CALLER_ROLE'
        Assert-As4OrdinaryExpectedPin $caller.source $sources[$i] 'AS4_ORDINARY_CALLER_SOURCE'
        $relative=Join-Path $RepositoryRoot $caller.path
        $integrated=@{path=[IO.Path]::GetFullPath($relative);bytes=$caller.source.bytes;sha256=$caller.source.sha256}
        if($i -eq 3){
            $null=Assert-As4OdfExternalFile $caller.source $RepositoryRoot
            $utf8=[Text.UTF8Encoding]::new($false,$true)
            $archived=$utf8.GetString([IO.File]::ReadAllBytes($caller.source.path))
            $before='val (_, contentType, policy, expected) = rowsById.getValue(id)'
            $after='val (contentType, policy, expected) = rowsById.getValue(id).drop(1)'
            Require ([regex]::Matches($archived,[regex]::Escape($before)).Count -eq 1) 'AS4_ORDINARY_STYLE_PREIMAGE'
            $content=$utf8.GetBytes($archived.Replace($before,$after))
            $integrated.bytes=$content.Length
            $integrated.sha256=[Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($content))
        }
        if ($i -lt 3 -or $RequireIntegratedCaller -or (Test-Path -LiteralPath $relative)) {
            Require (Test-Path -LiteralPath $relative -PathType Leaf) 'AS4_ORDINARY_INTEGRATED_CALLER'
            Assert-FileRecord $integrated
        }
        @{path=$caller.path;pool=$caller.pool;bytes=$integrated.bytes;sha256=$integrated.sha256;
            friend=$caller.friend;source=$caller.source}
    })
    Assert-As4OrdinaryFields $binding.runtimeProfiles @('public','transport') 'AS4_ORDINARY_RUNTIME_PROFILES'
    Require ($binding.runtimeProfiles.public -ceq 'legacy' -and $binding.runtimeProfiles.transport -is [array] -and
        ($binding.runtimeProfiles.transport -join '|') -ceq 'as4-transport|as4-bridge') 'AS4_ORDINARY_RUNTIME_PROFILES'

    $defs=@(Get-As4OrdinaryGroups)
    Require ($binding.groups -is [array] -and $binding.groups.Count -eq 2 -and
        ($binding.groups.name -join '|') -ceq ($defs.name -join '|')) 'AS4_ORDINARY_GROUPS'
    $allow=@($proof.transportFixtureAllowlist.stage)
    Require ($allow.Count -eq 13) 'AS4_ORDINARY_PROVENANCE'
    $transportRoot=Split-Path -Parent $allow[0].path
    $transportNames=@('cases.tsv','signer.der')+@($defs[1].ids | ForEach-Object { 'AS4' + $_.Substring(6) + '.dat' })
    Require ((@($allow | ForEach-Object {Split-Path -Leaf $_.path} | Sort-Object -CaseSensitive) -join '|') -ceq
        (($transportNames | Sort-Object -CaseSensitive) -join '|')) 'AS4_ORDINARY_FIXTURE_MEMBERSHIP'
    $captures=@($proof.publicFixturePins | Select-Object -Skip 7)
    $public=@($proof.publicFixturePins[0..6])+@(foreach($capture in $captures){
        $matched=@($allow|Where-Object { (Split-Path -Leaf $_.path) -ceq (Split-Path -Leaf $capture.path) })
        Require ($matched.Count -eq 1 -and $matched[0].sha256 -ceq $capture.sha256 -and
            $matched[0].bytes -eq $capture.bytes) 'AS4_ORDINARY_PUBLIC_CAPTURE'
        $matched[0]
    })
    $arguments=@(@{values=@($legacy.groups[0].arguments[0..2])+@($transportRoot)},@{values=@($transportRoot)})
    $expectedFixtures=@(@{values=$public},@{values=$allow})
    for($i=0;$i -lt $defs.Count;$i++){
        $group=$binding.groups[$i]
        $def=$defs[$i]
        Assert-As4OrdinaryFields $group @('name','arguments','fixtures','rows') 'AS4_ORDINARY_GROUPS'
        Require ($group.arguments -is [array] -and $group.arguments.Count -eq $def.arguments -and
            ($group.arguments -join '|') -ceq ($arguments[$i].values -join '|')) 'AS4_ORDINARY_ARGUMENTS'
        Require ($group.rows -is [array] -and $group.rows.Count -eq $def.cases -and
            ($group.rows.id -join '|') -ceq ($def.ids -join '|')) 'AS4_ORDINARY_ROW_IDS'
        for($j=0;$j -lt $def.cases;$j++){
            Assert-As4OrdinaryFields $group.rows[$j] @('id','stdout') 'AS4_ORDINARY_ROW'
            Require ($group.rows[$j].stdout -ceq $proof.groups[$i].orderedRows[$j].stdout -and
                $group.rows[$j].stdout -ceq @($legacy.groups[$i].rows|Where-Object id -CEQ $def.ids[$j])[0].stdout) 'AS4_ORDINARY_ROW'
        }
        Require ($group.fixtures -is [array] -and $group.fixtures.Count -eq $def.fixtureCount) 'AS4_ORDINARY_FIXTURES'
        for($j=0;$j -lt $def.fixtureCount;$j++){
            Assert-As4OrdinaryExpectedPin $group.fixtures[$j] $expectedFixtures[$i].values[$j] 'AS4_ORDINARY_FIXTURE_PIN'
            $null=Assert-As4OdfExternalFile $group.fixtures[$j] $RepositoryRoot
        }
    }
    Assert-As4OrdinaryFixtureDirectory $transportRoot $allow $RepositoryRoot
    Assert-As4OrdinaryFixtureDirectory $arguments[0].values[0] @($public[0..4]) $RepositoryRoot
    @{
        schema=$binding.schema;mode='as4-ordinary';productClassesSha256=$ProductClasses.sha256
        producerSha256=$Producer.sha256;productAarSha256=$ProductAar.sha256
        callers=$callers;groups=$binding.groups;hostProof=$binding.publicAndBridgeHostProof
        definitions=$defs;unexecutedLegacyIds=$binding.unexecutedLegacyIds
        pins=@($Record,$binding.publicAndBridgeHostProof,$binding.historicalExpectationSource,$binding.inheritedScope,$proof.producer,$Producer,$ProductAar,$ProductClasses)
    }
}

