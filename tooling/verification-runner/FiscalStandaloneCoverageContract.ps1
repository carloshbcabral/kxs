#requires -Version 7.6
<#
Load the existing Require, Hash and Assert-FileRecord runner helpers.
The exact 071 intake selects immutable public callers, fixtures and ordered observations.
#>

function Read-FiscalStandaloneJson($Record) {
    Assert-FileRecord $Record
    Get-Content -LiteralPath $Record.path -Raw | ConvertFrom-Json -AsHashtable
}

function Confirm-FiscalStandalonePhysicalPath([IO.FileSystemInfo]$Item) {
    while ($null -ne $Item) {
        Require (!$Item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) 'Fiscal standalone path has a reparse ancestor.'
        $Item = if ($Item -is [IO.FileInfo]) { $Item.Directory } else { $Item.Parent }
    }
}

function Confirm-FiscalStandaloneFixture($Record, [string]$Name, [string]$Root, [string]$Domain) {
    Assert-FileRecord $Record
    Require ($Record.bytes -le 16384 -and (Split-Path -Leaf $Record.path) -ceq $Name) 'Fiscal standalone fixture identity or order differs.'
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 16384
    $reader = [Xml.XmlReader]::Create($Record.path, $settings)
    try {
        $null = $reader.MoveToContent()
        Require ($reader.LocalName -ceq $Root -and $reader.NamespaceURI -ceq "http://www.portalfiscal.inf.br/$Domain") 'Unexpected fiscal schema root.'
        while ($reader.Read()) {}
    } finally { $reader.Dispose() }
}

function Confirm-FiscalStandaloneCohort($Cohort, $Profile, $Replay, $Selector) {
    Require ($Cohort.family -ceq $Selector.family -and $Replay.family -ceq $Selector.family -and
        $Cohort.entrypoint -ceq $Profile.class -and $Cohort.candidateCount -eq $Selector.count -and
        $Cohort.observations.Count -eq $Selector.count -and $Replay.cases -eq $Selector.count -and
        $Replay.passed -and !$Replay.friendPaths -and !$Replay.privateMaterialRetained -and
        $Cohort.caller.sha256 -ceq $Profile.caller.sha256 -and $Cohort.caller.sha256 -ceq $Replay.publicCaller.sha256 -and
        $Cohort.signedSchemaVerifier.sha256 -ceq $Profile.schemaValidator.sha256 -and
        $Cohort.exactPackageSignedSchemaReceipt.sha256 -ceq $Replay.independentSignedSchema.sha256 -and
        $Cohort.unsignedGrammar.sha256 -ceq $Profile.fixtureSchema.sha256 -and
        ($Cohort.fixtureAliases -join '|') -ceq 'signer|other' -and
        $Cohort.passwordEnvironmentVariable -ceq "KXS_$($Selector.domain.ToUpperInvariant())_CONFORMANCE_PASSWORD") 'Fiscal standalone cohort or immutable host identity differs.'
    $outputs = @('numeric-signed.xml')
    if ($Selector.fixtures.Count -eq 2) { $outputs += 'alphanumeric-signed.xml' }
    $outputs += 'signer.der'
    Require ($Cohort.fixtures.Count -eq $Selector.fixtures.Count -and
        ($Cohort.fixtures.sha256 -join '|') -ceq ($Replay.fixtures.sha256 -join '|') -and
        ($Cohort.fixtures.sha256 -join '|') -ceq ($Profile.fixtures.sha256 -join '|') -and
        ($Cohort.outputMembership -join '|') -ceq ($outputs -join '|')) 'Fiscal standalone ordered fixtures or outputs differ.'
    for ($index = 0; $index -lt $Selector.count; $index++) {
        $row = $Cohort.observations[$index]
        Require ($row.id -ceq ($Selector.prefix + ('{0:D3}' -f ($index + 1))) -and
            $row.stdout -cmatch '^PASS [^\r\n]+$' -and $row.stdout -ceq $Replay.observations[$index] -and
            $row.stdout -ceq $Profile.expected[$index]) 'Fiscal standalone ordered observations differ.'
    }
}

function Read-FiscalStandaloneBinding($Record, [string]$RepositoryRoot, [string]$ProductHash) {
    Require ($Record.sha256 -ceq '1915508826137b313e6a00e53512f283032d7654a8a1c88ffeea2e4f81322759' -and
        $ProductHash -ceq 'fd3078a8b5343baf3a51cdb3bb2ac2c472d3eded42dded3b3e3697be433b5475') 'Fiscal standalone intake or product pin differs.'
    $binding = Read-FiscalStandaloneJson $Record
    $replay = Read-FiscalStandaloneJson $binding.replay
    $pre = Read-FiscalStandaloneJson $binding.replayPreexecution
    $producer = Read-FiscalStandaloneJson $replay.producer
    $registry = Read-FiscalStandaloneJson $binding.activeRegistry
    $selectors = @(
        @{family='cte-400'; domain='cte'; root='CTe'; prefix='FSCTE'; count=15; fixtures=@('road-numeric.xml','road-alphanumeric.xml')}
        @{family='mdfe-300'; domain='mdfe'; root='MDFe'; prefix='FSMDFE'; count=13; fixtures=@('road-numeric.xml')}
        @{family='bpe-100'; domain='bpe'; root='BPe'; prefix='FSBPE'; count=32; fixtures=@('road-numeric.xml','road-alphanumeric.xml')}
        @{family='nf3e-100'; domain='nf3e'; root='NF3e'; prefix='FSNF3E'; count=32; fixtures=@('normal-numeric.xml','normal-alphanumeric.xml')}
        @{family='nfcom-100'; domain='nfcom'; root='NFCom'; prefix='FSNFCOM'; count=34; fixtures=@('normal-numeric.xml','normal-alphanumeric.xml')}
    )
    Require ($binding.schema -ceq 'private-fiscal-standalone-collector-intake-v1' -and $binding.cohorts.Count -eq 5 -and
        $binding.newCandidateObservations -eq 126 -and $binding.proposedIdCollisions -eq 0 -and $registry.executableIdsPerEngine -eq 2920 -and
        $replay.passed -and $replay.comparableCases -eq 126 -and $replay.actualSignedSchemas -eq 9 -and
        $replay.independentDomSignatureChecks -eq 9 -and $replay.replayReceipts.Count -eq 5 -and
        $replay.preexecution.sha256 -ceq $binding.replayPreexecution.sha256 -and
        $pre.sameHistoricalPublicCallerBytes -and !$pre.friendPaths -and $pre.profiles.Count -eq 5 -and $pre.dependencies.Count -eq 7 -and
        $replay.producer.sha256 -ceq '0201797ce84a07e47a3f859b7d8b1599dff56d9c63a1760e4127e22bc3dfbb10' -and
        $producer.sourceIdentity.Count -eq 323 -and $binding.classes.sha256 -ceq $ProductHash -and
        $producer.artifacts.classesJar.sha256 -ceq $ProductHash -and
        $binding.aar.sha256 -ceq '9799ca9711955ebd19ffab91811601030b419d807ab07f7f115908a12885e8ca' -and
        $binding.aar.sha256 -ceq $producer.artifacts.aar.sha256 -and
        ($pre.dependencies.sha256 -join '|') -ceq ($producer.runtimeLibraries.implementation.sha256 -join '|')) 'Fiscal standalone exact producer, replay or registry differs.'

    $repository = [IO.Path]::GetFullPath($RepositoryRoot).TrimEnd([char]92,[char]47) + [IO.Path]::DirectorySeparatorChar
    $external = @($Record,$binding.replay,$binding.replayPreexecution,$pre.keytool,$pre.java)
    $product = @($binding.activeRegistry,$binding.activeScope,$replay.producer,$binding.aar,$binding.classes) + @($pre.dependencies)
    foreach ($pin in $product) { Assert-FileRecord $pin }
    $package = [IO.Compression.ZipFile]::OpenRead($binding.aar.path)
    try {
        $embedded = @($package.Entries | Where-Object FullName -CEQ 'classes.jar')
        Require ($embedded.Count -eq 1 -and $embedded[0].Length -eq $binding.classes.bytes) 'Fiscal standalone AAR class inventory differs.'
        $stream = $embedded[0].Open()
        try { $embeddedHash = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($stream)) }
        finally { $stream.Dispose() }
        Require ($embeddedHash -ceq $ProductHash) 'Fiscal standalone AAR embedded classes differ.'
    } finally { $package.Dispose() }
    $caseIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $fixturePaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $contexts = for ($index = 0; $index -lt $selectors.Count; $index++) {
        $selector = $selectors[$index]
        $cohort = $binding.cohorts[$index]
        $profile = $pre.profiles[$index]
        $receipt = Read-FiscalStandaloneJson $cohort.exactPackageReplayReceipt
        $schema = Read-FiscalStandaloneJson $cohort.exactPackageSignedSchemaReceipt
        Require ($cohort.exactPackageReplayReceipt.sha256 -ceq $replay.replayReceipts[$index].sha256 -and
            $receipt.classes.sha256 -ceq $ProductHash -and $receipt.aar.sha256 -ceq $binding.aar.sha256 -and
            $receipt.producer.sha256 -ceq $replay.producer.sha256 -and $cohort.entrypoint -cnotin $registry.groups.entrypoint) 'Fiscal standalone replay order or product differs.'
        Confirm-FiscalStandaloneCohort $cohort $profile $receipt $selector
        foreach ($row in $cohort.observations) {
            Require ($caseIds.Add($row.id) -and $row.id -cnotin $registry.groups.populations.ids) 'Fiscal standalone collector ID collides.'
        }
        for ($indexFixture = 0; $indexFixture -lt $selector.fixtures.Count; $indexFixture++) {
            $pin = $cohort.fixtures[$indexFixture]
            Require ($fixturePaths.Add([IO.Path]::GetFullPath($pin.path))) 'Duplicate fiscal standalone fixture.'
            Confirm-FiscalStandaloneFixture $pin $selector.fixtures[$indexFixture] $selector.root $selector.domain
        }
        $grammarValidator = $cohort.signedSchemaVerifier
        if ($selector.domain -ceq 'cte') {
            $grammarValidator = $schema.reusedOfflineValidator
            Require ($schema.passed -and !$schema.networkEnabled -and !$schema.placeholderUsedForSignedOutputs -and
                $grammarValidator.sha256 -ceq '14e28cad164b3dcaf1673d740056860cd9b6af45469a6f633b6a7dcec7ea1ef4' -and
                ($schema.observations.signed.sha256 -join '|') -ceq ($receipt.signed.sha256 -join '|')) 'CT-e signed XSD receipt differs.'
        } else {
            $signed = if ($selector.domain -ceq 'mdfe') { @($schema.result.signed) } else { @($schema.result.results.signed) }
            Require ($schema.result.passed -and $schema.verifier.sha256 -ceq $grammarValidator.sha256 -and
                ($signed.sha256 -join '|') -ceq ($receipt.signed.sha256 -join '|')) 'Fiscal standalone signed XSD receipt differs.'
        }
        $historical = Read-FiscalStandaloneJson $profile.historical
        if ($selector.domain -ceq 'cte') {
            $historicalPreexecution = Join-Path (Split-Path -Parent $profile.historical.path) 'preexecution.json'
            $historicalPreexecutionPin = @{path=$historicalPreexecution; bytes=(Get-Item -LiteralPath $historicalPreexecution).Length
                sha256='ee3e9c48152af467b08454cd5a6ce4a7237c5edbcd0fbc6e1003dc31ca749252'}
        } else { $historicalPreexecutionPin = $historical.admitted }
        $oldPreexecution = Read-FiscalStandaloneJson $historicalPreexecutionPin
        $sources = @(if ($selector.domain -ceq 'cte') { $oldPreexecution.sources } else {
            $oldPreexecution.inputs | Where-Object path -CLike '*.kt'
        })
        $callerName = $cohort.entrypoint.Split('.')[-1]
        $oracleName = $callerName.Replace('StandaloneConsumer','IndependentOracle')
        Require (!$oldPreexecution.friendPaths -and $sources.Count -eq 2 -and
            (($sources.path | ForEach-Object { Split-Path -Leaf $_ }) -join '|') -ceq "$callerName.kt|$oracleName.kt") 'Fiscal standalone no-friend source inventory differs.'
        $files = @($cohort.caller,$cohort.callerCompileReceipt,$cohort.exactPackageReplayReceipt,$cohort.exactPackageSignedSchemaReceipt,
            $cohort.unsignedGrammar,$grammarValidator,$profile.historical,$historicalPreexecutionPin) + @($cohort.fixtures) + $sources
        $external += $files
        @{
            record=$Record; cohort=$cohort; selector=$selector; keytool=$pre.keytool; files=$files
            replay=$receipt; grammarValidator=$grammarValidator; callerSources=$sources
        }
    }
    Require ($caseIds.Count -eq 126 -and $fixturePaths.Count -eq 9) 'Fiscal standalone matrix totals differ.'
    foreach ($pin in $external) {
        Assert-FileRecord $pin
        $item = Get-Item -LiteralPath $pin.path -Force
        Require (!$item.FullName.StartsWith($repository,[StringComparison]::OrdinalIgnoreCase)) 'Fiscal standalone external inputs must remain outside the repository.'
        Confirm-FiscalStandalonePhysicalPath $item
    }
    @{record=$Record; files=@($product)+@($external); cohorts=@($contexts); sealedProducer=$replay.producer}
}

function Assert-FiscalStandaloneProducer($Context,$ProducerRecord,$ProductClassesRecord) {
    $current = Read-FiscalStandaloneJson $ProducerRecord
    $sealed = Read-FiscalStandaloneJson $Context.sealedProducer
    Assert-FileRecord $ProductClassesRecord
    Require ($current.schema -ceq $sealed.schema -and $current.coordinate -ceq $sealed.coordinate -and
        $current.artifacts.classesJar.sha256 -ceq $ProductClassesRecord.sha256 -and
        $current.artifacts.classesJar.bytes -eq $ProductClassesRecord.bytes -and
        $current.sourceIdentity.Count -eq 323 -and $current.runtimeLibraries.Count -eq 7) 'Fiscal standalone numbered producer manifest differs.'
    Require (($current.sourceIdentity | ConvertTo-Json -Depth 8 -Compress) -ceq
        ($sealed.sourceIdentity | ConvertTo-Json -Depth 8 -Compress)) 'Fiscal standalone numbered producer source identity differs.'
    Require (($current.runtimeLibraries.coordinate -join [char]0) -ceq ($sealed.runtimeLibraries.coordinate -join [char]0) -and
        ($current.runtimeLibraries.implementation.sha256 -join [char]0) -ceq ($sealed.runtimeLibraries.implementation.sha256 -join [char]0) -and
        ($current.runtimeLibraries.implementation.bytes -join [char]0) -ceq ($sealed.runtimeLibraries.implementation.bytes -join [char]0)) 'Fiscal standalone numbered producer runtime identity differs.'
    foreach ($name in 'aar','classesJar','sourcesJar','pom','module') {
        $asset = $current.artifacts[$name]
        Require ($asset.sha256 -ceq $sealed.artifacts[$name].sha256 -and
            $asset.bytes -eq $sealed.artifacts[$name].bytes) 'Fiscal standalone numbered product artifact differs.'
        Assert-FileRecord $asset
    }
    foreach ($library in $current.runtimeLibraries) { Assert-FileRecord $library.implementation }
}

function Get-FiscalStandaloneCallerSources($Context,[string]$RepositoryRoot) {
    foreach ($source in $Context.callerSources) {
        Assert-FileRecord $source
        $leaf = Split-Path -Leaf $source.path
        $relative = "verification/src/fiscalstandalone/kotlin/kotlinxmlsigner/verification/$($Context.selector.domain)/$leaf"
        # The repository's .gitattributes requires LF. The archived caller remains pinned above.
        $utf8 = [Text.UTF8Encoding]::new($false, $true)
        $historic = $utf8.GetString([IO.File]::ReadAllBytes($source.path))
        $lf = [string][char]10
        $canonical = $utf8.GetBytes($historic.Replace(([char]13 + $lf), $lf))
        $digest = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($canonical))
        Assert-FileRecord @{path=Join-Path $RepositoryRoot $relative; bytes=$canonical.Length; sha256=$digest}
        [ordered]@{path=$relative; pool='public'; sha256=$digest}
    }
}

function New-FiscalStandaloneSpec($Context) {
    $cohort = $Context.cohort
    [ordered]@{
        group="fiscalStandalone-$($cohort.family)"; matrix="fiscal-standalone-$($cohort.family)-v1"
        entrypoint=$cohort.entrypoint; pool='public'; callerRuntimeProfile='legacy'
        argumentMode='FISCAL_STANDALONE_PINNED_INPUTS_AND_EPHEMERAL_KEYS'; collectionProtocol='FISCAL_STANDALONE_ORDERED_NATIVE_ROWS'
        arguments=@(); matrixSha256=$Context.record.sha256; expectedNativeExit=0; expectedAllPassed=$true
        populations=@([ordered]@{label='cases';count=$cohort.candidateCount;ids=@($cohort.observations.id)})
    }
}

function Get-FiscalStandaloneArguments($Context,[string]$Directory) {
    $root = [IO.Path]::GetFullPath($Directory)
    @($Context.cohort.fixtures.path) + @((Join-Path $root 'ephemeral-fiscal-key/fixture.p12'),(Join-Path $root 'fiscal-output'))
}

function Invoke-FiscalStandaloneChild($Context,[string]$Directory,[string[]]$Invocation,[string]$JavaDirectory,
    [scriptblock]$WithOwnedFixture,[scriptblock]$Run) {
    $root = Get-Item -LiteralPath $Directory -Force
    Require $root.PSIsContainer 'Expected an owned fiscal standalone collector directory.'
    Confirm-FiscalStandalonePhysicalPath $root
    $arguments = @(Get-FiscalStandaloneArguments $Context $root.FullName)
    Require ($Invocation.Count -gt $arguments.Count -and
        $Invocation[$Invocation.Count-$arguments.Count-1] -ceq $Context.cohort.entrypoint -and
        ($Invocation[($Invocation.Count-$arguments.Count)..($Invocation.Count-1)] -join [char]0) -ceq
            ($arguments -join [char]0)) 'Fiscal standalone invocation differs.'
    $keyPath = $arguments[-2]
    $output = $arguments[-1]
    $variable = $Context.cohort.passwordEnvironmentVariable
    Require (!(Test-Path -LiteralPath (Split-Path -Parent $keyPath)) -and !(Test-Path -LiteralPath $output) -and
        $null -eq [Environment]::GetEnvironmentVariable($variable,'Process')) 'Fiscal standalone owned output or credential context already exists.'
    foreach ($input in $Context.cohort.fixtures) { Assert-FileRecord $input }
    Assert-FileRecord $Context.keytool
    $null = [IO.Directory]::CreateDirectory($output)
    $fixture = [ordered]@{
        root=$root.FullName; keytool=$Context.keytool; path=$keyPath; passwordVariable=$variable
        aliases=@($Context.cohort.fixtureAliases); keyAlgorithm='RSA'; keyBits=2048
        signatureAlgorithm='SHA256withRSA'; validityDays=365; storeType='PKCS12'
        subjectPrefix="$($Context.cohort.family) synthetic"
    }
    try {
        & $WithOwnedFixture $fixture $Invocation $JavaDirectory $Run
    } finally {
        Require (!(Test-Path -LiteralPath (Split-Path -Parent $keyPath)) -and
            $null -eq [Environment]::GetEnvironmentVariable($variable,'Process')) 'Owned fiscal standalone fixture cleanup did not complete.'
    }
}

function Assert-FiscalStandaloneSpec($Spec,$Context) {
    $expected = New-FiscalStandaloneSpec $Context
    Require ($Spec.group -ceq $expected.group -and $Spec.matrix -ceq $expected.matrix -and
        $Spec.entrypoint -ceq $expected.entrypoint -and $Spec.matrixSha256 -ceq $expected.matrixSha256 -and
        $Spec.pool -ceq $expected.pool -and $Spec.callerRuntimeProfile -ceq $expected.callerRuntimeProfile -and
        $Spec.argumentMode -ceq $expected.argumentMode -and $Spec.collectionProtocol -ceq $expected.collectionProtocol -and
        $Spec.arguments.Count -eq 0 -and $Spec.expectedNativeExit -eq 0 -and $Spec.expectedAllPassed -is [bool] -and $Spec.expectedAllPassed -and
        $Spec.populations.Count -eq 1 -and $Spec.populations[0].label -ceq 'cases' -and
        $Spec.populations[0].count -eq $expected.populations[0].count -and
        ($Spec.populations[0].ids -join [char]0) -ceq ($expected.populations[0].ids -join [char]0)) 'Fiscal standalone registry spec differs.'
}

function Read-FiscalStandaloneReport($Spec,$Context,$Native,[string]$SocketDirectory) {
    Assert-FiscalStandaloneSpec $Spec $Context
    $lf = [string][char]10
    $crlf = [string][char]13 + $lf
    $launcher = "Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=$SocketDirectory"
    Require ($Native.nativeExit -eq 0 -and $Native.stdout -is [string] -and
        $Native.stderr -cin @('',($launcher+$lf),($launcher+$crlf)) -and
        $Native.stdout.Replace($crlf,$lf) -ceq (($Context.cohort.observations.stdout -join $lf)+$lf)) 'Fiscal standalone native observations differ.'
    [ordered]@{
        schema='fiscal-standalone-derived-report-v1';matrix=$Spec.matrix;matrixSha256=$Spec.matrixSha256
        completed=$true;allPassed=$true
        cases=@($Context.cohort.observations | ForEach-Object { [ordered]@{id=$_.id;status='PASS';observation=$_.stdout} })
    }
}

function Confirm-FiscalStandaloneSignedGrammar($Context,[object[]]$Signed,[string]$OutputDirectory) {
    $validator = $Context.grammarValidator
    Assert-FileRecord $validator
    foreach ($pin in $Signed) { Assert-FileRecord $pin }
    switch -CaseSensitive ($Context.selector.domain) {
        'cte' {
            & {
                $null = . $validator.path
                foreach ($pin in $Signed) {
                    $doc = Open-Document ([IO.File]::ReadAllBytes($pin.path))
                    $namespaces = [Xml.XmlNamespaceManager]::new($doc.NameTable)
                    $namespaces.AddNamespace('c',$cte)
                    $roadRoot = $doc.SelectSingleNode('/c:CTe/c:infCte/c:infCTeNorm/c:infModal/c:rodo',$namespaces)
                    Require ($null -ne $roadRoot) 'CT-e signed document has no road modal.'
                    $road = [Xml.XmlDocument]::new()
                    $road.XmlResolver = $null
                    $null = $road.AppendChild($road.ImportNode($roadRoot,$true))
                    Require (!@(Get-SchemaErrors $doc $base).Count -and !@(Get-SchemaErrors $road $roadSchema).Count) 'CT-e signed XSD verification failed.'
                }
            }
        }
        'mdfe' {
            $schema = & $validator.path -SignedXmlPath $Signed[0].path -ExpectedSignedSha256 $Signed[0].sha256 | ConvertFrom-Json
            Require ($schema.passed -and !$schema.placeholderUsed -and $schema.baseSchemaPassed -and $schema.roadModalSchemaPassed -and
                $schema.signed.sha256 -ceq $Signed[0].sha256) 'MDF-e signed XSD verification failed.'
        }
        default {
            $schema = & $validator.path -SignedOutputs $Signed -OutputDirectory $OutputDirectory | ConvertFrom-Json
            Require ($schema.passed -and !$schema.placeholderUsedForSignedOutputs -and
                !@($schema.results | Where-Object { !$_.baseSchemaPassed }).Count -and
                ($schema.results.signed.sha256 -join [char]0) -ceq ($Signed.sha256 -join [char]0)) 'Fiscal standalone signed XSD verification failed.'
        }
    }
}

function Read-FiscalStandaloneOutputs($Context,[string]$Directory) {
    $arguments = @(Get-FiscalStandaloneArguments $Context $Directory)
    Require (!(Test-Path -LiteralPath (Split-Path -Parent $arguments[-2]))) 'Fiscal standalone credentials remained in collector output.'
    $root = Get-Item -LiteralPath $arguments[-1] -Force
    Require $root.PSIsContainer 'Fiscal standalone output directory is missing.'
    Confirm-FiscalStandalonePhysicalPath $root
    $entries = @(Get-ChildItem -LiteralPath $root.FullName -Force)
    Require ((($entries.Name | Sort-Object -CaseSensitive) -join '|') -ceq
        (($Context.cohort.outputMembership | Sort-Object -CaseSensitive) -join '|') -and
        !@($entries | Where-Object { $_.PSIsContainer -or $_.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
            $_.Length -le 0 -or $_.Length -gt 32768 }).Count) 'Fiscal standalone output inventory differs.'
    $pins = @(foreach ($name in $Context.cohort.outputMembership) {
        $file = $entries | Where-Object Name -CEQ $name
        [ordered]@{path=$file.FullName;bytes=$file.Length;sha256=Hash $file.FullName}
    })
    Confirm-FiscalStandaloneSignedGrammar $Context @($pins | Where-Object path -CLike '*.xml') $root.FullName
    $pins
}
