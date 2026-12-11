#requires -Version 7.6

function Read-EsocialCoverageBinding($Record, [string]$RepositoryRoot, [string]$ProductHash) {
    Assert-FileRecord $Record
    $binding = Get-Content -LiteralPath $Record.path -Raw | ConvertFrom-Json -AsHashtable
    $odfSuccessor = $binding.schema -ceq 'private-esocial-coverage-binding-v3'
    $successor = $odfSuccessor -or $binding.schema -ceq 'private-esocial-coverage-binding-v2'
    $expectedProduct = if ($odfSuccessor) { 'fd3078a8b5343baf3a51cdb3bb2ac2c472d3eded42dded3b3e3697be433b5475' } elseif ($successor) { '7525377f356ea6a92f9ecf923accc39a198e71a82ac80eb67e47b49e7a6d5c64' } else {
        '1fe8a83f429b49ee3e2225a4f768546fcfd370ef390158740501c870d42a455a'
    }
    $expectedProducer = if ($odfSuccessor) { 'f9c72667be3057fd990dd2ad4c16586ef09b65c8c881e51744f1c96482881542' } elseif ($successor) { 'e7e5ff537bc7c6af910b6aa4fb28bb36d86c72e214a7d31b22dc6eee3059ef23' } else {
        '010aec9963856b94bfa15d8918fde03466cb1cfaaeef5cb6653b883371813e63'
    }
    Require (($successor -or $binding.schema -ceq 'private-esocial-coverage-binding-v1') -and
        $binding.productClassesSha256 -ceq $ProductHash -and
        $ProductHash -ceq $expectedProduct -and
        $binding.targetProducerSha256 -ceq $expectedProducer -and
        $binding.rows.Count -eq 27 -and $binding.fixtures.Count -eq 2 -and $binding.callers.Count -eq 2) 'eSocial coverage binding or product differs.'
    $pins = @($Record,$binding.hostReceipt,$binding.keytool,$binding.signedSchemaVerifier,
        $binding.fixtureReceipt,$binding.xsdArchive) + @($binding.fixtures)
    if ($successor) { $pins += $binding.previousBinding }
    $root = [IO.Path]::GetFullPath($RepositoryRoot).TrimEnd([char]92,[char]47) + [IO.Path]::DirectorySeparatorChar
    foreach ($pin in $pins) {
        Assert-FileRecord $pin
        Require (![IO.Path]::GetFullPath($pin.path).StartsWith($root,[StringComparison]::OrdinalIgnoreCase)) 'ESOCIAL external binding material must remain outside the repository.'
        $node = Get-Item -LiteralPath $pin.path -Force
        while ($null -ne $node) {
            Require (!($node.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'ESOCIAL external input has a reparse ancestor.'
            $node = if ($node -is [IO.FileInfo]) { $node.Directory } else { $node.Parent }
        }
    }
    $hostReceipt = Get-Content -LiteralPath $binding.hostReceipt.path -Raw | ConvertFrom-Json
    Require ($hostReceipt.passed -and $hostReceipt.noFriendPaths -and !$hostReceipt.privateMaterialRetained -and
        $hostReceipt.classesMatchEmbeddedAar -and $hostReceipt.cases -eq 27 -and
        $hostReceipt.classes.sha256 -ceq $ProductHash -and $hostReceipt.aar.sha256 -ceq $binding.productAarSha256 -and
        ($hostReceipt.fixtures.sha256 -join '|') -ceq ($binding.fixtures.sha256 -join '|') -and
        (($binding.fixtures.path | ForEach-Object { Split-Path -Leaf $_ }) -join '|') -ceq 'inclusion-numeric.xml|inclusion-alphanumeric.xml' -and
        ($hostReceipt.observations -join '|') -ceq ($binding.rows.stdout -join '|')) 'ESOCIAL immutable host observations differ.'
    if ($successor) {
        $previous = Get-Content -LiteralPath $binding.previousBinding.path -Raw | ConvertFrom-Json -AsHashtable
        $expectedAar = if ($odfSuccessor) { '9799ca9711955ebd19ffab91811601030b419d807ab07f7f115908a12885e8ca' } else {
            'c13d57fd72aefda55837041286759792f8a0cf1b1125f5aacd92fed266ae80cb'
        }
        $previousSchema = if ($odfSuccessor) { 'private-esocial-coverage-binding-v2' } else { 'private-esocial-coverage-binding-v1' }
        $sourceCount = if ($odfSuccessor) { 323 } else { 319 }
        Require ($binding.productAarSha256 -ceq $expectedAar -and
            $hostReceipt.producer.sha256 -ceq $expectedProducer -and $hostReceipt.sourceCount -eq $sourceCount -and
            $hostReceipt.signedXsdPassed -and $hostReceipt.independentDomPassed -and
            $hostReceipt.previousBinding.sha256 -ceq $binding.previousBinding.sha256 -and
            $previous.schema -ceq $previousSchema -and
            ($previous.rows.stdout -join '|') -ceq ($binding.rows.stdout -join '|') -and
            ($previous.rows.id -join '|') -ceq ($binding.rows.id -join '|') -and
            ($previous.fixtures.sha256 -join '|') -ceq ($binding.fixtures.sha256 -join '|') -and
            ($previous.callers.sha256 -join '|') -ceq ($binding.callers.sha256 -join '|')) 'eSocial reissued evidence differs.'
    }
    $expected = @('EsocialS1000Conformance.kt','EsocialDomOracle.kt')
    $prefix = 'verification/src/esocialpublic/kotlin/kotlinxmlsigner/qualification/esocial/'
    for ($i = 0; $i -lt $expected.Count; $i++) {
        $caller = $binding.callers[$i]
        Require ($caller.path -ceq ($prefix + $expected[$i]) -and $caller.pool -ceq 'public') 'ESOCIAL public caller placement differs.'
        Assert-FileRecord @{path=Join-Path $RepositoryRoot $caller.path; bytes=$caller.bytes;sha256=$caller.sha256}
    }
    for ($i=0; $i -lt 27; $i++) {
        Require ($binding.rows[$i].id -ceq ('ESOC{0:D3}' -f ($i+1)) -and
            $binding.rows[$i].stdout -cmatch '^PASS (?:(?:numeric|alphanumeric) [a-z-]+|generic enveloped wire)$') 'eSocial case identity differs.'
    }
    @{binding=$binding; record=$Record; files=$pins}
}

function New-EsocialCoverageSpec($Context) {
    [ordered]@{
        group='esocialPublic27'; matrix='esocial-public-standalone-v1'; entrypoint='kotlinxmlsigner.qualification.esocial.EsocialS1000ConformanceKt'
        pool='public'; callerRuntimeProfile='legacy'; argumentMode='ESOCIAL_PINNED_INPUTS_AND_EPHEMERAL_KEYS'
        collectionProtocol='ESOCIAL_PUBLIC_ORDERED_NATIVE_ROWS'; arguments=@(); matrixSha256=$Context.record.sha256
        expectedNativeExit=0; expectedAllPassed=$true
        populations=@([ordered]@{label='cases';count=27;ids=@($Context.binding.rows.id)})
    }
}

function Get-EsocialCoverageArguments($Context,[string]$Directory) {
    $root=[IO.Path]::GetFullPath($Directory)
    @($Context.binding.fixtures.path) + @((Join-Path $root 'ephemeral-esocial-key/fixture.p12'),(Join-Path $root 'esocial-output'))
}

function Invoke-EsocialCoverageChild($Context,[string]$Directory,[string[]]$Invocation,[string]$JavaDirectory,[scriptblock]$Run) {
    $root=Get-Item -LiteralPath $Directory -Force
    Require ($root.PSIsContainer -and !($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Expected a physical owned collector directory.'
    $arguments=@(Get-EsocialCoverageArguments $Context $root.FullName)
    $keyPath=$arguments[2]
    $keyRoot=[IO.Path]::GetDirectoryName($keyPath)
    $output=$arguments[3]
    $variable='KXS_ESOCIAL_SYNTHETIC_PASSWORD'
    Require (!(Test-Path -LiteralPath $keyRoot) -and !(Test-Path -LiteralPath $output) -and
        $null -eq [Environment]::GetEnvironmentVariable($variable,'Process')) 'ESOCIAL owned output or credential context already exists.'
    [void][IO.Directory]::CreateDirectory($keyRoot)
    try {
        [void][IO.Directory]::CreateDirectory($output)
        [Environment]::SetEnvironmentVariable($variable,
            [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24)), 'Process')
        foreach ($alias in 'signer','other') {
            Assert-FileRecord $Context.binding.keytool
            $start=[Diagnostics.ProcessStartInfo]::new($Context.binding.keytool.path)
            $start.UseShellExecute=$false
            $start.CreateNoWindow=$true
            $start.RedirectStandardOutput=$true
            $start.RedirectStandardError=$true
            $start.Environment.Remove('JDK_JAVA_OPTIONS') | Out-Null
            $start.Environment.Remove('_JAVA_OPTIONS') | Out-Null
            $start.Environment.Remove('JAVA_TOOL_OPTIONS') | Out-Null
            foreach ($value in @('-J-Xmx256m','-J-XX:ActiveProcessorCount=1','-genkeypair','-alias',$alias,
                '-dname',"CN=ESOCIAL synthetic $alias",'-keyalg','RSA','-keysize','2048','-sigalg','SHA256withRSA',
                '-validity','365','-storetype','PKCS12','-keystore',$keyPath,'-storepass:env',$variable,'-noprompt')) {
                $start.ArgumentList.Add($value)
            }
            $proc=[Diagnostics.Process]::Start($start)
            try {
                $stdout=$proc.StandardOutput.ReadToEndAsync()
                $stderr=$proc.StandardError.ReadToEndAsync()
                if (!$proc.WaitForExit(90000)) {
                    $proc.Kill()
                    Require ($proc.WaitForExit(30000)) 'The owned ESOCIAL key generator did not stop.'
                    throw 'Synthetic ESOCIAL key generation timed out.'
                }
                Require ($proc.ExitCode -eq 0 -and !$stdout.GetAwaiter().GetResult().Length -and
                    $stderr.GetAwaiter().GetResult() -notmatch '(?i)warning|deprecated') 'Synthetic ESOCIAL key generation failed.'
            } finally { $proc.Dispose() }
        }
        & $Run $Invocation $JavaDirectory
    } finally {
        [Environment]::SetEnvironmentVariable($variable,[NullString]::Value,'Process')
        $owned=Get-Item -LiteralPath $keyRoot -Force
        Require (!$owned.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -and
            [IO.Path]::GetDirectoryName($owned.FullName) -ieq $root.FullName -and
            [IO.Path]::GetFileName($owned.FullName) -ceq 'ephemeral-esocial-key') 'ESOCIAL cleanup ownership differs.'
        if (Test-Path -LiteralPath $keyPath -PathType Leaf) { [IO.File]::Delete($keyPath) }
        $owned.Delete()
        Require (!(Test-Path -LiteralPath $keyRoot)) 'ESOCIAL ephemeral credentials survived.'
    }
}

function Read-EsocialCoverageReport($Spec,$Context,$Native,[string]$SocketDirectory) {
    $lf=[string][char]10
    $crlf=[string][char]13+$lf
    $text=$Native.stdout.Replace($crlf,$lf)
    $launcher="Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=$SocketDirectory"
    Require ($Native.nativeExit -eq 0 -and $Native.stderr -cin @('',($launcher+$lf),($launcher+$crlf)) -and
        $text -ceq (($Context.binding.rows.stdout -join $lf)+$lf)) 'ESOCIAL observations differ from the frozen matrix.'
    [ordered]@{
        schema='esocial-public-derived-report-v1';matrix=$Spec.matrix;matrixSha256=$Spec.matrixSha256
        completed=$true;allPassed=$true
        cases=@($Context.binding.rows | ForEach-Object { [ordered]@{id=$_.id;status='PASS';observation=$_.stdout} })
    }
}

function Read-EsocialCoverageOutputs($Context,[string]$Directory) {
    $arguments=@(Get-EsocialCoverageArguments $Context $Directory)
    Require (!(Test-Path -LiteralPath (Split-Path -Parent $arguments[2]))) 'ESOCIAL credentials remained in the collector directory.'
    $root=Get-Item -LiteralPath $arguments[3] -Force
    Require ($root.PSIsContainer -and !($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'ESOCIAL output root differs.'
    $entries=@(Get-ChildItem -LiteralPath $root.FullName -Force | Sort-Object -CaseSensitive Name)
    Require (($entries.Name -join '|') -ceq 'alphanumeric-signed.xml|numeric-signed.xml|signer.der' -and
        !@($entries | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $_.Length -le 0 -or $_.Length -gt 32768 }).Count) 'Exact public ESOCIAL output inventory differs.'
    $pins=@($entries | ForEach-Object { [pscustomobject]@{path=$_.FullName;bytes=$_.Length;sha256=Hash $_.FullName} })
    $schema=& $Context.binding.signedSchemaVerifier.path -SignedDirectory $root.FullName | ConvertFrom-Json
    Require ($schema.passed -and $schema.actualSignedXmlChecked -and !$schema.placeholderPersisted -and !$schema.networkEnabled -and
        $schema.results.Count -eq 2 -and !@($schema.results | Where-Object { !$_.actualSignedXmlPassed }).Count -and
        ($schema.results.signed.sha256 -join '|') -ceq (@($pins[1].sha256,$pins[0].sha256) -join '|')) 'ESOCIAL real signed XSD verification failed.'
    $pins
}
