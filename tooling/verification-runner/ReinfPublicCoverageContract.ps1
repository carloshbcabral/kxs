#requires -Version 7.6

function Read-ReinfCoverageBinding($Record, [string]$RepositoryRoot, [string]$ProductHash) {
    Assert-FileRecord $Record
    $binding = Get-Content -LiteralPath $Record.path -Raw | ConvertFrom-Json -AsHashtable
    $odfSuccessor = $binding.schema -ceq 'private-reinf-coverage-binding-v2'
    $expected = if ($odfSuccessor) {
        @{
            classes = 'fd3078a8b5343baf3a51cdb3bb2ac2c472d3eded42dded3b3e3697be433b5475'
            producer = 'f9c72667be3057fd990dd2ad4c16586ef09b65c8c881e51744f1c96482881542'
            aar = '9799ca9711955ebd19ffab91811601030b419d807ab07f7f115908a12885e8ca'
        }
    } else {
        @{
            classes = '7525377f356ea6a92f9ecf923accc39a198e71a82ac80eb67e47b49e7a6d5c64'
            producer = 'e7e5ff537bc7c6af910b6aa4fb28bb36d86c72e214a7d31b22dc6eee3059ef23'
            aar = 'c13d57fd72aefda55837041286759792f8a0cf1b1125f5aacd92fed266ae80cb'
        }
    }
    Require (($odfSuccessor -or $binding.schema -ceq 'private-reinf-coverage-binding-v1') -and
        $binding.productClassesSha256 -ceq $ProductHash -and
        $ProductHash -ceq $expected.classes -and
        $binding.qualifiedProducerSha256 -ceq $expected.producer -and
        $binding.productAarSha256 -ceq $expected.aar -and
        $binding.rows.Count -eq 20 -and $binding.fixtures.Count -eq 1 -and $binding.callers.Count -eq 2) 'Reinf R-1000 coverage binding or product differs.'
    $pins = @($Record,$binding.hostReceipt,$binding.artReceipt,$binding.keytool,$binding.signedSchemaVerifier,
        $binding.fixtureReceipt,$binding.eventXsd,$binding.signatureXsd) + @($binding.fixtures)
    if ($odfSuccessor) { $pins += $binding.previousBinding }
    $root = [IO.Path]::GetFullPath($RepositoryRoot).TrimEnd([char]92,[char]47) + [IO.Path]::DirectorySeparatorChar
    foreach ($pin in $pins) {
        Assert-FileRecord $pin
        Require (![IO.Path]::GetFullPath($pin.path).StartsWith($root,[StringComparison]::OrdinalIgnoreCase)) 'REINF external binding material must remain outside the repository.'
        $node = Get-Item -LiteralPath $pin.path -Force
        while ($null -ne $node) {
            Require (!($node.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'REINF external input has a reparse ancestor.'
            $node = if ($node -is [IO.FileInfo]) { $node.Directory } else { $node.Parent }
        }
    }
    $hostReceipt = Get-Content -LiteralPath $binding.hostReceipt.path -Raw | ConvertFrom-Json
    Require ($hostReceipt.passed -and $hostReceipt.noFriendPaths -and !$hostReceipt.privateMaterialRetained -and
        $hostReceipt.noOverlay -and $hostReceipt.exactCases -eq 20 -and
        $hostReceipt.producer.sha256 -ceq $binding.qualifiedProducerSha256 -and
        $hostReceipt.classes.sha256 -ceq $ProductHash -and $hostReceipt.aar.sha256 -ceq $binding.productAarSha256 -and
        $hostReceipt.inputFixture.sha256 -ceq $binding.fixtures[0].sha256 -and
        (Split-Path -Leaf $binding.fixtures[0].path) -ceq 'r1000-alphanumeric-unsigned.xml' -and
        ($hostReceipt.observations -join '|') -ceq ($binding.rows.stdout -join '|')) 'REINF immutable host observations differ.'
    $android = Get-Content -LiteralPath $binding.artReceipt.path -Raw | ConvertFrom-Json
    Require ($android.passed -and $android.androidExecuted -and $android.totalObservations -eq 80 -and
        $android.core.sha256 -ceq $binding.productAarSha256) 'REINF Android provenance differs.'
    if ($odfSuccessor) {
        $previous = Get-Content -LiteralPath $binding.previousBinding.path -Raw | ConvertFrom-Json -AsHashtable
        Require ($hostReceipt.productKotlinSources -eq 323 -and
            $previous.schema -ceq 'private-reinf-coverage-binding-v1' -and
            $previous.productClassesSha256 -ceq '7525377f356ea6a92f9ecf923accc39a198e71a82ac80eb67e47b49e7a6d5c64' -and
            ($previous.rows.id -join '|') -ceq ($binding.rows.id -join '|') -and
            ($previous.rows.stdout -join '|') -ceq ($binding.rows.stdout -join '|') -and
            ($previous.callers.sha256 -join '|') -ceq ($binding.callers.sha256 -join '|') -and
            ($previous.fixtures.sha256 -join '|') -ceq ($binding.fixtures.sha256 -join '|')) 'REINF reissued evidence differs.'
    }
    $expected = @('ReinfR1000Conformance.kt','ReinfDomOracle.kt')
    $prefix = 'verification/src/reinfpublic/kotlin/kotlinxmlsigner/qualification/reinf/'
    for ($i = 0; $i -lt $expected.Count; $i++) {
        $caller = $binding.callers[$i]
        Require ($caller.path -ceq ($prefix + $expected[$i]) -and $caller.pool -ceq 'public') 'REINF public caller placement differs.'
        Assert-FileRecord @{path=Join-Path $RepositoryRoot $caller.path; bytes=$caller.bytes;sha256=$caller.sha256}
    }
    for ($i=0; $i -lt 20; $i++) {
        Require ($binding.rows[$i].id -ceq ('REINFC{0:D3}' -f ($i+1)) -and
            $binding.rows[$i].stdout -cmatch '^PASS (?:(?:left|right|cnpj|cpf) )?[a-z-]+$') 'Reinf R-1000 case identity differs.'
    }
    @{binding=$binding; record=$Record; files=$pins}
}

function New-ReinfCoverageSpec($Context) {
    [ordered]@{
        group='reinfPublic20'; matrix='reinf-public-standalone-v1'; entrypoint='kotlinxmlsigner.qualification.reinf.ReinfR1000ConformanceKt'
        pool='public'; callerRuntimeProfile='legacy'; argumentMode='REINF_PINNED_INPUTS_AND_EPHEMERAL_KEYS'
        collectionProtocol='REINF_PUBLIC_ORDERED_NATIVE_ROWS'; arguments=@(); matrixSha256=$Context.record.sha256
        expectedNativeExit=0; expectedAllPassed=$true
        populations=@([ordered]@{label='cases';count=20;ids=@($Context.binding.rows.id)})
    }
}

function Get-ReinfCoverageArguments($Context,[string]$Directory) {
    $root=[IO.Path]::GetFullPath($Directory)
    @($Context.binding.fixtures.path) + @((Join-Path $root 'ephemeral-reinf-key/fixture.p12'),(Join-Path $root 'reinf-output'))
}

function Invoke-ReinfCoverageChild($Context,[string]$Directory,[string[]]$Invocation,[string]$JavaDirectory,[scriptblock]$Run) {
    $root=Get-Item -LiteralPath $Directory -Force
    Require ($root.PSIsContainer -and !($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Expected a physical owned collector directory.'
    $arguments=@(Get-ReinfCoverageArguments $Context $root.FullName)
    $keyPath=$arguments[1]
    $keyRoot=[IO.Path]::GetDirectoryName($keyPath)
    $output=$arguments[2]
    $variable='KXS_REINF_SYNTHETIC_PASSWORD'
    Require (!(Test-Path -LiteralPath $keyRoot) -and !(Test-Path -LiteralPath $output) -and
        $null -eq [Environment]::GetEnvironmentVariable($variable,'Process')) 'REINF owned output or credential context already exists.'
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
                '-dname',"CN=REINF synthetic $alias",'-keyalg','RSA','-keysize','2048','-sigalg','SHA256withRSA',
                '-validity','365','-storetype','PKCS12','-keystore',$keyPath,'-storepass:env',$variable,'-noprompt')) {
                $start.ArgumentList.Add($value)
            }
            $proc=[Diagnostics.Process]::Start($start)
            try {
                $stdout=$proc.StandardOutput.ReadToEndAsync()
                $stderr=$proc.StandardError.ReadToEndAsync()
                if (!$proc.WaitForExit(90000)) {
                    $proc.Kill()
                    Require ($proc.WaitForExit(30000)) 'The owned REINF key generator did not stop.'
                    throw 'Synthetic REINF key generation timed out.'
                }
                Require ($proc.ExitCode -eq 0 -and !$stdout.GetAwaiter().GetResult().Length -and
                    $stderr.GetAwaiter().GetResult() -notmatch '(?i)warning|deprecated') 'Synthetic REINF key generation failed.'
            } finally { $proc.Dispose() }
        }
        & $Run $Invocation $JavaDirectory
    } finally {
        [Environment]::SetEnvironmentVariable($variable,[NullString]::Value,'Process')
        $owned=Get-Item -LiteralPath $keyRoot -Force
        Require (!$owned.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -and
            [IO.Path]::GetDirectoryName($owned.FullName) -ieq $root.FullName -and
            [IO.Path]::GetFileName($owned.FullName) -ceq 'ephemeral-reinf-key') 'REINF cleanup ownership differs.'
        if (Test-Path -LiteralPath $keyPath -PathType Leaf) { [IO.File]::Delete($keyPath) }
        $owned.Delete()
        Require (!(Test-Path -LiteralPath $keyRoot)) 'REINF ephemeral credentials survived.'
    }
}

function Read-ReinfCoverageReport($Spec,$Context,$Native,[string]$SocketDirectory) {
    $lf=[string][char]10
    $crlf=[string][char]13+$lf
    $text=$Native.stdout.Replace($crlf,$lf)
    $launcher="Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=$SocketDirectory"
    Require ($Native.nativeExit -eq 0 -and $Native.stderr -cin @('',($launcher+$lf),($launcher+$crlf)) -and
        $text -ceq (($Context.binding.rows.stdout -join $lf)+$lf)) 'REINF observations differ from the frozen matrix.'
    [ordered]@{
        schema='reinf-public-derived-report-v1';matrix=$Spec.matrix;matrixSha256=$Spec.matrixSha256
        completed=$true;allPassed=$true
        cases=@($Context.binding.rows | ForEach-Object { [ordered]@{id=$_.id;status='PASS';observation=$_.stdout} })
    }
}

function Read-ReinfCoverageOutputs($Context,[string]$Directory) {
    $arguments=@(Get-ReinfCoverageArguments $Context $Directory)
    Require (!(Test-Path -LiteralPath (Split-Path -Parent $arguments[1]))) 'REINF credentials remained in the collector directory.'
    $root=Get-Item -LiteralPath $arguments[2] -Force
    Require ($root.PSIsContainer -and !($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'REINF output root differs.'
    $entries=@(Get-ChildItem -LiteralPath $root.FullName -Force | Sort-Object -CaseSensitive Name)
    Require (($entries.Name -join '|') -ceq 'cnpj-signed.xml|cpf-signed.xml|left-signed.xml|right-signed.xml|signer.der' -and
        !@($entries | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $_.Length -le 0 -or $_.Length -gt 32768 }).Count) 'Exact public REINF output inventory differs.'
    $pins=@($entries | ForEach-Object { [pscustomobject]@{path=$_.FullName;bytes=$_.Length;sha256=Hash $_.FullName} })
    $schema=& $Context.binding.signedSchemaVerifier.path -SignedDirectory $root.FullName | ConvertFrom-Json
    Require ($schema.passed -and !$schema.networkResolutionEnabled -and
        $schema.officialEventSchema.sha256 -ceq $Context.binding.eventXsd.sha256 -and
        $schema.localImport.sha256 -ceq $Context.binding.signatureXsd.sha256 -and
        $schema.signedVariants.Count -eq 4 -and !@($schema.signedVariants | Where-Object outcome -CNE 'SCHEMA_ACCEPTED').Count -and
        ($schema.signedVariants.signed.sha256 -join '|') -ceq (@($pins[2].sha256,$pins[3].sha256,$pins[0].sha256,$pins[1].sha256) -join '|')) 'REINF real signed XSD verification failed.'
    $pins
}
