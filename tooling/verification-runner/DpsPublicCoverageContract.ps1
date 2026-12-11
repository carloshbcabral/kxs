#requires -Version 7.6

function Read-DpsCoverageBinding($Record, [string]$RepositoryRoot, [string]$ProductHash) {
    Assert-FileRecord $Record
    $binding = Get-Content -LiteralPath $Record.path -Raw | ConvertFrom-Json -AsHashtable
    $odfSuccessor = $binding.schema -ceq 'private-dps-coverage-binding-v4'
    $successor = $odfSuccessor -or $binding.schema -ceq 'private-dps-coverage-binding-v3'
    $expanded = $successor -or $binding.schema -ceq 'private-dps-coverage-binding-v2'
    $caseCount = if ($expanded) { 64 } else { 32 }
    $callerCount = if ($expanded) { 3 } else { 2 }
    $expectedProduct = if ($odfSuccessor) { 'fd3078a8b5343baf3a51cdb3bb2ac2c472d3eded42dded3b3e3697be433b5475' } elseif ($successor) { '7525377f356ea6a92f9ecf923accc39a198e71a82ac80eb67e47b49e7a6d5c64' } elseif ($expanded) { '1fe8a83f429b49ee3e2225a4f768546fcfd370ef390158740501c870d42a455a' } else {
        '7aee00fd574aab4e98e03bd651f710521e04d4df29c94667e95db0258b679b42'
    }
    Require (($expanded -or $binding.schema -ceq 'private-dps-coverage-binding-v1') -and
        $binding.productClassesSha256 -ceq $ProductHash -and $ProductHash -ceq $expectedProduct -and
        $binding.rows.Count -eq $caseCount -and $binding.fixtures.Count -eq 2 -and
        $binding.callers.Count -eq $callerCount) 'DPS coverage binding or product differs.'
    if ($expanded) {
        $expectedAar = if ($odfSuccessor) { '9799ca9711955ebd19ffab91811601030b419d807ab07f7f115908a12885e8ca' } elseif ($successor) { 'c13d57fd72aefda55837041286759792f8a0cf1b1125f5aacd92fed266ae80cb' } else {
            '4193eb9249c00090220d00a01ca4b726c163ad75ad10ad7ae493665ee1fb68c5'
        }
        Require ($binding.productAarSha256 -ceq $expectedAar) 'DPS successor AAR differs.'
    }
    $pins = @($Record,$binding.hostReceipt,$binding.keytool,$binding.signedSchemaVerifier,$binding.fixtureVerifier,
        $binding.fixtureReceipt,$binding.xsdArchive) + @($binding.fixtures)
    if ($expanded) { $pins += @($binding.priorBinding,$binding.boundaryStage) }
    if ($successor) { $pins += $binding.previousBinding }
    $root = [IO.Path]::GetFullPath($RepositoryRoot).TrimEnd([char]92,[char]47) + [IO.Path]::DirectorySeparatorChar
    foreach ($pin in $pins) {
        Assert-FileRecord $pin
        Require (![IO.Path]::GetFullPath($pin.path).StartsWith($root,[StringComparison]::OrdinalIgnoreCase)) 'DPS external binding material must remain outside the repository.'
        $node = Get-Item -LiteralPath $pin.path -Force
        while ($null -ne $node) {
            Require (!($node.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'DPS external input has a reparse ancestor.'
            $node = if ($node -is [IO.FileInfo]) { $node.Directory } else { $node.Parent }
        }
    }
    $hostReceipt = Get-Content -LiteralPath $binding.hostReceipt.path -Raw | ConvertFrom-Json
    Require ($hostReceipt.passed -and !$hostReceipt.friendPaths -and !$hostReceipt.privateMaterialRetained -and
        $hostReceipt.classes.sha256 -ceq $ProductHash -and $hostReceipt.aar.sha256 -ceq $binding.productAarSha256 -and
        ($hostReceipt.fixtures.sha256 -join '|') -ceq ($binding.fixtures.sha256 -join '|') -and
        (($binding.fixtures.path | ForEach-Object { Split-Path -Leaf $_ }) -join '|') -ceq 'normal-cpf.xml|normal-cnpj.xml' -and
        ($hostReceipt.observations -join '|') -ceq ($binding.rows.stdout -join '|')) 'DPS immutable host observations differ.'
    if ($expanded) {
        $historic = Get-Content -LiteralPath $binding.priorBinding.path -Raw | ConvertFrom-Json -AsHashtable
        $staged = Get-Content -LiteralPath $binding.boundaryStage.path -Raw | ConvertFrom-Json -AsHashtable
        Require ($historic.schema -ceq 'private-dps-coverage-binding-v1' -and $historic.rows.Count -eq 32 -and
            ($binding.rows[0..31].stdout -join '|') -ceq ($historic.rows.stdout -join '|') -and
            $staged.entrypoint -ceq 'kotlinxmlsigner.verification.dps.DpsBoundaryConsumer' -and
            ($staged.cases.id -join '|') -ceq ($binding.rows.id -join '|') -and
            ($staged.cases.line -join '|') -ceq ($binding.rows.stdout -join '|') -and
            $staged.sourceAddition.sha256 -ceq $binding.callers[2].sha256) 'DPS inherited or expanded matrix differs.'
    }
    if ($successor) {
        $previous = Get-Content -LiteralPath $binding.previousBinding.path -Raw | ConvertFrom-Json -AsHashtable
        $expectedProducer = if ($odfSuccessor) { 'f9c72667be3057fd990dd2ad4c16586ef09b65c8c881e51744f1c96482881542' } else {
            'e7e5ff537bc7c6af910b6aa4fb28bb36d86c72e214a7d31b22dc6eee3059ef23'
        }
        $previousSchema = if ($odfSuccessor) { 'private-dps-coverage-binding-v3' } else { 'private-dps-coverage-binding-v2' }
        $sourceCount = if ($odfSuccessor) { 323 } else { 319 }
        Require ($binding.targetProducerSha256 -ceq $expectedProducer -and
            $hostReceipt.producer.sha256 -ceq $binding.targetProducerSha256 -and $hostReceipt.sourceCount -eq $sourceCount -and
            $hostReceipt.noFriendPaths -and $hostReceipt.classesMatchEmbeddedAar -and $hostReceipt.signedXsdPassed -and $hostReceipt.independentDomPassed -and
            $hostReceipt.previousBinding.sha256 -ceq $binding.previousBinding.sha256 -and
            $previous.schema -ceq $previousSchema -and
            ($previous.rows.stdout -join '|') -ceq ($binding.rows.stdout -join '|') -and
            ($previous.rows.id -join '|') -ceq ($binding.rows.id -join '|') -and
            ($previous.fixtures.sha256 -join '|') -ceq ($binding.fixtures.sha256 -join '|') -and
            ($previous.callers.sha256 -join '|') -ceq ($binding.callers.sha256 -join '|')) 'DPS reissued evidence differs.'
    }
    $expected = @('DpsStandaloneConsumer.kt','DpsIndependentOracle.kt')
    if ($expanded) { $expected += 'DpsBoundaryConsumer.kt' }
    $prefix = 'verification/src/dpspublic/kotlin/kotlinxmlsigner/verification/dps/'
    for ($i = 0; $i -lt $expected.Count; $i++) {
        $caller = $binding.callers[$i]
        Require ($caller.path -ceq ($(if ($i -eq 2) { $prefix.Replace('/dpspublic/', '/dpsboundary/') } else { $prefix }) + $expected[$i]) -and $caller.pool -ceq 'public') 'DPS public caller placement differs.'
        Assert-FileRecord @{path=Join-Path $RepositoryRoot $caller.path; bytes=$caller.bytes;sha256=$caller.sha256}
    }
    for ($i=0; $i -lt $caseCount; $i++) {
        $form = if ($i -lt 32) { '^PASS (?:cpf|cnpj) [^\r\n]+$' } else {
            '^PASS DPSC boundary (?:cpf|cnpj) [^\r\n]+$'
        }
        Require ($binding.rows[$i].id -ceq ('DPSC{0:D3}' -f ($i+1)) -and $binding.rows[$i].stdout -cmatch $form) 'DPS case identity differs.'
    }
    @{binding=$binding; record=$Record; files=$pins; expanded=$expanded}
}

function New-DpsCoverageSpec($Context) {
    $suffix = if ($Context.expanded) { '64' } else { '32' }
    $matrix = if ($Context.expanded) { 'dps-public-standalone-boundaries-v2' } else { 'dps-public-standalone-v1' }
    $entry = if ($Context.expanded) { 'DpsBoundaryConsumer' } else { 'DpsStandaloneConsumer' }
    [ordered]@{
        group="dpsPublic$suffix"; matrix=$matrix; entrypoint="kotlinxmlsigner.verification.dps.$entry"
        pool='public'; callerRuntimeProfile='legacy'; argumentMode='DPS_PINNED_INPUTS_AND_EPHEMERAL_KEYS'
        collectionProtocol='DPS_PUBLIC_ORDERED_NATIVE_ROWS'; arguments=@(); matrixSha256=$Context.record.sha256
        expectedNativeExit=0; expectedAllPassed=$true
        populations=@([ordered]@{label='cases';count=$Context.binding.rows.Count;ids=@($Context.binding.rows.id)})
    }
}

function Get-DpsCoverageArguments($Context,[string]$Directory) {
    $root=[IO.Path]::GetFullPath($Directory)
    @($Context.binding.fixtures.path) + @((Join-Path $root 'ephemeral-dps-key/fixture.p12'),(Join-Path $root 'dps-output'))
}

function Invoke-DpsCoverageChild($Context,[string]$Directory,[string[]]$Invocation,[string]$JavaDirectory,[scriptblock]$Run) {
    $root=Get-Item -LiteralPath $Directory -Force
    Require ($root.PSIsContainer -and !($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Expected a physical owned collector directory.'
    $arguments=@(Get-DpsCoverageArguments $Context $root.FullName)
    $fixture=[ordered]@{
        root=$root.FullName; keytool=$Context.binding.keytool; path=$arguments[2]; outputDirectory=$arguments[3]
        passwordVariable='KXS_DPS_CONFORMANCE_PASSWORD'; aliases=@('signer','other'); keyAlgorithm='RSA'; keyBits=2048
        signatureAlgorithm='SHA256withRSA'; validityDays=365; storeType='PKCS12'; subjectPrefix='DPS synthetic'; diagnosticLabel='DPS'
    }
    . (Join-Path $PSScriptRoot 'OwnedPkcs12Fixture.ps1')
    Invoke-OwnedPkcs12Fixture $fixture $Invocation $JavaDirectory $Run
}

function Read-DpsCoverageReport($Spec,$Context,$Native,[string]$SocketDirectory) {
    $lf=[string][char]10
    $crlf=[string][char]13+$lf
    $text=$Native.stdout.Replace($crlf,$lf)
    $launcher="Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=$SocketDirectory"
    Require ($Native.nativeExit -eq 0 -and $Native.stderr -cin @('',($launcher+$lf),($launcher+$crlf)) -and
        $text -ceq (($Context.binding.rows.stdout -join $lf)+$lf)) 'DPS observations differ from the frozen matrix.'
    [ordered]@{
        schema='dps-public-derived-report-v1';matrix=$Spec.matrix;matrixSha256=$Spec.matrixSha256
        completed=$true;allPassed=$true
        cases=@($Context.binding.rows | ForEach-Object { [ordered]@{id=$_.id;status='PASS';observation=$_.stdout} })
    }
}

function Read-DpsCoverageOutputs($Context,[string]$Directory) {
    $arguments=@(Get-DpsCoverageArguments $Context $Directory)
    Require (!(Test-Path -LiteralPath (Split-Path -Parent $arguments[2]))) 'DPS credentials remained in the collector directory.'
    $root=Get-Item -LiteralPath $arguments[3] -Force
    Require ($root.PSIsContainer -and !($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'DPS output root differs.'
    $entries=@(Get-ChildItem -LiteralPath $root.FullName -Force | Sort-Object -CaseSensitive Name)
    Require (($entries.Name -join '|') -ceq 'cnpj-signed.xml|cpf-signed.xml|signer.der' -and
        !@($entries | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $_.Length -le 0 -or $_.Length -gt 32768 }).Count) 'Exact public DPS output inventory differs.'
    $pins=@($entries | ForEach-Object { [pscustomobject]@{path=$_.FullName;bytes=$_.Length;sha256=Hash $_.FullName} })
    $schema=& $Context.binding.signedSchemaVerifier.path -SignedOutputs @($pins[1],$pins[0]) -OutputDirectory $root.FullName | ConvertFrom-Json
    Require ($schema.passed -and !$schema.placeholderUsedForSignedOutputs -and
        ($schema.results.signed.sha256 -join '|') -ceq (@($pins[1].sha256,$pins[0].sha256) -join '|')) 'DPS real signed XSD verification failed.'
    $pins
}
