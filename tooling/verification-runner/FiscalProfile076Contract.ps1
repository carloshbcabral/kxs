#requires -Version 7.6

. (Join-Path $PSScriptRoot 'FiscalStandaloneCoverageContract.ps1')

function Read-FiscalProfile076Binding($Record,[string]$RepositoryRoot,[string]$ProductHash) {
    Require ($Record.sha256 -ceq '232e718210282f504833044000c46deba93f935ca75a0ead635f561be55ce8d0' -and
        $ProductHash -ceq 'fd3078a8b5343baf3a51cdb3bb2ac2c472d3eded42dded3b3e3697be433b5475') 'Fiscal 076 binding or product pin differs.'
    $binding = Read-FiscalStandaloneJson $Record
    Require ($binding.schema -ceq 'private-fiscal-076-quality-promotion-v1' -and $binding.passed -and !$binding.friendPaths -and
        !$binding.retainedPrivateMaterial -and $binding.exactMatchingRows -eq 11 -and $binding.exactSignedDomAndXsd -eq 5 -and
        $binding.overlappingClasses -eq 0 -and $binding.kotlinSources.Count -eq 3 -and
        $binding.focusedHost.sha256 -ceq 'e2874d7177f4faec28ce4e6eccf6976606522dce8d0d1cf29e7a2637078e217b' -and
        $binding.staticQuality.sha256 -ceq 'cd0235a14870b9cd5823f7f7fafc1a91bdf7b809998217ae9ff193c5ca5ec2cd') 'Fiscal 076 qualified source binding differs.'
    $hostReceipt = Read-FiscalStandaloneJson $binding.focusedHost
    $quality = Read-FiscalStandaloneJson $binding.staticQuality
    Require ($hostReceipt.passed -and !$hostReceipt.friendPaths -and $hostReceipt.qualityPromotion -and
        !$hostReceipt.privateMaterialRetained -and $hostReceipt.signed.Count -eq 5 -and $hostReceipt.cases -eq 11 -and
        $hostReceipt.classes.sha256 -ceq $ProductHash -and
        $hostReceipt.aar.sha256 -ceq '9799ca9711955ebd19ffab91811601030b419d807ab07f7f115908a12885e8ca' -and
        $hostReceipt.producer.sha256 -ceq '779402e9764992baca79f045a94d49dfc87deb55ecce16d141b2a675538e8a08' -and
        $hostReceipt.matrix.sha256 -ceq '0f33f7d7dabcfc3d62f38840bcc72ef12eb42a01bd770cb68f5e0922fed5a540' -and
        $quality.passed -and !$quality.friendPaths -and !$quality.resolutionDiagnostic -and $quality.findings -eq 0 -and
        $quality.analysisWarnings.Count -eq 0 -and $quality.formatWarnings.Count -eq 0) 'Fiscal 076 exact host or static quality proof differs.'
    $hostInputs = Read-FiscalStandaloneJson $hostReceipt.preexecution
    $matrix = Read-FiscalStandaloneJson $hostReceipt.matrix
    $sourcesFromHost = @($hostInputs.inputs | Where-Object path -CLike '*.kt')
    Require (($sourcesFromHost.sha256 -join '|') -ceq ($binding.kotlinSources.sha256 -join '|') -and
        ($quality.sourceFiles.sha256 -join '|') -ceq ($binding.kotlinSources.sha256 -join '|') -and
        $matrix.schema -ceq 'private-fiscal-076-ordinary-profile-extension-v1' -and $matrix.cases.Count -eq 11) 'Fiscal 076 caller proof or matrix differs.'
    $keytool = @($hostInputs.inputs | Where-Object { (Split-Path -Leaf $_.path) -ceq 'keytool.exe' })
    Require ($keytool.Count -eq 1 -and $keytool[0].sha256 -ceq 'effa66d8844813c49f9f9aff84cf1ef84173c05fdbc48c915a739da2f3e6754e') 'Fiscal 076 synthetic fixture tool differs.'
    $external = @($Record,$binding.focusedHost,$binding.staticQuality,$hostReceipt.preexecution,$hostReceipt.matrix,$hostReceipt.caller,
        $hostReceipt.behavior,$hostReceipt.caseInput,$quality.report,$keytool[0]) + @($binding.kotlinSources)
    $leafs = @('FiscalProfile076Consumer.kt','cte/CteIndependentOracle.kt','mdfe/MdfeIndependentOracle.kt')
    $sourceRoot = 'verification/src/fiscalextension076/kotlin/kotlinxmlsigner/verification/fiscalextension'
    $callers = @(for ($index = 0; $index -lt $leafs.Count; $index++) {
        $source = $binding.kotlinSources[$index]
        $path = "$sourceRoot/$($leafs[$index])"
        $file = @{path=Join-Path $RepositoryRoot $path; bytes=$source.bytes;sha256=$source.sha256}
        Assert-FileRecord $file
        Confirm-FiscalStandalonePhysicalPath (Get-Item -LiteralPath $file.path -Force)
        [ordered]@{path=$path;pool='public';bytes=$file.bytes;sha256=$file.sha256}
    })

    $families = @('cte-400','cte-400','mdfe-300','cte-400','mdfe-300','cte-400','cte-400','mdfe-300','bpe-100','nf3e-100','nfcom-100')
    $seenAssets = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $rows = @(for ($index = 0; $index -lt $matrix.cases.Count; $index++) {
        $case = $matrix.cases[$index]
        $id = 'FSV076{0:D3}' -f ($index + 1)
        $choice = if ($index -lt 3) { 'omit-optional' } elseif ($index -lt 5) { 'local-month-rolling-utc' } elseif ($index -eq 5) { 'formatted-xml' } else {
            'copy-key-from-another-approved-model'
        }
        $observation = if ($index -lt 5) { 'SIGNED_AND_VERIFIED' } elseif ($index -eq 5) { 'SIGNATURE_LAYOUT' } else { 'INVALID_IDENTITY' }
        Require ($case.id -ceq $id -and $case.family -ceq $families[$index] -and $case.variation -ceq $choice -and
            $case.expectedAccessKey -cmatch '^[A-Z0-9]{44}$' -and
            $hostReceipt.observations[$index] -ceq "PASS $id $observation" -and $seenAssets.Add([IO.Path]::GetFullPath($case.fixture.path))) 'Fiscal 076 ordered case or fixture differs.'
        $external += $case.fixture
        if ($index -lt 6) {
            Require ($case.schemaPreflight.roadModalPassed -and $case.schemaPreflight.unsignedBusinessGrammarPassed -and
                !$case.schemaPreflight.resolverNetworkEnabled -and (Split-Path -Leaf $case.fixture.path) -ceq "$id.xml") 'Fiscal 076 unsigned schema witness differs.'
            $external += $case.schemaValidator
        } else {
            Require ((Split-Path -Leaf $case.pinnedLeaf.path) -ceq 'signer.der' -and $case.expectedAccessKey -cmatch '^[0-9]{44}$') 'Fiscal 076 approved wrong-model selection differs.'
            $external += @($case.pinnedLeaf,$case.foreignKeyOrigin)
        }
        if ($index -lt 5) {
            $signed = $hostReceipt.signed[$index]
            Require ($signed.case -ceq $id -and $signed.template.sha256 -ceq $case.fixture.sha256 -and
                $signed.independentDomVerified -and $signed.baseSchemaPassed -and $signed.roadSchemaPassed) 'Fiscal 076 historical signed evidence differs.'
            $external += $signed.signed
        }
        [ordered]@{id=$id; stdout="PASS $id $observation"}
    })
    $external += $hostReceipt.publicCertificate
    $repository = [IO.Path]::GetFullPath($RepositoryRoot).TrimEnd([char]92,[char]47) + [IO.Path]::DirectorySeparatorChar
    foreach ($pin in $external) {
        Assert-FileRecord $pin
        $file = Get-Item -LiteralPath $pin.path -Force
        Require (!$file.FullName.StartsWith($repository,[StringComparison]::OrdinalIgnoreCase)) 'Fiscal 076 external fixture or proof is inside the repository.'
        Confirm-FiscalStandalonePhysicalPath $file
    }
    $context = @{
        record=$Record; files=@($external); callers=$callers; cases=$matrix.cases; rows=$rows; keytool=$keytool[0]
        sealedProducer=$hostReceipt.producer; publicHost=$hostReceipt
    }
    $lf = [string][char]10
    $priorTransport = [IO.File]::ReadAllText($hostReceipt.caseInput.path).Replace(([char]13 + $lf), $lf)
    Require ($priorTransport -ceq (Get-FiscalProfile076Tsv $context)) 'Fiscal 076 normalized historical TSV differs.'
    $context
}

function New-FiscalProfile076Spec($Context) {
    [ordered]@{
        group='fiscalProfile076'; matrix='fiscal-profile-extension-076-v1'
        entrypoint='kotlinxmlsigner.verification.fiscalextension.FiscalProfile076Consumer'; pool='public'
        callerRuntimeProfile='legacy'; argumentMode='FISCAL_076_PINNED_TSV_AND_EPHEMERAL_KEYS'
        collectionProtocol='FISCAL_076_ORDERED_NATIVE_ROWS'; arguments=@(); matrixSha256=$Context.record.sha256
        expectedNativeExit=0; expectedAllPassed=$true
        populations=@([ordered]@{label='cases';count=11;ids=@($Context.rows.id)})
    }
}

function Assert-FiscalProfile076Spec($Spec,$Context) {
    $expected = New-FiscalProfile076Spec $Context
    Require (($Spec | ConvertTo-Json -Depth 12 -Compress) -ceq ($expected | ConvertTo-Json -Depth 12 -Compress)) 'Fiscal 076 registry spec differs.'
}

function Get-FiscalProfile076Paths([string]$Directory) {
    $root = [IO.Path]::GetFullPath($Directory)
    @{
        root=$root; wire=Join-Path $root 'fiscal-076-cases.tsv'
        key=Join-Path $root 'ephemeral-fiscal-key/fixture.p12'; output=Join-Path $root 'fiscal-076-output'
    }
}

function Get-FiscalProfile076Arguments([string]$Directory) {
    $paths = Get-FiscalProfile076Paths $Directory
    @($paths.wire,$paths.key,$paths.output)
}

function Get-FiscalProfile076Tsv($Context) {
    $lines = @(foreach ($case in $Context.cases) {
        $publicLeaf = if ($case.Contains('pinnedLeaf')) { $case.pinnedLeaf.path } else { '-' }
        $fields = @($case.id,$case.family,$case.variation,$case.fixture.path,$case.expectedAccessKey,$publicLeaf)
        Require ($fields.Count -eq 6 -and !@($fields | Where-Object { $_ -isnot [string] -or $_ -cmatch '[\x00-\x1f]' }).Count) 'Fiscal 076 TSV contains an invalid field.'
        $fields -join [char]9
    })
    ($lines -join [char]10) + [char]10
}

function Invoke-FiscalProfile076Child($Context,[string]$Directory,[string[]]$Invocation,[string]$JavaDirectory,[scriptblock]$Run) {
    $paths = Get-FiscalProfile076Paths $Directory
    $root = Get-Item -LiteralPath $paths.root -Force
    Require $root.PSIsContainer 'Expected an owned fiscal 076 collector directory.'
    Confirm-FiscalStandalonePhysicalPath $root
    $arguments = @(Get-FiscalProfile076Arguments $Directory)
    Require ($Invocation.Count -gt 3 -and $Invocation[-4] -ceq (New-FiscalProfile076Spec $Context).entrypoint -and
        ($Invocation[-3..-1] -join [char]0) -ceq ($arguments -join [char]0)) 'Fiscal 076 invocation differs from its admitted TSV transport.'
    foreach ($pin in $Context.files) { Assert-FileRecord $pin }
    Require (!(Test-Path -LiteralPath $paths.output) -and !(Test-Path -LiteralPath (Split-Path -Parent $paths.key)) -and
        $null -eq [Environment]::GetEnvironmentVariable('KXS_CTE_CONFORMANCE_PASSWORD','Process')) 'Fiscal 076 owned output or credential context already exists.'
    $wire = [IO.File]::Open($paths.wire,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $wire.Write([Text.UTF8Encoding]::new($false).GetBytes((Get-FiscalProfile076Tsv $Context))) }
    finally { $wire.Dispose() }
    $null = [IO.Directory]::CreateDirectory($paths.output)
    $fixture = @{
        root=$paths.root;keytool=$Context.keytool;path=$paths.key;passwordVariable='KXS_CTE_CONFORMANCE_PASSWORD'
        aliases=@('signer','other');keyAlgorithm='RSA';keyBits=2048;signatureAlgorithm='SHA256withRSA'
        validityDays=365;storeType='PKCS12';subjectPrefix='cte-400 synthetic'
    }
    Invoke-OwnedPkcs12Fixture $fixture $Invocation $JavaDirectory $Run
}

function Read-FiscalProfile076Outputs($Context,[string]$Directory) {
    $paths = Get-FiscalProfile076Paths $Directory
    Require (!(Test-Path -LiteralPath (Split-Path -Parent $paths.key))) 'Fiscal 076 signing fixture remained in collector output.'
    $wire = Get-Item -LiteralPath $paths.wire -Force
    Confirm-FiscalStandalonePhysicalPath $wire
    $utf8 = [Text.UTF8Encoding]::new($false,$true)
    $wireDigest = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($utf8.GetBytes((Get-FiscalProfile076Tsv $Context))))
    Require (!$wire.PSIsContainer -and (Hash $wire.FullName) -ceq $wireDigest) 'Fiscal 076 observed TSV differs.'
    $root = Get-Item -LiteralPath $paths.output -Force
    Require $root.PSIsContainer 'Expected fiscal 076 public output directory.'
    Confirm-FiscalStandalonePhysicalPath $root
    $entries = @(Get-ChildItem -LiteralPath $root.FullName -Force | Sort-Object -CaseSensitive Name)
    Require (($entries.Name -join '|') -ceq 'FSV076001.xml|FSV076002.xml|FSV076003.xml|FSV076004.xml|FSV076005.xml|signer.der' -and
        !@($entries | Where-Object { $_.PSIsContainer -or $_.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
            $_.Length -le 0 -or $_.Length -gt 32768 }).Count) 'Fiscal 076 output membership differs.'
    $pins = @(foreach ($file in $entries) { @{path=$file.FullName;bytes=$file.Length;sha256=Hash $file.FullName} })
    $leaf = [Convert]::ToBase64String([IO.File]::ReadAllBytes($pins[-1].path))
    for ($index = 0; $index -lt 5; $index++) {
        $case = $Context.cases[$index]
        $domain = if ($case.family -ceq 'cte-400') { 'cte' } else { 'mdfe' }
        Confirm-FiscalStandaloneSignedGrammar @{grammarValidator=$case.schemaValidator;selector=@{domain=$domain}} @($pins[$index]) $root.FullName
        $settings = [Xml.XmlReaderSettings]::new()
        $settings.XmlResolver = $null
        $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
        $settings.MaxCharactersInDocument = 32768
        $reader = [Xml.XmlReader]::Create($pins[$index].path,$settings)
        try { $document = [Xml.XmlDocument]::new(); $document.Load($reader) } finally { $reader.Dispose() }
        $ns = [Xml.XmlNamespaceManager]::new($document.NameTable)
        $ns.AddNamespace('ds','http://www.w3.org/2000/09/xmldsig#')
        $node = $document.SelectSingleNode('/*/ds:Signature/ds:KeyInfo/ds:X509Data/ds:X509Certificate',$ns)
        Require ($null -ne $node -and $node.InnerText -ceq $leaf) 'Fiscal 076 public leaf differs from the signed output.'
    }
    @(@{path=$wire.FullName;bytes=$wire.Length;sha256=$wireDigest}) + $pins
}

function Read-FiscalProfile076Report($Spec,$Context,$Native,[string]$SocketDirectory) {
    Assert-FiscalProfile076Spec $Spec $Context
    $lf = [string][char]10
    $crlf = [char]13 + $lf
    $launcher = "Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=$SocketDirectory"
    Require ($Native.nativeExit -eq 0 -and $Native.stdout -is [string] -and
        $Native.stderr -cin @('',($launcher+$lf),($launcher+$crlf)) -and
        $Native.stdout.Replace($crlf,$lf) -ceq (($Context.rows.stdout -join $lf)+$lf)) 'Fiscal 076 native observations differ.'
    [ordered]@{
        schema='fiscal-076-derived-report-v1';matrix=$Spec.matrix;matrixSha256=$Spec.matrixSha256
        completed=$true;allPassed=$true
        cases=@($Context.rows | ForEach-Object { [ordered]@{id=$_.id;status='PASS';observation=$_.stdout} })
    }
}
