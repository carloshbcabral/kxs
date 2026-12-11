#requires -Version 7.6

function Read-OdfCreationCoverageBinding($Record, [string]$RepositoryRoot, [string]$ProductHash) {
    Assert-FileRecord $Record
    $binding = Get-Content -LiteralPath $Record.path -Raw | ConvertFrom-Json -AsHashtable
    Require ($binding.schema -ceq 'private-odf-creation-coverage-binding-v1' -and
        $binding.productClassesSha256 -ceq $ProductHash -and
        $ProductHash -ceq 'fd3078a8b5343baf3a51cdb3bb2ac2c472d3eded42dded3b3e3697be433b5475' -and
        $binding.qualifiedProducerSha256 -ceq 'f9c72667be3057fd990dd2ad4c16586ef09b65c8c881e51744f1c96482881542' -and
        $binding.productAarSha256 -ceq '9799ca9711955ebd19ffab91811601030b419d807ab07f7f115908a12885e8ca' -and
        $binding.fixtures.Count -eq 3 -and $binding.callers.Count -eq 2 -and
        $binding.rows.Count -eq 8 -and $binding.schemas.Count -eq 3) 'ODF creation coverage binding or product differs.'
    $files = @($Record,$binding.matrix,$binding.hostReceipt,$binding.analysisReceipt,$binding.artReceipt,
        $binding.java,$binding.keytool,$binding.python,$binding.domClass,$binding.structureOracle,
        $binding.lxmlInit,$binding.lxmlExtension) + @($binding.fixtures) + @($binding.schemas)
    $root = [IO.Path]::GetFullPath($RepositoryRoot).TrimEnd([char]92,[char]47) + [IO.Path]::DirectorySeparatorChar
    foreach ($pin in $files) {
        Assert-FileRecord $pin
        Require (![IO.Path]::GetFullPath($pin.path).StartsWith($root,[StringComparison]::OrdinalIgnoreCase)) 'ODF private inputs belong outside the checkout.'
        $node = Get-Item -LiteralPath $pin.path -Force
        while ($null -ne $node) {
            Require (!$node.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) 'ODF input has a reparse ancestor.'
            $node = if ($node -is [IO.FileInfo]) { $node.Directory } else { $node.Parent }
        }
    }
    $hostReceipt = Get-Content -LiteralPath $binding.hostReceipt.path -Raw | ConvertFrom-Json
    Require ($hostReceipt.schema -ceq 'private-odf-creation-coverage-host-v1' -and
        $hostReceipt.passed -and $hostReceipt.noFriendPaths -and !$hostReceipt.privateMaterialRetained -and
        $hostReceipt.embeddedClassesEqual -and $hostReceipt.sourceCount -eq 323 -and $hostReceipt.exactCases -eq 8 -and
        $hostReceipt.producer.sha256 -ceq $binding.qualifiedProducerSha256 -and
        $hostReceipt.classes.sha256 -ceq $ProductHash -and $hostReceipt.aar.sha256 -ceq $binding.productAarSha256 -and
        $hostReceipt.matrix.sha256 -ceq $binding.matrix.sha256 -and
        $hostReceipt.exactIndependentDomPassed -and $hostReceipt.exactPackagePayloadReadbackPassed -and
        $hostReceipt.standardRelaxNgPassed -and
        ($hostReceipt.orderedNativeRows -join '|') -ceq ($binding.rows.stdout -join '|') -and
        ($hostReceipt.fixtures.sha256 -join '|') -ceq ($binding.fixtures.sha256 -join '|') -and
        ($hostReceipt.callers.sha256 -join '|') -ceq ($binding.callers.sha256 -join '|')) 'ODF exact host witness differs.'
    Require ((($binding.fixtures.path | ForEach-Object { Split-Path -Leaf $_ }) -join '|') -ceq
        'unsigned-text.odt|unsigned.odt|other-profile.odt') 'ODF fixture roles differ.'
    $analysis = Get-Content -LiteralPath $binding.analysisReceipt.path -Raw | ConvertFrom-Json
    Require ($analysis.passed -and $analysis.noFriendPaths -and $analysis.ownFindings -eq 0 -and
        $analysis.artifact.sha256 -ceq $ProductHash -and
        ($analysis.sourceFiles.sha256 -join '|') -ceq ($binding.callers.sha256 -join '|')) 'ODF strict caller analysis differs.'
    $android = Get-Content -LiteralPath $binding.artReceipt.path -Raw | ConvertFrom-Json
    Require ($android.passed -and $android.androidExecuted -and $android.observations -eq 32 -and
        $android.casesPerCell -eq 8 -and $android.independentXmlDsigAndStructurePassed -and
        $android.aar.sha256 -ceq $binding.productAarSha256 -and $android.classes.sha256 -ceq $ProductHash) 'ODF Android provenance differs.'
    $names = @('OdfCreationCoverage.kt','OdfCreationCancellation.kt')
    $prefix = 'verification/src/odfcreationpublic/kotlin/kotlinxmlsigner/qualification/odfcreation/'
    for ($i = 0; $i -lt $names.Count; $i++) {
        $caller = $binding.callers[$i]
        Require ($caller.path -ceq ($prefix + $names[$i]) -and $caller.pool -ceq 'public') 'ODF public caller placement differs.'
        Assert-FileRecord @{path=Join-Path $RepositoryRoot $caller.path; bytes=$caller.bytes; sha256=$caller.sha256}
    }
    $expected = @('standard-text','historical-container','already-signed','mismatched-key',
        'wire-limit-cleanup','macro-signature-metadata','cancel-before-worker','cancel-after-commit')
    for ($i = 0; $i -lt $expected.Count; $i++) {
        $id = 'ODFCR{0:D3}' -f ($i+1)
        Require ($binding.rows[$i].id -ceq $id -and $binding.rows[$i].stdout -ceq "PASS $id $($expected[$i])") 'ODF ordered observations differ.'
    }
    @{binding=$binding; record=$Record; files=$files}
}

function New-OdfCreationCoverageSpec($Context) {
    [ordered]@{
        group='odfCreationPublic8'; matrix='odf-creation-public-v1'
        entrypoint='kotlinxmlsigner.qualification.odfcreation.OdfCreationCoverageKt'
        pool='public'; callerRuntimeProfile='legacy'; argumentMode='ODF_CREATION_PINNED_INPUTS_AND_EPHEMERAL_KEYS'
        collectionProtocol='ODF_CREATION_ORDERED_NATIVE_ROWS'; arguments=@(); matrixSha256=$Context.record.sha256
        expectedNativeExit=0; expectedAllPassed=$true
        populations=@([ordered]@{label='cases';count=8;ids=@($Context.binding.rows.id)})
    }
}

function Get-OdfCreationCoverageArguments($Context, [string]$Directory) {
    $root = [IO.Path]::GetFullPath($Directory)
    @($Context.binding.fixtures.path) + @((Join-Path $root 'odf-creation-output'),
        (Join-Path $root 'ephemeral-odf-creation-key/fixture.p12'))
}

function Invoke-OdfCreationTool($Record, [string[]]$Arguments) {
    Assert-FileRecord $Record
    $start = [Diagnostics.ProcessStartInfo]::new($Record.path)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($name in 'JDK_JAVA_OPTIONS','JAVA_TOOL_OPTIONS','_JAVA_OPTIONS','PYTHONHOME','PYTHONPATH') {
        $start.Environment.Remove($name) | Out-Null
    }
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(90000)) {
            $process.Kill()
            Require ($process.WaitForExit(30000)) 'The owned ODF tool did not stop.'
            throw 'The owned ODF tool exceeded its deadline.'
        }
        Require ($process.ExitCode -eq 0) 'The owned ODF tool failed.'
        @{stdout=$stdout.GetAwaiter().GetResult();stderr=$stderr.GetAwaiter().GetResult()}
    } finally { $process.Dispose() }
}

function Invoke-OdfCreationCoverageChild($Context, [string]$Directory, [string[]]$Invocation,
        [string]$JavaDirectory, [scriptblock]$Run) {
    $root = Get-Item -LiteralPath $Directory -Force
    Require ($root.PSIsContainer -and !$root.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) 'Expected an owned physical ODF collector directory.'
    $arguments = @(Get-OdfCreationCoverageArguments $Context $root.FullName)
    $output = $arguments[3]
    $key = $arguments[4]
    $keyRoot = [IO.Path]::GetDirectoryName($key)
    $variable = 'KXS_ODF_TEST_PASSWORD'
    Require (!(Test-Path -LiteralPath $keyRoot) -and !(Test-Path -LiteralPath $output) -and
        $null -eq [Environment]::GetEnvironmentVariable($variable,'Process')) 'ODF output or credential context already exists.'
    [void][IO.Directory]::CreateDirectory($keyRoot)
    try {
        [void][IO.Directory]::CreateDirectory($output)
        [Environment]::SetEnvironmentVariable($variable,
            [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24)),'Process')
        foreach ($alias in 'signer','other') {
            $tool = Invoke-OdfCreationTool $Context.binding.keytool @(
                '-J-Xmx256m','-J-XX:ActiveProcessorCount=1','-genkeypair','-alias',$alias,
                '-dname',"CN=ODF coverage synthetic $alias",'-keyalg','RSA','-keysize','2048',
                '-sigalg','SHA256withRSA','-validity','30','-storetype','PKCS12','-keystore',$key,
                '-storepass:env',$variable,'-noprompt')
            Require (!$tool.stdout.Length -and $tool.stderr -notmatch '(?i)warning|deprecated') 'ODF synthetic key generator warned.'
        }
        & $Run $Invocation $JavaDirectory
    } finally {
        [Environment]::SetEnvironmentVariable($variable,[NullString]::Value,'Process')
        $owned = Get-Item -LiteralPath $keyRoot -Force
        Require ($owned.PSIsContainer -and !$owned.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -and
            $owned.Parent.FullName -ieq $root.FullName -and $owned.Name -ceq 'ephemeral-odf-creation-key') 'ODF credential cleanup ownership differs.'
        if (Test-Path -LiteralPath $key) {
            $keyFile = Get-Item -LiteralPath $key -Force
            Require (!$keyFile.PSIsContainer -and !$keyFile.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) 'ODF credential cleanup requires its owned file.'
            [IO.File]::Delete($key)
        }
        $owned.Delete()
        Require (!(Test-Path -LiteralPath $keyRoot)) 'ODF ephemeral credential survived cleanup.'
    }
}

function Read-OdfCreationCoverageReport($Spec, $Context, $Native, [string]$SocketDirectory) {
    $lf = [string][char]10
    $crlf = [string][char]13 + $lf
    $text = $Native.stdout.Replace($crlf,$lf)
    $launcher = "Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=$SocketDirectory"
    Require ($Native.nativeExit -eq 0 -and $Native.stderr -cin @('',($launcher+$lf),($launcher+$crlf)) -and
        $text -ceq (($Context.binding.rows.stdout -join $lf)+$lf)) 'ODF ordered native observations differ.'
    [ordered]@{
        schema='odf-creation-derived-report-v1'; matrix=$Spec.matrix; matrixSha256=$Spec.matrixSha256
        completed=$true; allPassed=$true
        cases=@($Context.binding.rows | ForEach-Object { [ordered]@{id=$_.id;status='PASS';observation=$_.stdout} })
    }
}

function Get-OdfCreationOutputRecord($Item) {
    Require (!$Item.PSIsContainer -and !$Item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -and
        $Item.Length -gt 0 -and $Item.Length -le 32768) 'Expected a bounded physical ODF output file.'
    [pscustomobject]@{path=$Item.FullName;bytes=$Item.Length;sha256=Hash $Item.FullName}
}

function Get-OdfCreationPackageMembers([string]$Package) {
    $archive = [IO.Compression.ZipFile]::OpenRead($Package)
    try {
        Require ($archive.Entries.Count -in 3..5) 'ODF replay package member count differs.'
        $members = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        foreach ($entry in $archive.Entries) {
            Require ($entry.Length -gt 0 -and $entry.Length -le 32768) 'ODF replay package member size differs.'
            $stream = $entry.Open()
            try { $digest = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($stream)) }
            finally { $stream.Dispose() }
            Require ($members.TryAdd($entry.FullName,$digest)) 'ODF replay package members are not unique.'
        }
        return ,$members
    } finally { $archive.Dispose() }
}

function Read-OdfCreationSignedOutput($Context, $Slot, $Fixture, $Certificate) {
    Require ($Slot.PSIsContainer -and !$Slot.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) 'Expected a physical ODF capture slot.'
    $operation = @(Get-ChildItem -LiteralPath $Slot.FullName -Force)
    Require ($operation.Count -eq 1 -and $operation[0].PSIsContainer -and
        !$operation[0].Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -and
        $operation[0].Name -clike '.kxs-odf-*') 'ODF operation directory differs.'
    $files = @(Get-ChildItem -LiteralPath $operation[0].FullName -Force)
    Require ($files.Count -eq 1 -and $files[0].Name -ceq 'signed.odt') 'ODF signed archive inventory differs.'
    $signed = Get-OdfCreationOutputRecord $files[0]
    Assert-FileRecord $Fixture
    $source = Get-OdfCreationPackageMembers $Fixture.path
    $output = Get-OdfCreationPackageMembers $signed.path
    $signaturePart = 'META-INF/documentsignatures.xml'
    Require (!$source.ContainsKey($signaturePart) -and $output.ContainsKey($signaturePart) -and
        $output.Count -eq ($source.Count+1)) 'ODF signed package has unexpected members.'
    foreach ($entry in $source.GetEnumerator()) {
        Require ($output.ContainsKey($entry.Key) -and $output[$entry.Key] -ceq $entry.Value) 'An ODF signed package member changed.'
    }
    Assert-FileRecord $Context.binding.domClass
    $dom = Invoke-OdfCreationTool $Context.binding.java @('-Xmx256m','-XX:ActiveProcessorCount=1',
        '-cp',(Split-Path -Parent $Context.binding.domClass.path),'VerifyOdfSignature',$signed.path,$Certificate.path)
    Require (!$dom.stderr.Length -and $dom.stdout.Trim() -ceq
        "PASS independent ODF signature and $($source.Count) exact member digests") 'Independent ODF DOM signature verification failed.'
    @{record=$signed;signatureXmlSha256=$output[$signaturePart]}
}

function Read-OdfCreationCoverageOutputs($Context, [string]$Directory) {
    $arguments = @(Get-OdfCreationCoverageArguments $Context $Directory)
    Require (!(Test-Path -LiteralPath (Split-Path -Parent $arguments[4]))) 'ODF credentials survived collection.'
    $root = Get-Item -LiteralPath $arguments[3] -Force
    Require ($root.PSIsContainer -and !$root.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) 'ODF capture root differs.'
    $slots = [Collections.Generic.Dictionary[string,IO.FileSystemInfo]]::new([StringComparer]::Ordinal)
    foreach ($entry in Get-ChildItem -LiteralPath $root.FullName -Force) {
        Require (!$entry.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -and
            $slots.TryAdd($entry.Name,$entry)) 'ODF capture root inventory differs.'
    }
    $expectedSlots = @('CANCELLATION','HISTORICAL','REJECTIONS','STANDARD','signer.der')
    Require ($slots.Count -eq $expectedSlots.Count -and
        !@($expectedSlots | Where-Object { !$slots.ContainsKey($_) }).Count) 'ODF capture root inventory differs.'
    Require ($slots['CANCELLATION'].PSIsContainer -and $slots['REJECTIONS'].PSIsContainer -and
        @(Get-ChildItem -LiteralPath $slots['REJECTIONS'].FullName -Force).Count -eq 0) 'ODF rejection output was retained.'
    $sibling = @(Get-ChildItem -LiteralPath $slots['CANCELLATION'].FullName -Force)
    Require ($sibling.Count -eq 1 -and $sibling[0].Name -ceq 'unrelated.txt') 'ODF cancellation captured unexpected content.'
    $siblingPin = Get-OdfCreationOutputRecord $sibling[0]
    Require ([IO.File]::ReadAllText($siblingPin.path) -ceq 'Synthetic unrelated sibling.') 'ODF cancellation changed the unrelated owned file.'
    $certificate = Get-OdfCreationOutputRecord $slots['signer.der']
    $standard = Read-OdfCreationSignedOutput $Context $slots['STANDARD'] $Context.binding.fixtures[0] $certificate
    $historical = Read-OdfCreationSignedOutput $Context $slots['HISTORICAL'] $Context.binding.fixtures[1] $certificate
    foreach ($record in @($Context.binding.structureOracle,$Context.binding.lxmlInit,$Context.binding.lxmlExtension) +
        @($Context.binding.schemas)) { Assert-FileRecord $record }
    $lxmlRoot = Split-Path -Parent (Split-Path -Parent $Context.binding.lxmlInit.path)
    $structure = Invoke-OdfCreationTool $Context.binding.python @('-I','-B',$Context.binding.structureOracle.path,
        '--lxml-package',$lxmlRoot,'--fixture',$Context.binding.fixtures[0].path,'--signed',$standard.record.path)
    $schema = $structure.stdout | ConvertFrom-Json -AsHashtable
    Require (!$structure.stderr.Length -and $schema.schema -ceq 'private-odf-1.4-structural-oracle-v1' -and
        $schema.passed -and $schema.signedPackageChecked -and !$schema.cryptographyChecked -and
        $schema.signatureXmlSha256 -ceq $standard.signatureXmlSha256 -and
        $schema.fixtureSha256 -ceq $Context.binding.fixtures[0].sha256) 'Independent ODF 1.4 schema and ZIP structure verification failed.'
    $schemaRoles = @('schema','manifest-schema','dsig-schema')
    for ($i = 0; $i -lt $schemaRoles.Count; $i++) {
        Require ($schema.schemaHashes[$schemaRoles[$i]] -ceq $Context.binding.schemas[$i].sha256) 'ODF official schema provenance differs.'
    }
    @($standard.record,$historical.record,$certificate,$siblingPin)
}
