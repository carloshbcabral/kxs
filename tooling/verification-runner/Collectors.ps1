function Write-CollectionJson([string]$Path,$Value) {
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Path))
    [IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 40)+"`n",[Text.UTF8Encoding]::new($false))
}
function Write-CollectionProperties([string]$Path,$Values) {
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Path))
    $keys=[string[]]@($Values.Keys);[Array]::Sort($keys,[StringComparer]::Ordinal)
    $lines=@(foreach($key in $keys){$value=[string]$Values[$key];Require ($key -notmatch '[=\r\n]' -and $value -ne '' -and $value -notmatch '[\r\n]') 'Invalid receipt field.';$key+'='+$value})
    [IO.File]::WriteAllLines($Path,$lines,[Text.UTF8Encoding]::new($false))
}
function Invoke-CollectionJava([string[]]$Arguments,[string]$Directory) {
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Directory))
    $argfile=Write-JdkArgumentFile $Arguments ($Directory+'.args')
    $native=Invoke-OwnedJava -Arguments @('@'+$argfile.path) -Directory $Directory
    Require ($native.exited -eq $true -and !$native.timedOut -and $native.warnings.Count -eq 0) 'Actual owned native process failed deadline/warning/exit observation.'
    $native
}
function Get-CollectorTransformAdapterPath($RunnerInputs, [string]$RunnerRoot) {
    Assert-FileRecord $RunnerInputs.runnerRecipe
    $name = 'TransformPublicContract.ps1'
    $pins = @((Json $RunnerInputs.runnerRecipe.path).files | Where-Object path -CEQ $name)
    Require ($pins.Count -eq 1) 'Public transform adapter recipe pin is missing or duplicated.'
    $path = Join-Path $RunnerRoot $name
    Assert-FileRecord ([pscustomobject]@{path = $path; bytes = $pins[0].bytes; sha256 = $pins[0].sha256})
    return $path
}

function Get-TransformPublicCollectionInputs($Spec, [string]$RepositoryRoot) {
    $contract = Read-TransformPublicContract $Spec $RepositoryRoot
    $root = Get-TransformPublicFixtureRoot $contract $RepositoryRoot
    $ancestor = (Get-Item -LiteralPath $root -Force).Parent
    while ($null -ne $ancestor) {
        Require (!($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Public transform fixture root has a reparse ancestor.'
        $ancestor = $ancestor.Parent
    }
    $contractFile = Get-Item -LiteralPath (Join-Path $RepositoryRoot $Spec.matrixFile.path) -Force
    $ancestor = $contractFile
    while ($null -ne $ancestor) {
        Require (!($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Public transform contract has a reparse ancestor.'
        $ancestor = if ($ancestor -is [IO.FileInfo]) { $ancestor.Directory } else { $ancestor.Parent }
    }
    $manifest = [ordered]@{
        schema = 'public-transform-collection-inputs-v1'
        root = $root
        contract = [ordered]@{path = $contractFile.FullName; bytes = $contractFile.Length; sha256 = $Spec.matrixSha256}
        fixtures = @(foreach ($fixture in $contract.fixtures) {
            [ordered]@{path = Join-Path $root $fixture.path; bytes = $fixture.bytes; sha256 = $fixture.sha256}
        })
    }
    return @{contract = $contract; manifest = $manifest}
}

function Assert-TransformPublicCollectionInputs($Spec, [string]$RepositoryRoot, [string]$CollectionRoot, $Record) {
    Require ($null -ne $Record -and
        [string]::Equals($Record.path, (Join-Path $CollectionRoot 'transform-inputs.json'), [StringComparison]::OrdinalIgnoreCase)) 'Unexpected public transform collection input manifest path.'
    Assert-FileRecord $Record
    $manifestFile = Get-Item -LiteralPath $Record.path -Force
    Require (!($manifestFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Public transform collection input manifest is a reparse point.'
    $context = Get-TransformPublicCollectionInputs $Spec $RepositoryRoot
    Require ([IO.File]::ReadAllText($manifestFile.FullName) -ceq (($context.manifest | ConvertTo-Json -Depth 40) + [char]10)) 'Public transform collection input manifest differs.'
    return @{root = $context.manifest.root; contract = $context.contract; files = @($context.manifest.contract) + @($context.manifest.fixtures); record = $Record}
}

function Read-TransformPublicCollectorReport($Spec, $Context, $Native, [string]$SocketDirectory) {
    $launcher = 'Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=' + $SocketDirectory
    Require ($Native.nativeExit -eq 0 -and $Native.stderr -cin @('', ($launcher + [char]10), ($launcher + [char]13 + [char]10))) 'Unexpected public transform native exit or diagnostic.'
    return Convert-TransformPublicCollectorOutput $Spec $Context.contract $Native.stdout
}

function Read-CollectorOpcCertificateContract($Spec, [string]$RepositoryRoot) {
    $adapter = Join-Path $RepositoryRoot 'tooling/verification-runner/OpcCertificateContract.ps1'
    . $adapter
    $contract = Read-OpcCertificateContract $Spec $RepositoryRoot
    $root = Get-OpcCertificateFixtureRoot $contract $RepositoryRoot
    return @{ contract = $contract; root = $root }
}

function Read-OpcPinnedCollectorReport($Spec, $Native, [string]$SocketDirectory) {
    $launcher = 'Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=' + $SocketDirectory
    Require ($Native.nativeExit -eq 0 -and $Native.stderr -cin @('', ($launcher + [char]10), ($launcher + [char]13 + [char]10))) 'Unexpected OPC native exit or diagnostic.'
    return Convert-OpcCollectorOutput $Spec $Native.stdout
}

function Read-CollectorOpcBranchInputs($Spec, $RunnerInputs) {
    Assert-FileRecord $RunnerInputs.runnerRecipe
    $recipe = Json $RunnerInputs.runnerRecipe.path
    $runnerRoot = Join-Path $RunnerInputs.repositoryRoot 'tooling/verification-runner'
    $paths = @(foreach ($name in 'OpcBranchContract.ps1', 'PublicProfileContract.ps1') {
        $pins = @($recipe.files | Where-Object path -CEQ $name)
        Require ($pins.Count -eq 1) 'Public OPC branch adapter dependency pin is missing or duplicated.'
        $path = Join-Path $runnerRoot $name
        Assert-FileRecord ([pscustomobject]@{path = $path; bytes = $pins[0].bytes; sha256 = $pins[0].sha256})
        $path
    })
    . $paths[0]
    $contract = Read-OpcBranchContract $Spec $RunnerInputs.repositoryRoot
    return @{ adapters = $paths; contract = $contract; fixtures = @(Read-OpcBranchFixtures $contract $RunnerInputs.repositoryRoot) }
}

function Read-CollectorSoapArtInputs($Spec, $RunnerInputs) {
    Assert-FileRecord $RunnerInputs.runnerRecipe
    $recipe = Json $RunnerInputs.runnerRecipe.path
    $runnerRoot = Join-Path $RunnerInputs.repositoryRoot 'tooling/verification-runner'
    $adapters = @(foreach ($name in 'SoapArtMatrixContract.ps1', 'PublicProfileContract.ps1') {
        $pins = @($recipe.files | Where-Object path -CEQ $name)
        Require ($pins.Count -eq 1) 'Public SOAP adapter dependency pin is missing or duplicated.'
        $path = Join-Path $runnerRoot $name
        Assert-FileRecord ([pscustomobject]@{ path = $path; bytes = $pins[0].bytes; sha256 = $pins[0].sha256 })
        $path
    })
    . $adapters[0]
    $declared = Field $RunnerInputs 'soapArtMatrixManifest'
    Require ($null -ne $declared) 'An explicit private SOAP matrix manifest record is required.'
    $origin = Read-SoapArtOriginalMatrix $declared.path
    Require ($origin.record.path -ceq $declared.path -and $origin.record.bytes -eq $declared.bytes -and
        $origin.record.sha256 -ceq $declared.sha256) 'Bound private SOAP matrix manifest differs.'
    $contract = Read-SoapArtContract $Spec $RunnerInputs.repositoryRoot $origin.matrix
    return @{
        adapters = $adapters
        manifest = $origin.record
        contract = $contract
        fixtures = @(Read-SoapArtFixtures $contract $origin.matrix $origin.assetRoot)
    }
}

function Read-CollectorProfilePilotInputs($Spec, $RunnerInputs) {
    Assert-FileRecord $RunnerInputs.runnerRecipe
    $recipe = Json $RunnerInputs.runnerRecipe.path
    $root = Join-Path $RunnerInputs.repositoryRoot 'tooling/verification-runner'
    $adapters = @(foreach ($name in 'ProfilePilotInputs.ps1','PublicProfileContract.ps1') {
        $pin = @($recipe.files | Where-Object path -CEQ $name)
        Require ($pin.Count -eq 1) 'Profile pilot adapter dependency pin is missing or duplicated.'
        $path = Join-Path $root $name
        Assert-FileRecord ([pscustomobject]@{path=$path;bytes=$pin[0].bytes;sha256=$pin[0].sha256})
        $path
    })
    . $adapters[0]
    $record = Field $RunnerInputs 'profilePilotManifest'
    Require ($null -ne $record) 'A private profile pilot input record is required.'
    $binding = Read-ProfilePilotInputs $record.path $record.sha256 $RunnerInputs.repositoryRoot
    Require ($binding.record.path -ceq $record.path -and $binding.record.bytes -eq $record.bytes) 'The bound profile manifest differs.'
    $result = Read-ProfilePilotContract $Spec $RunnerInputs.repositoryRoot $binding
    return $result + @{adapters=$adapters}
}

function Get-CollectorArguments($Spec,[string]$Destination,[string]$Report,[string]$TransformRoot,$AsicHostContext) {
    if($Spec.group -ceq 'append42'){return @($collectionInputs.multisignatureInputsRoot,(Join-Path $Destination 'observations'),$collectionInputs.pairedFixture.root)}
    if($Spec.group -ceq 'multireference88'){return @($collectionInputs.multireferenceInputsRoot,(Join-Path $Destination 'observations'),$collectionInputs.pairedFixture.root)}
    if($Spec.group -ceq 'detached192'){return @($collectionInputs.detachedInputsRoot,(Join-Path $Destination 'observations'),$collectionInputs.pairedFixture.root)}
    if($Spec.group -ceq 'enveloping92'){return @($collectionInputs.envelopingInputsRoot,(Join-Path $Destination 'observations'),$collectionInputs.pairedFixture.root)}
    if($Spec.group -cin @('ecdsa-codec165','ecdsa-engine167')){return @($Report,$collectionInputs.interopDataRoot)}
    if($Spec.group -cin @('opc13','opc33','opcSupplemental')){return @((Join-Path $Destination 'opc-work'))}
    if ($Spec.group -ceq 'opcCertificate25') {
        $certificate = Read-CollectorOpcCertificateContract $Spec $runnerInputs.repositoryRoot
        return @($certificate.root, (Join-Path $Destination 'opc-work'))
    }
    if ($Spec.group -ceq 'opcPositive4') {
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/OpcPositiveContract.ps1')
        $contract = Read-OpcPositiveContract $Spec $runnerInputs.repositoryRoot
        $fixtures = @(Read-OpcPositiveFixtures $contract $runnerInputs.repositoryRoot)
        return @((Split-Path -Parent $fixtures[0].path), (Join-Path $Destination 'opc-work'))
    }
    if ($Spec.group -ceq 'opcBranches28') {
        $inputs = Read-CollectorOpcBranchInputs $Spec $runnerInputs
        return @($inputs.fixtures.path)
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'SOAP_POLICY_ORDERED_NATIVE_ROWS') {
        return @((Read-SoapPublicPolicyInputs $Spec $runnerInputs).files)
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'SOAP_ART_ORDERED_NATIVE_ROWS') {
        $inputs = Read-CollectorSoapArtInputs $Spec $runnerInputs
        return @($inputs.fixtures.path)
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'PRIVATE_PROFILE_ORDERED_NATIVE_ROWS') {
        return @((Read-CollectorProfilePilotInputs $Spec $runnerInputs).arguments)
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'DPS_PUBLIC_ORDERED_NATIVE_ROWS') {
        $context = Read-RunnerDpsCoverageInputs $Spec $runnerInputs
        . $context.adapter.path
        return @(Get-DpsCoverageArguments $context $Destination)
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'ESOCIAL_PUBLIC_ORDERED_NATIVE_ROWS') {
        $context = Read-RunnerEsocialCoverageInputs $Spec $runnerInputs
        . $context.adapter.path
        return @(Get-EsocialCoverageArguments $context $Destination)
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'REINF_PUBLIC_ORDERED_NATIVE_ROWS') {
        $context = Read-RunnerReinfCoverageInputs $Spec $runnerInputs
        . $context.adapter.path
        return @(Get-ReinfCoverageArguments $context $Destination)
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'ODF_CREATION_ORDERED_NATIVE_ROWS') {
        $context = Read-RunnerOdfCreationCoverageInputs $Spec $runnerInputs
        . $context.adapter.path
        return @(Get-OdfCreationCoverageArguments $context $Destination)
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'ODF_READ_ORDERED_NATIVE_ROWS') {
        $context = Read-RunnerOdfReadInputs $Spec $runnerInputs
        . $context.adapter.path
        return (Get-OdfReadPlan $context $Destination).arguments
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'AS4_ODF_ORDERED_NATIVE_ROWS') {
        $as4OdfContext = Read-RunnerAs4OdfInputs $Spec $runnerInputs
        return @($as4OdfContext.group.arguments)
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'FISCAL_076_ORDERED_NATIVE_ROWS') {
        $context = Read-RunnerFiscalProfile076Inputs $Spec $runnerInputs
        . $context.adapter.path
        return Get-FiscalProfile076Arguments $Destination
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'FISCAL_STANDALONE_ORDERED_NATIVE_ROWS') {
        $context = Read-RunnerFiscalStandaloneInputs $Spec $runnerInputs
        . $context.adapter.path
        return Get-FiscalStandaloneArguments $context $Destination
    }
    if ($Spec.group -ceq 'fiscalExpanded225') {
        $fiscalContext = Read-RunnerFiscalExpandedInputs $Spec $runnerInputs
        . $fiscalContext.adapter.path
        return @(Get-FiscalExpandedArguments $fiscalContext.binding $Destination)
    }
    if ($Spec.group -ceq 'asicPublicHost13') {
        Require ($null -ne $AsicHostContext) 'Missing pinned ASiC host inputs.'
        $scratch = Join-Path $Destination 'asic-work'
        Require (!(Test-Path -LiteralPath $scratch)) 'ASiC host scratch must be absent outside the owned process.'
        return @($AsicHostContext.fixtureRoot, $scratch)
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'SOAP_TOKEN_ORDERED_NATIVE_ROWS') {
        return @((Read-CollectorSoapTokenInputs $Spec $runnerInputs).fixtures.path)
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'XADES_ORDERED_NATIVE_ROWS') {
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/XadesPublicContract.ps1')
        $contract = Read-XadesPublicContract $Spec $runnerInputs.repositoryRoot
        $fixtures = @(Read-XadesPublicFixtures $contract $runnerInputs.repositoryRoot)
        return @($fixtures.path)
    }
    if ((Field $Spec 'collectionProtocol') -ceq 'SAML_ORDERED_NATIVE_ROWS') {
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/SamlPublicContract.ps1')
        $contract = Read-SamlPublicContract $Spec $runnerInputs.repositoryRoot
        $fixtures = @(Read-SamlPublicFixtures $contract $runnerInputs.repositoryRoot)
        return @($fixtures.path)
    }
    if ($Spec.group -ceq 'publicManifest24') {
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/ManifestPublicContract.ps1')
        $contract = Read-ManifestPublicContract $Spec $runnerInputs.repositoryRoot
        $fixtures = @(Read-ManifestPublicFixtures $contract $runnerInputs.repositoryRoot)
        return @((Split-Path -Parent $fixtures[0].path), (Join-Path $Destination 'manifest-work'))
    }
    if ($Spec.group -ceq 'publicTransforms18') {
        Require ($Spec.argumentMode -ceq 'HASH_PINNED_TRANSFORM_FIXTURE_ROOT' -and
            [IO.Path]::IsPathFullyQualified($TransformRoot)) 'Missing admitted public transform fixture root.'
        return @($TransformRoot)
    }
    if($Spec.group -ceq 'public-gap12'){return @($collectionInputs.gapFixture.xml.path,$collectionInputs.gapFixture.publicKey.path)}
    if($Spec.group -clike 'creation-preservation-*') {
        $fixture=@($collectionInputs.creation.preservationFixtures|Where-Object id -CEQ $Spec.fixture)
        Require ($fixture.Count -eq 1) 'Missing or ambiguous preservation fixture.'
        return @($fixture[0].path,(Join-Path $Destination 'observation.tsv'))
    }
    if($Spec.group -ceq 'creation-boundary25'){return @($collectionInputs.creation.boundaryFixture.path)}
    if($Spec.group -ceq 'creation-key-preflight3'){return @((Join-Path $Destination 'observation.tsv'))}
    if($Spec.group -ceq 'creation-cumulative4'){
        $observations=Join-Path $Destination 'observations';[void][IO.Directory]::CreateDirectory($observations);return @($observations)
    }
    switch(Field $Spec 'argumentMode') {
        FIXTURE_INPUTS_ROOT {return @($collectionInputs.legacyInputsRoot)}
        SECURITY_SUPPLEMENT_INPUTS_ROOT {return @((Join-Path $collectionInputs.legacyInputsRoot 'security-boundaries'))}
        FOCUSED_PREFLIGHT_INPUTS_ROOT {return @((Join-Path $collectionInputs.legacyInputsRoot 'focused-preflight'))}
        CONSUMER_PROJECT_ROOT {return @($collectionInputs.legacyProjectRoot)}
        FIXTURE_INPUTS_ROOT_AND_INDEPENDENT_SUPPLEMENT_ROOT {return @($collectionInputs.legacyInputsRoot,(Join-Path $collectionInputs.legacyInputsRoot 'supplement'))}
        EMPTY {return @()}
        $null {return @($Spec.arguments)}
        default {throw 'Unknown collector argument mode.'}
    }
}
function Write-CreationWireIndex($Spec,$Native,[string]$Directory,[string]$Report) {
    $wire=if($Spec.group -ceq 'creation-cumulative4'){Join-Path $Directory 'observations'}elseif($Spec.group -ceq 'creation-boundary25'){Join-Path $Directory 'java/stdout.log'}else{Join-Path $Directory 'observation.tsv'}
    $wireFiles=if(Test-Path -LiteralPath $wire -PathType Container){@(Get-ChildItem -LiteralPath $wire -Recurse -File|ForEach-Object {@{path=$_.FullName;sha256=(Hash $_.FullName)}})}else{@(@{path=$wire;sha256=(Hash $wire)})}
    $record=@{schema='dev9-creation-validated-wire-index-v1';completed=$true;allPassed=$true;matrix=$Spec.matrix;identifiedCases=@($Spec.populations[0].ids|ForEach-Object {@{id=$_;status='PASS'}});wirePath=$wire;wireFiles=$wireFiles;process=@{path=(Join-Path $Directory 'java/result.json');sha256=(Hash (Join-Path $Directory 'java/result.json'))};nestedMutationAssertions=if($Spec.group -clike 'creation-preservation-*'){144}else{0};status='DERIVED_INDEX_REQUIRES_ACTUAL_WIRE_VALIDATION'}
    # The index is published only after the original typed wire validator accepts its facts.
    ValidateCreationReport $Spec ([pscustomobject]$record)
    Write-CollectionJson $Report $record
}
function Convert-OpcCollectorOutput($Spec, [string]$Stdout) {
    $caseCount = switch -CaseSensitive ($Spec.group) {
        'opc13' { 13 }
        'opc33' { 33 }
        'opcSupplemental' { 79 }
        'opcCertificate25' { 25 }
        'opcPositive4' { 4 }
        default { throw 'Unexpected OPC collector group.' }
    }
    Require ($Spec.collectionProtocol -ceq 'OPC_ORDERED_NATIVE_ROWS' -and
        $Spec.populations.Count -eq 1 -and $Spec.populations[0].label -ceq 'cases' -and
        $Spec.populations[0].ids.Count -eq $caseCount) 'Unexpected OPC collector contract.'
    $lines = $Stdout -split '\r?\n'
    Require ($lines.Count -eq ($caseCount + 1) -and $lines[-1] -ceq '') "OPC collector must emit $caseCount complete rows."
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $rows = foreach ($index in 0..($caseCount - 1)) {
        $id = $Spec.populations[0].ids[$index]
        $validId = if ($Spec.group -ceq 'opcCertificate25') {
            $id -cmatch '\Aopc-embedded-certificate-[a-z0-9]+(?:-[a-z0-9]+)*\z'
        } elseif ($Spec.group -ceq 'opcPositive4') {
            $id -ceq ('OPCP{0:D3}' -f ($index + 1))
        } elseif ($index -lt 33) {
            $id -ceq ('OPC{0:D3}' -f ($index + 1))
        } else {
            $id -cmatch '\A[a-z][a-z0-9]*(?:-[a-z0-9]+)+\z'
        }
        Require ($id -is [string] -and $validId -and $seen.Add($id) -and $lines[$index] -ceq "PASS $id") 'Unexpected or out-of-order OPC collector row.'
        [ordered]@{ id = $id; status = 'PASS' }
    }
    return [ordered]@{
        matrix = $Spec.matrix
        matrixSha256 = $Spec.matrixSha256
        completed = $true
        allPassed = $true
        cases = @($rows)
    }
}

function Read-MatchedOpcInputs(
    [string]$Primary,
    [string]$Comparative,
    [switch]$Expanded,
    [object[]]$DeterministicInputs
) {
    $names = @('unsigned.package', 'signer-public-key.der', 'second-public-key.der')
    $supplemental = $PSBoundParameters.ContainsKey('DeterministicInputs')
    if ($supplemental) {
        Require (!$Expanded -and $null -ne $DeterministicInputs -and $DeterministicInputs.Count -eq 55) 'Unexpected supplemental OPC input count.'
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($name in $DeterministicInputs) {
            Require ($name -is [string] -and
                $name -cmatch '\A[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*(?:/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)*\z' -and
                $name -notmatch '(?:\A|/)(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:[./]|\z)' -and
                $seen.Add($name)) 'Supplemental OPC input paths must be safe and unique.'
        }
        $names = $DeterministicInputs
    } elseif ($Expanded) {
        $names += @(14..33 | ForEach-Object { 'metadata/OPC{0:D3}.package' -f $_ })
        foreach ($directory in $Primary, $Comparative) {
            $metadata = Get-Item -LiteralPath (Join-Path $directory 'metadata') -Force
            Require ($metadata.PSIsContainer -and !($metadata.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
                @(Get-ChildItem -LiteralPath $metadata.FullName -Force).Count -eq 20) 'Unexpected OPC metadata fixture membership.'
        }
    }
    foreach ($name in $names) {
        $pair = foreach ($directory in $Primary, $Comparative) {
            $path = Join-Path $directory $name
            $file = Get-Item -LiteralPath $path
            Require ($file -is [IO.FileInfo] -and !($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $file.Length -gt 0) 'Missing OPC synthetic input.'
            if ($supplemental) {
                $ancestor = $file.Directory
                while ($null -ne $ancestor) {
                    Require (!($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Supplemental OPC input has a reparse ancestor.'
                    $ancestor = $ancestor.Parent
                }
            }
            @{ path = $file.FullName; bytes = $file.Length; sha256 = Hash $file.FullName }
        }
        Require ($pair[0].sha256 -ceq $pair[1].sha256 -and $pair[0].bytes -eq $pair[1].bytes) 'OPC synthetic input bytes differ between engines.'
        $pair
    }
}

function Read-MatchedOpcWorkloadInputs($Spec, [string]$Output, [string]$RepositoryRoot) {
    $primary = Join-Path $Output "processes/INTELLIJ/$($Spec.group)/opc-work"
    $comparative = Join-Path $Output "processes/JACOCO/$($Spec.group)/opc-work"
    if ($Spec.group -ceq 'opcCertificate25') {
        $certificate = Read-CollectorOpcCertificateContract $Spec $RepositoryRoot
        . (Join-Path $RepositoryRoot 'tooling/verification-runner/OpcCertificateContract.ps1')
        Read-OpcCertificateFiles $certificate.root $certificate.contract.fixtures
        Read-OpcCertificateFiles $primary $certificate.contract.generatedArchives
        Read-OpcCertificateFiles $comparative $certificate.contract.generatedArchives
    } elseif ($Spec.group -ceq 'opcPositive4') {
        . (Join-Path $RepositoryRoot 'tooling/verification-runner/OpcPositiveContract.ps1')
        $contract = Read-OpcPositiveContract $Spec $RepositoryRoot
        Read-OpcPositiveFixtures $contract $RepositoryRoot
        Read-OpcPositiveOutput $primary
        Read-OpcPositiveOutput $comparative
    } elseif ($Spec.group -ceq 'opcSupplemental') {
        Read-MatchedOpcInputs $primary $comparative -DeterministicInputs $Spec.deterministicInputs
    } else {
        Read-MatchedOpcInputs $primary $comparative -Expanded:($Spec.group -ceq 'opc33')
    }
}

function Convert-CanonicalWireDefaultsOutput($Spec, [string]$Stdout) {
    $lines = @($Stdout -split '\r?\n')
    $ids = $Spec.populations[0].ids
    Require ($lines.Count -eq ($ids.Count + 1) -and $lines[-1] -ceq '') 'Expected seven complete canonical wire rows.'
    $cases = @(for ($index = 0; $index -lt $ids.Count; $index++) {
        Require ($lines[$index] -ceq ('PASS ' + $ids[$index])) 'Unexpected or out-of-order canonical wire observation.'
        [ordered]@{id = $ids[$index]; status = 'PASS'}
    })
    return [ordered]@{
        matrix = $Spec.matrix; matrixSha256 = $Spec.matrixSha256
        completed = $true; allPassed = $true; cases = $cases
    }
}

function Convert-SoapPublicPolicyOutput($Spec, [string]$Stdout) {
    $lines = @($Stdout -split '\r?\n')
    $ids = $Spec.populations[0].ids
    Require ($lines.Count -eq ($ids.Count + 1) -and $lines[-1] -ceq '') 'Expected nine complete SOAP public policy rows.'
    $cases = @(for ($index = 0; $index -lt $ids.Count; $index++) {
        Require ($lines[$index] -ceq ('PASS ' + $ids[$index])) 'Unexpected or out-of-order SOAP public policy observation.'
        [ordered]@{id=$ids[$index]; status='PASS'}
    })
    return [ordered]@{
        matrix=$Spec.matrix; matrixSha256=$Spec.matrixSha256; completed=$true; allPassed=$true; cases=$cases
    }
}

function Invoke-FreshCollector($Spec,[string]$Engine,[string]$Output) {
    Assert-RunnerInputs
    $group=$Spec.group
    $transformContext = if ($group -ceq 'publicTransforms18') {
        Assert-TransformPublicCollectionInputs $Spec $runnerInputs.repositoryRoot $Output $transformInputs
    }
    $asicHostContext = if ($group -ceq 'asicPublicHost13') { Read-RunnerAsicPublicHostInputs $Spec $runnerInputs }
    $directory=Join-Path $Output ('processes/'+$Engine+'/'+$group)
    Require (!(Test-Path -LiteralPath $directory)) 'Preserve existing collector process.'
    [void][IO.Directory]::CreateDirectory($directory)
    $extension=if($Engine -ceq 'INTELLIJ'){'ic'}else{'exec'}
    $data=Join-Path $Output ('native/'+$Engine+'/'+$group+'.'+$extension)
    $resource=Join-Path $Output ('resources/'+$Engine+'/'+$group+'.tsv')
    $report=Join-Path $Output ('reports/'+$Engine+'/'+$group+'.json')
    $log=Join-Path $Output ('reports/'+$Engine+'/'+$group+'.log')
    foreach($path in @($data,$resource,$report,$log)){Require (!(Test-Path -LiteralPath $path)) 'Fresh native output required.';[void][IO.Directory]::CreateDirectory((Split-Path -Parent $path))}
    $cp=@(Get-CallerRuntimePools $Spec.callerRuntimeProfile|ForEach-Object path)+@($collectionInputs.productJarPath)+@($collectionInputs.runtimeJars|ForEach-Object path)
    $arguments=@('-Xmx256m','-XX:ActiveProcessorCount=1',('-javaagent:'+$collectionInputs.originAgent.path+'='+$collectionInputs.resourceManifest.path+'|'+$resource))
    if($Engine -ceq 'INTELLIJ') {
        $options=Join-Path $directory 'intellij.options'
        $expressions=@($collectionInputs.measuredClasses|ForEach-Object {'^'+[regex]::Escape($_.relativePath.Substring(0,$_.relativePath.Length-6).Replace('/','.'))+'$'})
        [IO.File]::WriteAllText($options,((@($data,'false','false','false','false')+$expressions) -join "`n")+"`n",[Text.UTF8Encoding]::new($false))
        $arguments+=('-javaagent:'+$collectionInputs.intellijAgent.path+'='+$options)
    } else {
        $includes=@($collectionInputs.measuredClasses|ForEach-Object {$_.relativePath.Substring(0,$_.relativePath.Length-6).Replace('/','.')}) -join ':'
        $arguments+=('-javaagent:'+$nativeTools.jacocoAgent.path+'=destfile='+$data+',append=false,dumponexit=true,includes='+$includes)
    }
    $common=$null
    if($Spec.PSObject.Properties['commonFixture']) {
        $common=Join-Path $directory 'common-data.tsv'
        $arguments+=@(('-Dkxs.coverage.fixture.expected='+$Spec.commonFixture.data.path),('-Dkxs.coverage.fixture.expectedSha256='+$Spec.commonFixture.data.sha256),('-Dkxs.coverage.fixture.engine='+$Engine),('-Dkxs.coverage.fixture.recipe='+$Spec.commonFixture.systemProperties.recipe),('-Dkxs.coverage.fixture.receipt='+$common))
    }
    if($group -ceq 'ecdsa-engine167'){$arguments+=('-Dkxs.ecengine.pairedFixtureRoot='+$collectionInputs.pairedFixture.root)}
    $odfReadContext = $null
    if ((Field $Spec 'collectionProtocol') -ceq 'ODF_READ_ORDERED_NATIVE_ROWS') {
        $odfReadContext = Read-RunnerOdfReadInputs $Spec $runnerInputs
        . $odfReadContext.legacyAdapter.path
        . $odfReadContext.adapter.path
        $arguments += '-Djava.io.tmpdir=' + (Get-OdfReadPlan $odfReadContext $directory).scratch
    }
    if ($group -ceq 'fiscalExpanded225') {
        $fiscalContext = Read-RunnerFiscalExpandedInputs $Spec $runnerInputs
        . $fiscalContext.adapter.path
        New-FiscalExpandedOutput $directory
    }
    $collectorArguments = if ($null -ne $transformContext) {
        Get-CollectorArguments $Spec $directory $report $transformContext.root
    } else { Get-CollectorArguments $Spec $directory $report -AsicHostContext $asicHostContext }
    $arguments+=@('-cp',($cp -join [IO.Path]::PathSeparator),$Spec.entrypoint)+@($collectorArguments)
    Write-Output ("Collector $Engine / $group; fresh owned process and $($runnerInputs.measuredClasses.Count) verified runtime resources; caller profile $($Spec.callerRuntimeProfile).")
    $javaDirectory=Join-Path $directory 'java'
    $fiscalStandaloneContext = $null
    $fiscalProfile076Context = $null
    $native=if ((Field $Spec 'collectionProtocol') -ceq 'FISCAL_076_ORDERED_NATIVE_ROWS') {
        $fiscalProfile076Context = Read-RunnerFiscalProfile076Inputs $Spec $runnerInputs
        . $fiscalProfile076Context.adapter.path
        . $fiscalProfile076Context.fixtureHelper.path
        Invoke-FiscalProfile076Child $fiscalProfile076Context $directory $arguments $javaDirectory {
            param($invocation,$owned)
            Invoke-CollectionJava $invocation $owned
        }
    } elseif ((Field $Spec 'collectionProtocol') -ceq 'FISCAL_STANDALONE_ORDERED_NATIVE_ROWS') {
        $fiscalStandaloneContext = Read-RunnerFiscalStandaloneInputs $Spec $runnerInputs
        . $fiscalStandaloneContext.adapter.path
        . $fiscalStandaloneContext.fixtureHelper.path
        Invoke-FiscalStandaloneChild $fiscalStandaloneContext $directory $arguments $javaDirectory {
            param($fixture,$invocation,$owned,$run)
            Invoke-OwnedPkcs12Fixture $fixture $invocation $owned $run
        } {
            param($invocation,$owned)
            Invoke-CollectionJava $invocation $owned
        }
    } elseif ($null -ne $odfReadContext) {
        Invoke-OdfReadChild $odfReadContext $directory $arguments $javaDirectory {
            param($invocation,$owned)
            Invoke-CollectionJava $invocation $owned
        }
    } elseif ($group -cin @('dpsPublic32','dpsPublic64')) {
        $dpsContext=Read-RunnerDpsCoverageInputs $Spec $runnerInputs
        . $dpsContext.adapter.path
        Invoke-DpsCoverageChild $dpsContext $directory $arguments $javaDirectory {
            param($invocation,$owned)
            Invoke-CollectionJava $invocation $owned
        }
    } elseif ($group -ceq 'esocialPublic27') {
        $esocialContext=Read-RunnerEsocialCoverageInputs $Spec $runnerInputs
        . $esocialContext.adapter.path
        Invoke-EsocialCoverageChild $esocialContext $directory $arguments $javaDirectory {
            param($invocation,$owned)
            Invoke-CollectionJava $invocation $owned
        }
    } elseif ($group -ceq 'reinfPublic20') {
        $reinfContext=Read-RunnerReinfCoverageInputs $Spec $runnerInputs
        . $reinfContext.adapter.path
        Invoke-ReinfCoverageChild $reinfContext $directory $arguments $javaDirectory {
            param($invocation,$owned)
            Invoke-CollectionJava $invocation $owned
        }
    } elseif ($group -ceq 'odfCreationPublic8') {
        $odfCreationContext=Read-RunnerOdfCreationCoverageInputs $Spec $runnerInputs
        . $odfCreationContext.adapter.path
        Invoke-OdfCreationCoverageChild $odfCreationContext $directory $arguments $javaDirectory {
            param($invocation,$owned)
            Invoke-CollectionJava $invocation $owned
        }
    } else { Invoke-CollectionJava $arguments $javaDirectory }
    Require ($native.nativeExit -eq $Spec.expectedNativeExit) 'Unexpected actual collector native exit.'
    [IO.File]::WriteAllText($log,'nativeExit='+$native.nativeExit+"`n"+$native.stdout+"`n"+$native.stderr,[Text.UTF8Encoding]::new($false))
    if($group -ceq 'append42'){Write-AppendWireIndex $Spec $native $directory $report}
    elseif($group -ceq 'multireference88'){Write-MultiReferenceWireIndex $Spec $native $directory $report}
    elseif($group -ceq 'detached192'){Write-DetachedWireIndex $Spec $native $directory $report}
    elseif($group -ceq 'enveloping92'){Write-EnvelopingWireIndex $Spec $native $directory $report}
    elseif($group -cin @('opc13','opc33','opcSupplemental')){Write-CollectionJson $report (Convert-OpcCollectorOutput $Spec $native.stdout)}
    elseif ($group -cin @('opcCertificate25', 'opcPositive4')) {
        Write-CollectionJson $report (Read-OpcPinnedCollectorReport $Spec $native $runnerInputs.socketDirectory)
    }
    elseif ((Field $Spec 'collectionProtocol') -ceq 'SOAP_POLICY_ORDERED_NATIVE_ROWS') {
        $null = Read-SoapPublicPolicyInputs $Spec $runnerInputs
        Write-CollectionJson $report (Convert-SoapPublicPolicyOutput $Spec $native.stdout)
    }
    elseif ((Field $Spec 'collectionProtocol') -ceq 'CANONICAL_WIRE_ORDERED_NATIVE_ROWS') {
        Write-CollectionJson $report (Convert-CanonicalWireDefaultsOutput $Spec $native.stdout)
    }
    elseif ($group -ceq 'opcBranches28') {
        $inputs = Read-CollectorOpcBranchInputs $Spec $runnerInputs
        . $inputs.adapters[0]
        Write-CollectionJson $report (Read-OpcBranchReport $Spec $inputs.contract $native $runnerInputs.socketDirectory)
    }
    elseif ((Field $Spec 'collectionProtocol') -ceq 'SOAP_ART_ORDERED_NATIVE_ROWS') {
        $inputs = Read-CollectorSoapArtInputs $Spec $runnerInputs
        . $inputs.adapters[0]
        Write-CollectionJson $report (Read-SoapArtReport $Spec $inputs.contract $native $runnerInputs.socketDirectory)
    }
    elseif ((Field $Spec 'collectionProtocol') -ceq 'PRIVATE_PROFILE_ORDERED_NATIVE_ROWS') {
        $inputs = Read-CollectorProfilePilotInputs $Spec $runnerInputs
        . $inputs.adapters[1]
        Write-CollectionJson $report (Read-PublicProfileReport $Spec $inputs.contract $native $runnerInputs.socketDirectory $Spec.group)
    }
    elseif ((Field $Spec 'collectionProtocol') -ceq 'SOAP_TOKEN_ORDERED_NATIVE_ROWS') {
        $inputs = Read-CollectorSoapTokenInputs $Spec $runnerInputs
        . $inputs.adapters[1]
        Write-CollectionJson $report (Read-PublicProfileReport $Spec $inputs.contract $native $runnerInputs.socketDirectory $Spec.group)
    }
    elseif ((Field $Spec 'collectionProtocol') -ceq 'XADES_ORDERED_NATIVE_ROWS') {
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/XadesPublicContract.ps1')
        $contract = Read-XadesPublicContract $Spec $runnerInputs.repositoryRoot
        $null = Read-XadesPublicFixtures $contract $runnerInputs.repositoryRoot
        Write-CollectionJson $report (Read-XadesPublicReport $Spec $contract $native $runnerInputs.socketDirectory)
    }
    elseif ((Field $Spec 'collectionProtocol') -ceq 'SAML_ORDERED_NATIVE_ROWS') {
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/SamlPublicContract.ps1')
        $contract = Read-SamlPublicContract $Spec $runnerInputs.repositoryRoot
        $null = Read-SamlPublicFixtures $contract $runnerInputs.repositoryRoot
        Write-CollectionJson $report (Read-SamlPublicReport $Spec $contract $native $runnerInputs.socketDirectory)
    }
    elseif ($group -ceq 'signatureLimitConstructors12') {
        $definition = Read-SignatureLimitConstructorContract $runnerInputs.repositoryRoot
        Write-CollectionJson $report (Read-SignatureLimitConstructorReport $Spec $definition $native)
    }
    elseif ($group -cin @('dpsPublic32','dpsPublic64')) {
        $null = @(Read-DpsCoverageOutputs $dpsContext $directory)
        Write-CollectionJson $report (Read-DpsCoverageReport $Spec $dpsContext $native $runnerInputs.socketDirectory)
    }
    elseif ($group -ceq 'esocialPublic27') {
        $null = @(Read-EsocialCoverageOutputs $esocialContext $directory)
        Write-CollectionJson $report (Read-EsocialCoverageReport $Spec $esocialContext $native $runnerInputs.socketDirectory)
    }
    elseif ($group -ceq 'reinfPublic20') {
        $null = @(Read-ReinfCoverageOutputs $reinfContext $directory)
        Write-CollectionJson $report (Read-ReinfCoverageReport $Spec $reinfContext $native $runnerInputs.socketDirectory)
    }
    elseif ($group -ceq 'odfCreationPublic8') {
        $null = @(Read-OdfCreationCoverageOutputs $odfCreationContext $directory)
        Write-CollectionJson $report (Read-OdfCreationCoverageReport $Spec $odfCreationContext $native $runnerInputs.socketDirectory)
    }
    elseif ($null -ne $fiscalProfile076Context) {
        $null = @(Read-FiscalProfile076Outputs $fiscalProfile076Context $directory)
        Write-CollectionJson $report (Read-FiscalProfile076Report $Spec $fiscalProfile076Context $native $runnerInputs.socketDirectory)
    }
    elseif ($null -ne $fiscalStandaloneContext) {
        $null = @(Read-FiscalStandaloneOutputs $fiscalStandaloneContext $directory)
        Write-CollectionJson $report (Read-FiscalStandaloneReport $Spec $fiscalStandaloneContext $native $runnerInputs.socketDirectory)
    }
    elseif ($null -ne $odfReadContext) {
        Write-CollectionJson $report (Read-OdfReadReport $Spec $odfReadContext $native $runnerInputs.socketDirectory $directory)
    }
    elseif ((Field $Spec 'collectionProtocol') -ceq 'AS4_ODF_ORDERED_NATIVE_ROWS') {
        $as4OdfContext = Read-RunnerAs4OdfInputs $Spec $runnerInputs
        . $as4OdfContext.adapter.path
        Write-CollectionJson $report (Read-As4OdfReport $Spec $as4OdfContext.group $native $runnerInputs.socketDirectory)
    }
    elseif ($group -ceq 'fiscalExpanded225') {
        $fiscalContext = Read-RunnerFiscalExpandedInputs $Spec $runnerInputs
        . $fiscalContext.adapter.path
        $null = @(Read-FiscalExpandedOutput (Join-Path $directory 'fiscal-work'))
        Write-CollectionJson $report (Read-FiscalExpandedReport $Spec $fiscalContext.binding $native $runnerInputs.socketDirectory)
    }
    elseif ($group -ceq 'asicPublicHost13') {
        Require (!(Test-Path -LiteralPath (Join-Path $directory 'asic-work'))) 'ASiC host scratch survived the owned process.'
        $asicHostContext = Read-RunnerAsicPublicHostInputs $Spec $runnerInputs
        . $asicHostContext.adapter.path
        Write-CollectionJson $report (Read-AsicPublicHostReport $Spec $asicHostContext $native $runnerInputs.socketDirectory)
    }
    elseif ($group -ceq 'publicManifest24') {
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/ManifestPublicContract.ps1')
        $contract = Read-ManifestPublicContract $Spec $runnerInputs.repositoryRoot
        $null = Read-ManifestPublicFixtures $contract $runnerInputs.repositoryRoot
        Assert-ManifestPublicOutput (Join-Path $directory 'manifest-work')
        Write-CollectionJson $report (Read-ManifestPublicReport $Spec $native $runnerInputs.socketDirectory)
    }
    elseif ($null -ne $transformContext) {
        $transformContext = Assert-TransformPublicCollectionInputs $Spec $runnerInputs.repositoryRoot $Output $transformInputs
        Write-CollectionJson $report (Read-TransformPublicCollectorReport $Spec $transformContext $native $runnerInputs.socketDirectory)
    }
    elseif($group.StartsWith('creation-',[StringComparison]::Ordinal)){Write-CreationWireIndex $Spec $native $directory $report}
    elseif($group -cin @('ecdsa-codec165','ecdsa-engine167')){Require (Test-Path -LiteralPath $report -PathType Leaf) 'Actual ECDSA collector did not write its report.'}
    else{[IO.File]::WriteAllText($report,$native.stdout,[Text.UTF8Encoding]::new($false))}
    ValidateReport $Spec (Json $report) $native.nativeExit $native.stderr
    if($group -ceq 'ecdsa-engine167'){Write-EngineCaptureIndex $Engine $report $directory}
    CheckResources $resource
    Require ((Test-Path -LiteralPath $data -PathType Leaf) -and ([IO.File]::ReadAllBytes($data)).Length -gt 0) 'Actual native data absent or empty.'
    foreach($kind in @('core','vendor')) {
        $values=@{schema='coverage-receipt-v1';engine=$Engine;nativeExit=$native.nativeExit;corpus=$Spec.matrix;identity=(Hash $runnerInputs.identities.$kind.path);data=$data;dataSha256=(Hash $data);log=$log;logSha256=(Hash $log);report=$report;reportSha256=(Hash $report);runtimeResource=$resource;runtimeResourceSha256=(Hash $resource);registrySha256=(Hash $runnerInputs.registry.path);configurationSha256=(Hash $runnerInputs.runnerRecipe.path);inputManifestSha256=(Hash $runnerInputPath);processId=$native.pid;processReceipt=(Join-Path $directory 'java/result.json');processReceiptSha256=(Hash (Join-Path $directory 'java/result.json'));stderr=(Join-Path $directory 'java/stderr.log');stderrSha256=(Hash (Join-Path $directory 'java/stderr.log'))}
        if($null -ne $common){$values.commonFixtureReceipt=$common;$values.commonFixtureSha256=(Hash $common);$values.commonFixtureContextSha256=(Hash ($common+'.properties'))}
        if ($null -ne $transformContext) { $values.transformInputsSha256 = $transformContext.record.sha256 }
        Write-CollectionProperties (Join-Path $Output ('receipts/'+$Engine+'/'+$kind+'-'+$group+'.properties')) $values
    }
    Assert-RunnerInputs
}
