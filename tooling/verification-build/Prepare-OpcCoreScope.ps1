#requires -Version 7.6
param(
    [Parameter(Mandatory)][ValidatePattern('^attempt-[0-9]{3}$')][string]$Attempt,
    [switch]$Expanded,
    [switch]$Supplemental,
    [switch]$PublicTransforms,
    [switch]$PublicCertificate,
    [switch]$PublicManifest,
    [switch]$PublicOpcPositive,
    [switch]$PublicXades,
    [switch]$PublicSaml,
    [switch]$PublicOpcBranches,
    [switch]$PublicSoapArtMatrix,
    [switch]$PublicProfilePilots,
    [switch]$InternalSignatureLimits,
    [switch]$PublicSoapTokenSelection,
    [switch]$PublicAsicHost,
    [switch]$CanonicalWireDefaults,
    [switch]$SoapPublicPolicy,
    [string]$FiscalProfile076Binding,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedFiscalProfile076BindingSha256,
    [string]$DpsPublicBinding,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedDpsPublicBindingSha256,
    [string]$EsocialPublicBinding,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedEsocialPublicBindingSha256,
    [string]$ReinfPublicBinding,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedReinfPublicBindingSha256,
    [string]$OdfCreationBinding,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedOdfCreationBindingSha256,
    [string]$OdfReadBinding,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedOdfReadBindingSha256,
    [string]$As4OdfBinding,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedAs4OdfBindingSha256,
    [string]$As4OrdinaryBinding,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedAs4OrdinaryBindingSha256,
    [string]$FiscalExpandedBinding,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedFiscalExpandedBindingSha256,
    [string]$FiscalStandaloneBinding,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedFiscalStandaloneBindingSha256,
    [ValidateSet('OpcCore', 'OpcTransforms', 'OpcManifests', 'OpcManifestsXades', 'OpcManifestsXadesSaml', 'OpcManifestsXadesSamlSoapPinned', 'OpcManifestsXadesSamlSoapPinnedOdf', 'OpcManifestsXadesSamlSoapPinnedOdfAsic', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4Nfcom', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDps', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation', IgnoreCase = $false)][string]$ProductShape = 'OpcCore'
)

. "$PSScriptRoot/Common.ps1"

$repo = $script:VerificationProject
$relativeTarget = "build/core-verification/$Attempt/scope"
$destination = Join-Path $repo $relativeTarget
if (Test-Path -LiteralPath $destination) { throw 'Preserve the previous coverage scope.' }

$registryPath = 'verification/test-inputs/registry.json'
$sourcePath = 'verification/test-inputs/source-manifest.json'
$curationPath = 'verification/test-inputs/curation-manifest.json'
if ($Expanded -and $Supplemental) { throw 'Select exactly one OPC successor scope.' }
$reinfShape = 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf'
$odfCreationShape = 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation'
$fiscalProductShapes = @('OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4Nfcom', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDps', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial', $reinfShape, $odfCreationShape)
$asicProductShapes = @('OpcManifestsXadesSamlSoapPinnedOdfAsic') + $fiscalProductShapes
$pinnedSoapShapes = @('OpcManifestsXadesSamlSoapPinned', 'OpcManifestsXadesSamlSoapPinnedOdf') + $asicProductShapes
$samlShapes = @('OpcManifestsXadesSaml') + $pinnedSoapShapes
$manifestShapes = @('OpcManifests', 'OpcManifestsXades') + $samlShapes
if ($PublicTransforms -and (!$Supplemental -or $ProductShape -cnotin (@('OpcTransforms') + $manifestShapes))) {
    throw 'Public transforms require a compatible supplemental OPC product shape.'
}
if ($PublicCertificate -and !$PublicTransforms) {
    throw 'Public certificate cases require the cumulative transform workload.'
}
if ($PublicManifest.IsPresent -ne ($ProductShape -cin $manifestShapes) -or
    ($PublicManifest -and !$PublicCertificate)) {
    throw 'The Manifest workload and product shape require cumulative OPC certificates.'
}
if ($PublicOpcPositive -and (!$PublicManifest -or $ProductShape -cnotin (@('OpcManifestsXades') + $samlShapes))) {
    throw 'The OPC interoperability cases require the integrated core and Manifest workload.'
}
if ($PublicXades.IsPresent -ne ($ProductShape -cin $samlShapes) -or
    ($PublicXades -and !$PublicOpcPositive)) {
    throw 'The current core requires the explicit XAdES and OPC interoperability workloads.'
}
if ($PublicSaml -and !$PublicXades) { throw 'The SAML workload requires the complete current XAdES scope.' }
if ($PublicOpcBranches -and !$PublicSaml) { throw 'The OPC branch workload requires the cumulative public SAML scope.' }
if ($PublicSoapArtMatrix -and (!$PublicOpcBranches -or $ProductShape -cnotin $pinnedSoapShapes)) {
    throw 'The public SOAP ART matrix requires the cumulative OPC branch scope and pinned SOAP product shape.'
}
if ($PublicProfilePilots -and !$PublicSoapArtMatrix) {
    throw 'The public profile pilots require the cumulative SOAP ART matrix.'
}
if ($InternalSignatureLimits -and !$PublicProfilePilots) {
    throw 'The internal signature constructor workload requires the cumulative profile pilots.'
}
if ($PublicSoapTokenSelection -and !$InternalSignatureLimits) {
    throw 'The public SOAP token selection workload requires the cumulative constructor workload.'
}
if ($PublicAsicHost -and (!$InternalSignatureLimits -or $ProductShape -cnotin $asicProductShapes)) {
    throw 'The ASiC public host workload requires the cumulative constructor cases and integrated ASiC product shape.'
}
$fiscalExpanded = [bool]$FiscalExpandedBinding
if ($fiscalExpanded -ne [bool]$ExpectedFiscalExpandedBindingSha256 -or
    ($fiscalExpanded -and (!$PublicSoapTokenSelection -or !$PublicAsicHost -or
        $ProductShape -cnotin $fiscalProductShapes))) {
    throw 'Fiscal collector requires the explicit private binding and the combined, cumulative scope.'
}
$as4Odf = [bool]$As4OdfBinding
if ($as4Odf -ne [bool]$ExpectedAs4OdfBindingSha256 -or ($as4Odf -and !$fiscalExpanded)) {
    throw 'AS4/ODF admission requires the cumulative fiscal scope with the explicit private binding.'
}
$as4Ordinary = [bool]$As4OrdinaryBinding
if ($as4Ordinary -ne [bool]$ExpectedAs4OrdinaryBindingSha256 -or
    ($as4Ordinary -and (!$fiscalExpanded -or $as4Odf -or $ProductShape -cne $odfCreationShape))) {
    throw 'AS4-only admission requires the exact cumulative 323 scope and an exclusive AS4 binding.'
}
$as4Pools = $as4Odf -or $as4Ordinary
$dpsPublic = [bool]$DpsPublicBinding
if ($dpsPublic -ne [bool]$ExpectedDpsPublicBindingSha256 -or
    ($dpsPublic -and (!$fiscalExpanded -or $ProductShape -cnotin @('OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDps','OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial',$reinfShape,$odfCreationShape)))) {
    throw 'DPS public coverage requires the full fiscal scope and exact DPS package.'
}
$esocialPublic = [bool]$EsocialPublicBinding
if ($esocialPublic -ne [bool]$ExpectedEsocialPublicBindingSha256 -or
    ($esocialPublic -and (!$fiscalExpanded -or $ProductShape -cnotin @('OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial',$reinfShape,$odfCreationShape)))) {
    throw 'eSocial public coverage requires the full fiscal scope and exact eSocial package.'
}
$reinfPublic = [bool]$ReinfPublicBinding
if ($reinfPublic -ne [bool]$ExpectedReinfPublicBindingSha256 -or
    ($reinfPublic -and (!$fiscalExpanded -or $ProductShape -cnotin @($reinfShape,$odfCreationShape)))) {
    throw 'Reinf R-1000 public coverage requires the full fiscal scope and exact Reinf R-1000 package.'
}
$odfCreation = $ProductShape -ceq $odfCreationShape
if ($odfCreation -ne [bool]$OdfCreationBinding -or $odfCreation -ne [bool]$ExpectedOdfCreationBindingSha256 -or
    ($odfCreation -and (!$dpsPublic -or !$esocialPublic -or !$reinfPublic -or $as4Odf))) {
    throw 'ODF creation requires the exact cumulative profile bindings and the ODF binding.'
}
if ($SoapPublicPolicy -and (!$PublicSoapArtMatrix -or !$odfCreation)) {
    throw 'SOAP public policy requires the exact 323-source product and the SOAP ART fixture catalog.'
}
$scopeDefinition = if ($Supplemental) {
    @{ contract = 'verification/src/opcsupplemental/contract.json'; group = 'opcSupplemental'; entrypoint = 'OpcSupplementalPackageProbe'; cases = 79 }
} elseif ($Expanded) {
    @{ contract = 'verification/src/opc/expanded-contract.json'; group = 'opc33'; entrypoint = 'OpcExpandedPackageProbe'; cases = 33 }
} else {
    @{ contract = 'verification/src/opc/contract.json'; group = 'opc13'; entrypoint = 'OpcPackageProbe'; cases = 13 }
}
$contractPath = $scopeDefinition.contract
$registry = Get-Content -LiteralPath (Join-Path $repo $registryPath) -Raw | ConvertFrom-Json -AsHashtable
$sources = Get-Content -LiteralPath (Join-Path $repo $sourcePath) -Raw | ConvertFrom-Json -AsHashtable
$curation = Get-Content -LiteralPath (Join-Path $repo $curationPath) -Raw | ConvertFrom-Json -AsHashtable
$contract = Get-Content -LiteralPath (Join-Path $repo $contractPath) -Raw | ConvertFrom-Json -AsHashtable
$legacyPaths = @($registryPath, $sourcePath, $curationPath)
$baseline = @($legacyPaths | ForEach-Object { Get-BuildRecord (Join-Path $repo $_) })

function RepoRecord([string]$Relative) {
    if ($Relative -cnotmatch '^[A-Za-z0-9_./-]+$' -or
        [IO.Path]::IsPathRooted($Relative) -or '..' -cin $Relative.Split('/')) {
        throw 'Unsafe curated path.'
    }
    $pin = Get-Item -LiteralPath (Join-Path $repo $Relative)
    if ($pin.PSIsContainer) { throw 'Expected a curated file.' }
    return [ordered]@{ path = $Relative; bytes = $pin.Length; sha256 = (Get-FileHash -LiteralPath $pin.FullName).Hash.ToLowerInvariant() }
}

$legacyGroupCount = $registry.groups.Count
$legacyIds = [int]($registry.groups.populations | ForEach-Object { $_.ids.Count } | Measure-Object -Sum).Sum
$legacyUniqueSources = @($sources.sources.path | Sort-Object -Unique -CaseSensitive).Count
if ($registry.schema -cne 'public-verification-registry-v1' -or $legacyGroupCount -ne 37 -or
    $legacyIds -ne 2209 -or $registry.expectedSupplementalRawFail -ne 14 -or
    $registry.expectedHostNotExecuted.Count -ne 5 -or $registry.additionalPendingOVIds.Count -ne 12 -or
    $sources.sources.Count -ne 261 -or $legacyUniqueSources -ne 257 -or
    $sources.pools.Count -ne 8 -or $curation.sources -ne $legacyUniqueSources -or
    $curation.groups -ne $legacyGroupCount -or $curation.executableCasesPerEngine -ne $legacyIds) {
    throw 'Legacy coverage baseline differs.'
}
$curatedPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($record in $curation.files) {
    $actual = RepoRecord $record.path
    if (!$curatedPaths.Add($record.path) -or $actual.sha256 -cne $record.sha256 -or
        $actual.bytes -ne $record.bytes) { throw 'Legacy curated input differs.' }
}
$public = @($sources.pools | Where-Object name -CEQ 'public')
if ($public.Count -ne 1 -or $public[0].friendRequired -ne $false -or
    @($sources.sources | Where-Object pool -CEQ 'public').Count -ne 13) {
    throw 'Public caller pool or access policy differs.'
}

$ids = @($contract.cases.id)
$expectedNumberedCases = if ($Supplemental) { 33 } else { $scopeDefinition.cases }
$expectedIds = @(1..$expectedNumberedCases | ForEach-Object { 'OPC{0:D3}' -f $_ })
if ($contract.schema -cne 'opc-core-focused-contract-v1' -or
    $contract.entrypoint -cne "kotlinxmlsigner.verification.opc.$($scopeDefinition.entrypoint)" -or
    $contract.arguments.Count -ne 1 -or $contract.arguments[0] -cne 'FRESH_OWNED_OUTPUT_DIRECTORY' -or
    ($contract.engines -join '|') -cne 'INTELLIJ|JACOCO' -or $ids.Count -ne $scopeDefinition.cases -or
    ($ids[0..($expectedNumberedCases - 1)] -join '|') -cne ($expectedIds -join '|') -or
    @($ids | Sort-Object -Unique -CaseSensitive).Count -ne $ids.Count -or
    @($contract.cases | Where-Object { $_.status -cne 'PASS' -or [string]::IsNullOrWhiteSpace($_.observation) }).Count) {
    throw 'OPC public case contract differs.'
}
if ($Supplemental) {
    if (@($ids[33..78] | Where-Object { $_ -cnotmatch '^opc-public-(archive|media|selection)-[a-z0-9-]+$' }).Count -or
        $contract.deterministicInputs.Count -ne 55 -or
        @($contract.deterministicInputs | Sort-Object -Unique -CaseSensitive).Count -ne 55) {
        throw 'OPC supplemental case or input inventory differs.'
    }
}
if ($Expanded -or $Supplemental) {
    $previousPath = if ($Supplemental) { 'verification/src/opc/expanded-contract.json' } else { 'verification/src/opc/contract.json' }
    $previous = Get-Content -LiteralPath (Join-Path $repo $previousPath) -Raw | ConvertFrom-Json -AsHashtable
    if ($previous.cases.Count -ne $(if ($Supplemental) { 33 } else { 13 })) { throw 'Unexpected preceding OPC case population.' }
    for ($index = 0; $index -lt $previous.cases.Count; $index++) {
        if (($previous.cases[$index] | ConvertTo-Json -Compress) -cne ($contract.cases[$index] | ConvertTo-Json -Compress)) {
            throw 'Expanded OPC scope changes an existing case.'
        }
    }
}
$contractPin = RepoRecord $contractPath
$opcSources = @(
    'verification/src/opc/kotlin/kotlinxmlsigner/verification/opc/OpcPackageFixtures.kt',
    'verification/src/opc/kotlin/kotlinxmlsigner/verification/opc/OpcPackageProbe.kt'
)
if ($Expanded -or $Supplemental) {
    $opcSources += 'verification/src/opcexpanded/kotlin/kotlinxmlsigner/verification/opc/OpcExpandedPackageProbe.kt'
}
if ($Supplemental) {
    $opcSources += @(
        'verification/src/opcsupplemental/kotlin/kotlinxmlsigner/verification/opc/OpcSupplementalPackageProbe.kt',
        'verification/src/opcsupplemental/kotlin/kotlinxmlsigner/verification/opc/archive/OpcPublicArchiveProbe.kt',
        'verification/src/opcsupplemental/kotlin/kotlinxmlsigner/verification/opc/media/OpcPublicMediaProbe.kt',
        'verification/src/opcsupplemental/kotlin/kotlinxmlsigner/verification/opc/selection/OpcPublicSigningSelectionProbe.kt'
    )
}
$transformCuration = @()
$transformSpec = $null
if ($PublicTransforms) {
    $transformContractPath = 'verification/src/transformpublic/contract.json'
    $transformContractPin = RepoRecord $transformContractPath
    $transformContract = Get-Content -LiteralPath (Join-Path $repo $transformContractPath) -Raw | ConvertFrom-Json -AsHashtable
    $transformIds = @(1..18 | ForEach-Object { 'TRN{0:D3}' -f $_ })
    $transformSpec = [ordered]@{
        group = 'publicTransforms18'; matrix = 'xml-signed-reference-transforms-v1'
        entrypoint = 'kotlinxmlsigner.verification.transforms.PublicTransformProbe'
        pool = 'public'; callerRuntimeProfile = 'legacy'
        argumentMode = 'HASH_PINNED_TRANSFORM_FIXTURE_ROOT'; arguments = @()
        expectedNativeExit = 0; expectedAllPassed = $true; collectionProtocol = 'PUBLIC_TRANSFORM_ORDERED_ROWS'
        matrixFile = $transformContractPin; matrixSha256 = $transformContractPin.sha256
        populations = @([ordered]@{ label = 'cases'; count = $transformIds.Count; ids = $transformIds })
    }
    & {
        function Require([bool]$Condition,[string]$Message) { if (!$Condition) { throw $Message } }
        function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
        function Json([string]$Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json }
        . (Join-Path $repo 'tooling/verification-runner/TransformPublicContract.ps1')
        $boundContract = Read-TransformPublicContract $transformSpec $repo
        $null = Get-TransformPublicFixtureRoot $boundContract $repo
    }
    $existingIds = @($registry.groups.populations | ForEach-Object ids) + $ids
    foreach ($id in $transformIds) {
        if ($id -cin $existingIds) { throw 'Public transform ID collides with an existing case.' }
    }
    $transformSourcePrefix = 'verification/src/transformpublic/kotlin/kotlinxmlsigner/verification/transforms/'
    $opcSources += @(
        'Base64Matrix.kt', 'ClassicXPathMatrix.kt', 'Filter2Matrix.kt',
        'HereFilter2Matrix.kt', 'PublicEdgeMatrix.kt', 'PublicTransformProbe.kt'
    ) | ForEach-Object { $transformSourcePrefix + $_ }
    $transformCuration = @($transformContractPin) + @(foreach ($fixture in $transformContract.fixtures) {
        $pin = RepoRecord ('verification/test-inputs/public-transforms/' + $fixture.path)
        if ($pin.bytes -ne $fixture.bytes -or $pin.sha256 -cne $fixture.sha256) { throw 'Public transform fixture changed.' }
        $pin
    })
    foreach ($pin in $transformCuration) {
        if (!$curatedPaths.Add($pin.path)) { throw 'Public transform input already belongs to the baseline.' }
    }
}
$certificateSpec = $null
$certificateCuration = @()
if ($PublicCertificate) {
    $certificatePin = RepoRecord 'verification/src/opccertificate/contract.json'
    $certificateContract = Get-Content -LiteralPath (Join-Path $repo $certificatePin.path) -Raw | ConvertFrom-Json
    $certificateIds = @($certificateContract.cases.id)
    $extraIds = @($registry.groups.populations | ForEach-Object ids) + $ids + @($transformSpec.populations[0].ids)
    if (@($certificateIds | Where-Object { $_ -cin $extraIds }).Count) {
        throw 'Public certificate case collides with an existing case.'
    }
    $certificateSpec = [ordered]@{
        group = 'opcCertificate25'; matrix = $certificateContract.matrix
        entrypoint = $certificateContract.entrypoint
        pool = 'public'; callerRuntimeProfile = 'legacy'
        argumentMode = 'HASH_PINNED_CERTIFICATE_FIXTURE_ROOT_AND_OWNED_OUTPUT_DIRECTORY'; arguments = @()
        expectedNativeExit = 0; expectedAllPassed = $true; collectionProtocol = 'OPC_ORDERED_NATIVE_ROWS'
        matrixFile = $certificatePin; matrixSha256 = $certificatePin.sha256
        populations = @([ordered]@{ label = 'cases'; count = $certificateIds.Count; ids = $certificateIds })
    }
    & {
        function Require([bool]$Condition,[string]$Message) { if (!$Condition) { throw $Message } }
        function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
        function Json([string]$Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json }
        . (Join-Path $repo 'tooling/verification-runner/OpcCertificateContract.ps1')
        $validated = Read-OpcCertificateContract ([pscustomobject]$certificateSpec) $repo
        $null = Get-OpcCertificateFixtureRoot $validated $repo
    }
    $prefix = 'verification/src/opccertificate/kotlin/kotlinxmlsigner/verification/opc/certificate'
    $opcSources += @("$prefix/CertificateArchive.kt", "$prefix/OpcPublicCertificateProbe.kt")
    $certificateCuration = @($certificatePin) + @(foreach ($fixture in $certificateContract.fixtures) {
        RepoRecord ('verification/test-inputs/public-opc-certificate/' + $fixture.path)
    })
    foreach ($pin in $certificateCuration) {
        if (!$curatedPaths.Add($pin.path)) { throw 'Public certificate input already belongs to the baseline.' }
    }
}
$manifestSpec = $null
$manifestCuration = @()
if ($PublicManifest) {
    $manifestPin = RepoRecord 'verification/src/manifestpublic/contract.json'
    $manifestContract = Get-Content -LiteralPath (Join-Path $repo $manifestPin.path) -Raw | ConvertFrom-Json
    $manifestIds = @($manifestContract.cases.id)
    $existingIds = @($registry.groups.populations | ForEach-Object ids) + $ids +
        @($transformSpec.populations[0].ids) + @($certificateSpec.populations[0].ids)
    if (@($manifestIds | Where-Object { $_ -cin $existingIds }).Count) {
        throw 'Public Manifest case collides with an existing case.'
    }
    $manifestSpec = [ordered]@{
        group = 'publicManifest24'; matrix = $manifestContract.matrix
        entrypoint = $manifestContract.entrypoint
        pool = 'public'; callerRuntimeProfile = 'legacy'
        argumentMode = 'HASH_PINNED_MANIFEST_FIXTURE_ROOT_AND_OWNED_OUTPUT_DIRECTORY'; arguments = @()
        expectedNativeExit = 0; expectedAllPassed = $true; collectionProtocol = 'MANIFEST_ORDERED_NATIVE_ROWS'
        matrixFile = $manifestPin; matrixSha256 = $manifestPin.sha256
        populations = @([ordered]@{label = 'cases'; count = $manifestIds.Count; ids = $manifestIds})
    }
    & {
        function Require([bool]$Condition,[string]$Message) { if (!$Condition) { throw $Message } }
        function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
        function Json([string]$Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json }
        . (Join-Path $repo 'tooling/verification-runner/ManifestPublicContract.ps1')
        $validated = Read-ManifestPublicContract ([pscustomobject]$manifestSpec) $repo
        $null = Read-ManifestPublicFixtures $validated $repo
    }
    $prefix = 'verification/src/manifestpublic/kotlin/kotlinxmlsigner/verification/manifest'
    $opcSources += @("$prefix/PublicManifestProbe.kt", "$prefix/ManifestCreationCases.kt", "$prefix/ManifestVerificationCases.kt")
    $manifestCuration = @($manifestPin) + @(foreach ($fixture in $manifestContract.fixtures) {
        RepoRecord ('verification/test-inputs/public-manifest/' + $fixture.path)
    })
    foreach ($pin in $manifestCuration) {
        if (!$curatedPaths.Add($pin.path)) { throw 'Public Manifest input already belongs to the baseline.' }
    }
}
$positiveSpec = $null
$positiveCuration = @()
if ($PublicOpcPositive) {
    $positivePin = RepoRecord 'verification/src/opcpositive/contract.json'
    $positiveContract = Get-Content -LiteralPath (Join-Path $repo $positivePin.path) -Raw | ConvertFrom-Json
    $positiveIds = @($positiveContract.cases.id)
    $existingIds = @($registry.groups.populations | ForEach-Object ids) + $ids +
        @($transformSpec.populations[0].ids) + @($certificateSpec.populations[0].ids) + @($manifestSpec.populations[0].ids)
    if (@($positiveIds | Where-Object { $_ -cin $existingIds }).Count) { throw 'OPC interoperability IDs overlap.' }
    $positiveSpec = [ordered]@{
        group = 'opcPositive4'; matrix = $positiveContract.matrix; entrypoint = $positiveContract.entrypoint
        pool = 'public'; callerRuntimeProfile = 'legacy'
        argumentMode = 'HASH_PINNED_OPC_POSITIVE_FIXTURES_AND_OWNED_OUTPUT_DIRECTORY'; arguments = @()
        expectedNativeExit = 0; expectedAllPassed = $true; collectionProtocol = 'OPC_ORDERED_NATIVE_ROWS'
        matrixFile = $positivePin; matrixSha256 = $positivePin.sha256
        populations = @([ordered]@{label = 'cases'; count = $positiveIds.Count; ids = $positiveIds})
    }
    & {
        function Require([bool]$Condition,[string]$Message) { if (!$Condition) { throw $Message } }
        function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
        function Json([string]$Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json }
        . (Join-Path $repo 'tooling/verification-runner/OpcPositiveContract.ps1')
        $validated = Read-OpcPositiveContract ([pscustomobject]$positiveSpec) $repo
        $null = Read-OpcPositiveFixtures $validated $repo
    }
    $opcSources += 'verification/src/opcpositive/kotlin/kotlinxmlsigner/verification/opc/positive/OpcPositiveProbe.kt'
    $positiveCuration = @($positivePin, (RepoRecord 'verification/src/opcpositive/FIXTURES.md')) +
        @(foreach ($fixture in $positiveContract.fixtures) { RepoRecord ('verification/test-inputs/public-opc-positive/' + $fixture.path) })
    foreach ($pin in $positiveCuration) {
        if (!$curatedPaths.Add($pin.path)) { throw 'OPC interoperability input already curated.' }
    }
}
$xadesSpecs = @()
$xadesCuration = @()
if ($PublicXades) {
    . (Join-Path $repo 'tooling/verification-runner/XadesPublicContract.ps1')
    function Require([bool]$Condition, [string]$Message) { if (!$Condition) { throw $Message } }
    function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
    function Json([string]$Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json }
    $groups = @('xadesSigningCertificateDigest12','xadesSigningCertificateReference8',
        'xadesTimestampValidationMaterial24','xadesTimestampDiscovery6')
    $seenIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($id in $existingIds + $positiveIds) { $null = $seenIds.Add($id) }
    $fixtureRoot = 'verification/test-inputs/public-xades'
    $sourceRoot = 'verification/src/xadespublic/kotlin/kotlinxmlsigner/qualification/xades'
    foreach ($group in $groups) {
        $pin = RepoRecord "verification/src/xadespublic/contracts/$group.json"
        $definition = Json (Join-Path $repo $pin.path)
        $idsForGroup = @($definition.cases.id)
        foreach ($id in $idsForGroup) { Require ($seenIds.Add($id)) 'Public XAdES case ID overlaps.' }
        $declaration = [ordered]@{
            group = $group; matrix = $definition.matrix; entrypoint = $definition.entrypoint
            pool = 'public'; callerRuntimeProfile = 'legacy'; arguments = @()
            argumentMode = 'HASH_PINNED_XADES_POSITIONAL_FIXTURES'; collectionProtocol = 'XADES_ORDERED_NATIVE_ROWS'
            expectedNativeExit = 0; expectedAllPassed = $true
            matrixFile = $pin; matrixSha256 = $pin.sha256
            populations = @([ordered]@{label = 'cases'; count = $idsForGroup.Count; ids = $idsForGroup})
        }
        $validated = Read-XadesPublicContract ([pscustomobject]$declaration) $repo
        $null = Read-XadesPublicFixtures $validated $repo
        Require ($curatedPaths.Add($pin.path)) 'Public XAdES contract overlaps curated inputs.'
        $xadesCuration += $pin
        foreach ($fixture in $validated.fixtures) {
            $relative = "$fixtureRoot/$($fixture.path)"
            if ($curatedPaths.Add($relative)) { $xadesCuration += (RepoRecord $relative) }
        }
        $caller = (Get-XadesPublicWorkload $group).caller
        $opcSources += "$sourceRoot/$($caller.Substring(0, $caller.Length - 2)).kt"
        $xadesSpecs += $declaration
    }
}
$samlSpec = $null
$samlCuration = @()
if ($PublicSaml) {
    . (Join-Path $repo 'tooling/verification-runner/SamlPublicContract.ps1')
    $pin = RepoRecord 'verification/src/samlpublic/contracts/samlFunctional11.json'
    $definition = Json (Join-Path $repo $pin.path)
    $idsForGroup = @($definition.cases.id)
    foreach ($id in $idsForGroup) { Require ($seenIds.Add($id)) 'Public SAML case ID overlaps.' }
    $samlSpec = [ordered]@{
        group = 'samlFunctional11'; matrix = $definition.matrix; entrypoint = $definition.entrypoint
        pool = 'public'; callerRuntimeProfile = 'legacy'; arguments = @()
        argumentMode = 'HASH_PINNED_SAML_POSITIONAL_FIXTURES'; collectionProtocol = 'SAML_ORDERED_NATIVE_ROWS'
        expectedNativeExit = 0; expectedAllPassed = $true
        matrixFile = $pin; matrixSha256 = $pin.sha256
        populations = @([ordered]@{label = 'cases'; count = $idsForGroup.Count; ids = $idsForGroup})
    }
    $validated = Read-SamlPublicContract ([pscustomobject]$samlSpec) $repo
    $null = Read-SamlPublicFixtures $validated $repo
    Require ($curatedPaths.Add($pin.path)) 'Public SAML contract overlaps curated inputs.'
    $samlCuration = @($pin)
    foreach ($fixture in $validated.fixtures) {
        $relative = "verification/test-inputs/public-saml/$($fixture.path)"
        if ($curatedPaths.Add($relative)) { $samlCuration += (RepoRecord $relative) }
    }
    $sourceRoot = 'verification/src/samlpublic/kotlin/kotlinxmlsigner/qualification/saml'
    $opcSources += @("$sourceRoot/MetadataCases.kt", "$sourceRoot/SamlSmokeCases.kt", "$sourceRoot/SamlCoverageProbe.kt")
}
$branchSpec = $null
$branchCuration = @()
if ($PublicOpcBranches) {
    . (Join-Path $repo 'tooling/verification-runner/OpcBranchContract.ps1')
    $pin = RepoRecord 'verification/src/opcbranches/contracts/opcBranches28.json'
    Require ($pin.sha256 -ceq 'f8ac1e74cf34fb837fd15b23862c6f3a09bb7273303b6f7b32beaceb70f95851') 'The reviewed OPC branch case and fixture inventory differs.'
    $definition = Json (Join-Path $repo $pin.path)
    $idsForGroup = @($definition.cases.id)
    foreach ($id in $idsForGroup) { Require ($seenIds.Add($id)) 'Public OPC branch case ID overlaps.' }
    $branchSpec = [ordered]@{
        group = 'opcBranches28'; matrix = $definition.matrix; entrypoint = $definition.entrypoint
        pool = 'public'; callerRuntimeProfile = 'legacy'; arguments = @()
        argumentMode = 'HASH_PINNED_OPC_BRANCH_POSITIONAL_FIXTURES'; collectionProtocol = 'OPC_BRANCH_ORDERED_NATIVE_ROWS'
        expectedNativeExit = 0; expectedAllPassed = $true
        matrixFile = $pin; matrixSha256 = $pin.sha256
        populations = @([ordered]@{label = 'cases'; count = $idsForGroup.Count; ids = $idsForGroup})
    }
    $validated = Read-OpcBranchContract ([pscustomobject]$branchSpec) $repo
    $null = Read-OpcBranchFixtures $validated $repo
    $branchCuration = @($pin) + @(foreach ($fixture in $validated.fixtures) {
        RepoRecord "verification/test-inputs/public-opc-branches/$($fixture.path)"
    })
    foreach ($record in $branchCuration) { Require ($curatedPaths.Add($record.path)) 'Public OPC branch input overlaps curated inputs.' }
    $caller = 'verification/src/opcbranches/kotlin/kotlinxmlsigner/qualification/opc/branches/OpcBranchCoverageProbe.kt'
    Require ((RepoRecord $caller).sha256 -ceq '29d5e701c54a80d0fc7d8cf609b802a6ca6c52922fe9b85692588e0a87f4335c') 'The qualified OPC branch caller differs.'
    $opcSources += $caller
}
$soapSpec = $null
$soapCuration = @()
if ($PublicSoapArtMatrix) {
    $pin = RepoRecord 'verification/src/soapart/contracts/soapArt65.json'
    Require ($pin.sha256 -ceq 'b0a20261fd056c67413e17caa7a71781e9353bc2ce1d6fbacbe49aeba48c7446') 'The reviewed SOAP ART matrix contract differs.'
    $definition = Json (Join-Path $repo $pin.path)
    $idsForGroup = @($definition.cases.id)
    $expectedIds = @(1..65 | ForEach-Object { 'SOAP{0:D3}' -f $_ })
    Require (($idsForGroup -join '|') -ceq ($expectedIds -join '|')) 'SOAP ART matrix case order differs.'
    foreach ($id in $idsForGroup) { Require ($seenIds.Add($id)) 'Public SOAP ART matrix case ID overlaps.' }
    $soapSpec = [ordered]@{
        group = 'soapArt65'; matrix = $definition.matrix; entrypoint = $definition.entrypoint
        pool = 'public'; callerRuntimeProfile = 'legacy'; arguments = @()
        argumentMode = 'EXACT_HASH_PINNED_PRIVATE_ART_SOAP_FILES'; collectionProtocol = 'SOAP_ART_ORDERED_NATIVE_ROWS'
        expectedNativeExit = 0; expectedAllPassed = $true
        matrixFile = $pin; matrixSha256 = $pin.sha256
        populations = @([ordered]@{label = 'cases'; count = $idsForGroup.Count; ids = $idsForGroup})
    }
    Require ($curatedPaths.Add($pin.path)) 'Public SOAP ART matrix contract overlaps curated inputs.'
    $soapCuration = @($pin)
    $sourceRoot = 'verification/src/soapart/kotlin/kotlinxmlsigner/qualification/soap/combined'
    $soapSources = [ordered]@{
        'FreshnessConsumer.kt' = 'db976768d61b207bcd169dd48920134bf1a98d28a38136638c1901da7d3a3fc3'
        'PinnedCertificateConsumer.kt' = '4ac4a8dc41a40e75c8bebd1d07720677247ee4f873dcb0ef111d098ab9cee6e4'
        'SoapArtCoverageProbe.kt' = '8ba219466e20560ffa36e739ce9343eaef1e704a4e6d77aa902bd2e45b062f44'
        'SoapCreationHeadersConsumer.kt' = '69a5af11e8733c372c5950e52ef9deac5611c62b99ad63f761b2b565f586a37d'
        'SoapHeadersConsumer.kt' = '301a6f9948eb60260cafe996e132c54a579bfc9841c9e8a7c9ebf8a889c36f39'
        'SoapHeadersFreshnessConsumer.kt' = '02bce26cced71be595439a0418179597d273a85e285bcfe818e83d50f9490331'
    }
    foreach ($name in $soapSources.Keys) {
        $caller = "$sourceRoot/$name"
        Require ((RepoRecord $caller).sha256 -ceq $soapSources[$name]) 'A qualified SOAP ART matrix caller differs.'
        $opcSources += $caller
    }
}
$profilePilotSpecs = @()
$profilePilotCuration = @()
if ($PublicProfilePilots) {
    $definitions = @(
        @{
            group = 'xpathBounded8'; entrypoint = 'kotlinxmlsigner.qualification.xpath.BoundedXPathPublicProbeKt'
            contract = 'verification/src/xpathbounded/contracts/xpathBounded8.json'; sha256 = 'dacc49fc4b73e4e5958574c15dbd28f760f44d5df6d768b70304beeca7cb2b2d'
            prefix = 'XP'; cases = 8
            callers = [ordered]@{
                'verification/src/xpathbounded/kotlin/kotlinxmlsigner/qualification/xpath/BoundedXPathPublicProbe.kt' = '2193b1098946f7c19f0b2445f91ecbcee0282f86fb6446bcb9b66330f137b701'
            }
        }
        @{
            group = 'samlLayout12'; entrypoint = 'kotlinxmlsigner.qualification.saml.layout.SamlLayoutProbeKt'
            contract = 'verification/src/samllayout/contracts/samlLayout12.json'; sha256 = '422729778f9473532a318d4b59c99b50ca265812c8e9b6e61eb24b93d53a6da6'
            prefix = 'SL'; cases = 12
            callers = [ordered]@{
                'verification/src/samllayout/kotlin/kotlinxmlsigner/qualification/saml/layout/SamlLayoutFixtures.kt' = '090863ced6cb0c83f4b27e9961737bff35f93c625657940877b0ca3cbf42fbd9'
                'verification/src/samllayout/kotlin/kotlinxmlsigner/qualification/saml/layout/SamlLayoutProbe.kt' = 'af5eb7afdf9c82769b0137413627329107d38499048f602944ab7305be15070b'
            }
        }
        @{
            group = 'xadesTimestampRepresentation10'; entrypoint = 'kotlinxmlsigner.qualification.xades.representation.TimestampRepresentationProbeKt'
            contract = 'verification/src/xadestimestamprepresentation/contracts/xadesTimestampRepresentation10.json'; sha256 = '3b31dc6f3af2b551d30503ff9083b3d8276ce047d29acd358959a7c87e33786d'
            prefix = 'XD'; cases = 10
            callers = [ordered]@{
                'verification/src/xadestimestamprepresentation/kotlin/kotlinxmlsigner/qualification/xades/representation/TimestampRepresentationProbe.kt' = 'b3f502ce771f7baab7364bba615bd22ba2b7258a9af5becd7239741cce4882ac'
                'verification/src/xadestimestamprepresentation/kotlin/kotlinxmlsigner/qualification/xades/representation/TimestampRepresentations.kt' = '925423f7c96595ff1b53ea6b23ef2e331f5bfa062ad7efe5bc78382ff555daad'
            }
        }
    )
    foreach ($pilot in $definitions) {
        $pin = RepoRecord $pilot.contract
        Require ($pin.sha256 -ceq $pilot.sha256) 'A qualified profile pilot contract differs.'
        $pilotContract = Json (Join-Path $repo $pin.path)
        $matrix = $pilot.group + '-v1'
        $idsForGroup = @($pilotContract.cases.id)
        $expectedIds = @(1..$pilot.cases | ForEach-Object { $pilot.prefix + ('{0:D3}' -f $_) })
        Require ($pilotContract.schema -ceq 'public-profile-pilot-collector-contract-v1' -and
            $pilotContract.group -ceq $pilot.group -and $pilotContract.matrix -ceq $matrix -and
            $pilotContract.entrypoint -ceq $pilot.entrypoint -and
            ($idsForGroup -join '|') -ceq ($expectedIds -join '|')) 'Profile pilot contract identity or order differs.'
        foreach ($id in $idsForGroup) { Require ($seenIds.Add($id)) 'Public profile pilot case ID overlaps.' }
        Require ($curatedPaths.Add($pin.path)) 'Public profile pilot contract overlaps curated inputs.'
        $profilePilotCuration += $pin
        $profilePilotSpecs += [ordered]@{
            group = $pilot.group; matrix = $matrix; entrypoint = $pilot.entrypoint
            pool = 'public'; callerRuntimeProfile = 'legacy'; arguments = @()
            argumentMode = 'EXACT_HASH_PINNED_PRIVATE_PROFILE_FILES'; collectionProtocol = 'PRIVATE_PROFILE_ORDERED_NATIVE_ROWS'
            expectedNativeExit = 0; expectedAllPassed = $true
            matrixFile = $pin; matrixSha256 = $pin.sha256
            populations = @([ordered]@{label = 'cases'; count = $idsForGroup.Count; ids = $idsForGroup})
        }
        foreach ($caller in $pilot.callers.Keys) {
            Require ((RepoRecord $caller).sha256 -ceq $pilot.callers[$caller]) 'A qualified profile pilot caller differs.'
            $opcSources += $caller
        }
    }
}
$constructorCuration = @()
if ($InternalSignatureLimits) {
    . (Join-Path $repo 'tooling/verification-runner/Checks.ps1')
    $definition = Read-SignatureLimitConstructorContract $repo
    $matrixPin = RepoRecord $definition.contractPath
    $sourcePin = RepoRecord $definition.sourcePath
    foreach ($id in $definition.contract.cases.id) {
        Require ($seenIds.Add($id)) 'A signature constructor case overlaps the existing workload.'
    }
    foreach ($pin in @($matrixPin, $sourcePin)) {
        Require ($curatedPaths.Add($pin.path)) 'A signature constructor input overlaps the curated baseline.'
    }
    $constructorCuration = @($matrixPin, $sourcePin)
    $constructorSpec = [ordered]@{
        group = $definition.contract.group; matrix = $definition.contract.matrix; entrypoint = $definition.contract.entrypoint
        pool = 'internal'; callerRuntimeProfile = 'legacy'; arguments = @(); argumentMode = 'EMPTY'
        collectionProtocol = 'SIGNATURE_LIMIT_CONSTRUCTOR_ORDERED_ROWS'; expectedNativeExit = 0; expectedAllPassed = $true
        matrixFile = $matrixPin; matrixSha256 = $matrixPin.sha256
        populations = @([ordered]@{ label = 'cases'; count = 12; ids = @($definition.contract.cases.id) })
    }
}
$asicCuration = @()
if ($PublicAsicHost) {
    $asicPin = RepoRecord 'verification/src/asicpublic/contract.json'
    $asicDefinition = Get-Content -LiteralPath (Join-Path $repo $asicPin.path) -Raw | ConvertFrom-Json -AsHashtable
    $asicSpec = [ordered]@{
        group = 'asicPublicHost13'; matrix = $asicDefinition.matrix; entrypoint = $asicDefinition.entrypoint
        pool = 'public'; callerRuntimeProfile = 'legacy'; arguments = @()
        argumentMode = $asicDefinition.argumentMode; collectionProtocol = $asicDefinition.collectionProtocol
        expectedNativeExit = 0; expectedAllPassed = $true
        matrixFile = $asicPin; matrixSha256 = $asicPin.sha256
        populations = @([ordered]@{ label = 'cases'; count = 13; ids = @($asicDefinition.cases.id) })
    }
    $validatedAsic = & {
        . (Join-Path $repo 'tooling/verification-audit/report/Report-Functions.ps1')
        . (Join-Path $repo 'tooling/verification-runner/AsicPublicHostContract.ps1')
        Read-AsicPublicHostContract $asicSpec $repo
    }
    foreach ($id in $validatedAsic.contract.cases.id) {
        Require ($seenIds.Add($id)) 'An ASiC public host case overlaps the existing workload.'
    }
    $asicCuration = @($asicPin) + @($validatedAsic.contract.fixtures | ForEach-Object { RepoRecord $_.path })
    foreach ($pin in $asicCuration) {
        Require ($curatedPaths.Add($pin.path)) 'An ASiC public host input overlaps the curated baseline.'
    }
}
$sourcePins = @($opcSources | ForEach-Object { RepoRecord $_ })
foreach ($pin in $sourcePins) {
    if (!$curatedPaths.Add($pin.path)) { throw 'OPC source already belongs to the baseline.' }
    $sources.sources += [ordered]@{ changes = @(); pool = 'public'; path = $pin.path; sha256 = $pin.sha256 }
}
if ($InternalSignatureLimits) {
    $sources.sources += [ordered]@{ changes = @(); pool = 'internal'; path = $sourcePin.path; sha256 = $sourcePin.sha256 }
}
if ($PublicAsicHost) {
    $asicCallerPins = @($validatedAsic.contract.callers | ForEach-Object { RepoRecord $_.path })
    foreach ($pin in $asicCallerPins) {
        Require ($curatedPaths.Add($pin.path)) 'An ASiC caller overlaps the curated baseline.'
        $sources.sources += [ordered]@{ changes = @(); pool = 'public'; path = $pin.path; sha256 = $pin.sha256 }
    }
    $asicCuration += $asicCallerPins
}
$soapTokenCuration = @()
if ($PublicSoapTokenSelection) {
    . (Join-Path $repo 'tooling/verification-runner/SoapTokenSelectionContract.ps1')
    $pin = RepoRecord 'verification/src/soaptokenselection/contracts/soapTokenSelection12.json'
    $definition = Json (Join-Path $repo $pin.path)
    $idsForGroup = @($definition.cases.id)
    $soapTokenSpec = [ordered]@{
        group = 'soapTokenSelection12'; matrix = $definition.matrix; entrypoint = $definition.entrypoint
        pool = 'public'; callerRuntimeProfile = 'legacy'; arguments = @()
        argumentMode = 'HASH_PINNED_SOAP_TOKEN_POSITIONAL_FIXTURES'; collectionProtocol = 'SOAP_TOKEN_ORDERED_NATIVE_ROWS'
        expectedNativeExit = 0; expectedAllPassed = $true
        matrixFile = $pin; matrixSha256 = $pin.sha256
        populations = @([ordered]@{ label = 'cases'; count = $idsForGroup.Count; ids = $idsForGroup })
    }
    $validated = Read-SoapTokenSelectionContract ([pscustomobject]$soapTokenSpec) $repo
    $null = Read-PublicProfileFixtures $validated $repo 'SOAP-TOKEN-SELECTION'
    foreach ($id in $idsForGroup) { Require ($seenIds.Add($id)) 'SOAP token selection case ID overlaps.' }
    $caller = RepoRecord 'verification/src/soaptokenselection/kotlin/kotlinxmlsigner/qualification/soap/SoapTokenSelectionProbe.kt'
    Require ($caller.sha256 -ceq '3c4fe5f48cca8dc2611bf43d312070fb5cf634be4e5e1c42f2333057c5929ea6') 'The reviewed SOAP token selection caller differs.'
    $soapTokenCuration = @($pin, $caller) + @(foreach ($fixture in $validated.fixtures) {
        RepoRecord "verification/test-inputs/public-soap-token-selection/$($fixture.path)"
    })
    foreach ($record in $soapTokenCuration) { Require ($curatedPaths.Add($record.path)) 'SOAP token input overlaps curated inputs.' }
    $sources.sources += [ordered]@{ changes = @(); pool = 'public'; path = $caller.path; sha256 = $caller.sha256 }
}
$fiscalCuration = @()
if ($fiscalExpanded) {
    if (![IO.Path]::IsPathFullyQualified($FiscalExpandedBinding)) { throw 'An absolute fiscal binding is required.' }
    $fiscalRecord = Get-BuildRecord $FiscalExpandedBinding
    if ($fiscalRecord.sha256 -cne $ExpectedFiscalExpandedBindingSha256) { throw 'Fiscal binding digest differs.' }
    $fiscalBinding = & {
        . (Join-Path $repo 'verification/test-inputs/validators/Report-Functions.ps1')
        . (Join-Path $repo 'tooling/verification-runner/Checks.ps1')
        . (Join-Path $repo 'tooling/verification-runner/FiscalExpandedContract.ps1')
        (Read-FiscalExpandedBinding ([pscustomobject]$fiscalRecord) $repo).binding
    }
    $fiscalSpec = [ordered]@{
        group = 'fiscalExpanded225'; matrix = 'fiscal-expanded225-v1'
        entrypoint = 'coverage.publicfiscal.ExpandedFiscalCoverageMain'; pool = 'internal'; callerRuntimeProfile = 'legacy'
        argumentMode = 'PINNED_FISCAL_INPUTS_AND_OWNED_OUTPUT_DIRECTORIES'; arguments = @()
        collectionProtocol = 'FISCAL_EXPANDED_ORDERED_NATIVE_ROWS'; expectedNativeExit = 0; expectedAllPassed = $true
        matrixSha256 = $fiscalBinding.matrix.sha256
        populations = @([ordered]@{label = 'cases'; count = 225; ids = @($fiscalBinding.rows.id)})
    }
    . (Join-Path $repo 'tooling/verification-runner/FiscalExpandedContract.ps1')
    if ($ProductShape -ceq $reinfShape -and
        $fiscalBinding.productJar.sha256 -cne '7525377f356ea6a92f9ecf923accc39a198e71a82ac80eb67e47b49e7a6d5c64') {
        throw 'R-1000 product shape requires the reissued exact 319 fiscal binding.'
    }
    if ($odfCreation -and
        $fiscalBinding.productJar.sha256 -cne 'fd3078a8b5343baf3a51cdb3bb2ac2c472d3eded42dded3b3e3697be433b5475') {
        throw 'ODF creation product shape requires the reissued exact 323 fiscal binding.'
    }
    Assert-FiscalExpandedSpec $fiscalSpec $fiscalBinding $fiscalBinding.productJar.sha256
    foreach ($id in $fiscalSpec.populations[0].ids) {
        if (!$seenIds.Add($id)) { throw 'Fiscal case identifier overlaps the inherited registry.' }
    }
    foreach ($caller in $fiscalBinding.callers) {
        $pin = RepoRecord $caller.path
        if ($pin.sha256 -cne $caller.sha256 -or !$curatedPaths.Add($pin.path) -or
            !(($caller.pool -ceq 'internal' -and $caller.path.StartsWith('verification/src/fiscalinternal/kotlin/', [StringComparison]::Ordinal)) -or
              ($caller.pool -ceq 'public' -and $caller.path.StartsWith('verification/src/fiscalpublic/kotlin/', [StringComparison]::Ordinal)))) {
            throw 'Fiscal caller source or access partition differs.'
        }
        $fiscalCuration += $pin
        $sources.sources += [ordered]@{ changes = @(); pool = $caller.pool; path = $pin.path; sha256 = $pin.sha256 }
    }
}
$as4Curation = @()
$as4Specs = @()
if ($as4Pools) {
    $bindingPath = if ($as4Ordinary) { $As4OrdinaryBinding } else { $As4OdfBinding }
    $bindingDigest = if ($as4Ordinary) { $ExpectedAs4OrdinaryBindingSha256 } else { $ExpectedAs4OdfBindingSha256 }
    if (![IO.Path]::IsPathFullyQualified($bindingPath)) { throw 'An absolute AS4 binding is required.' }
    $as4Record = Get-BuildRecord $bindingPath
    if ($as4Record.sha256 -cne $bindingDigest) { throw 'AS4 binding digest differs.' }
    . (Join-Path $repo 'tooling/verification-runner/As4OdfContract.ps1')
    $as4Context = & {
        . (Join-Path $repo 'verification/test-inputs/validators/Report-Functions.ps1')
        . (Join-Path $repo 'tooling/verification-runner/Checks.ps1')
        if ($as4Ordinary) {
            . (Join-Path $repo 'tooling/verification-runner/As4OrdinaryContract.ps1')
            Read-As4OrdinaryBinding -Record $as4Record -RepositoryRoot $repo -RequireIntegratedCaller
        } else {
            Read-As4OdfBinding ([pscustomobject]$as4Record) $repo
        }
    }
    if ($as4Ordinary -and $as4Context.productClassesSha256 -cne $fiscalBinding.productJar.sha256) {
        throw 'The AS4-only and fiscal bindings target different product classes.'
    }
    $definitions = @(if ($as4Ordinary) { $as4Context.definitions } else { Get-As4OdfGroups })
    for ($i = 0; $i -lt $definitions.Count; $i++) {
        $spec = New-As4OdfSpec $as4Context.groups[$i] $definitions[$i] $as4Record.sha256
        foreach ($id in $spec.populations[0].ids) {
            if (!$seenIds.Add($id)) { throw 'AS4 case identifier overlaps the inherited registry.' }
        }
        $as4Specs += $spec
    }
    $sources.pools += @([ordered]@{name='as4-bridge';friend=$true;sources=0},
        [ordered]@{name='as4-transport';friend=$false;sources=0})
    foreach ($caller in $as4Context.callers) {
        $pin = RepoRecord $caller.path
        if ($pin.sha256 -cne $caller.sha256 -or !$curatedPaths.Add($pin.path)) {
            throw 'AS4 caller source or access partition differs.'
        }
        $as4Curation += $pin
        $sources.sources += [ordered]@{ changes = @(); pool = $caller.pool; path = $pin.path; sha256 = $pin.sha256 }
    }
}
$dpsCuration=@()
if ($dpsPublic) {
    if (![IO.Path]::IsPathFullyQualified($DpsPublicBinding)) { throw 'An absolute DPS binding is required.' }
    $dpsRecord = Get-BuildRecord $DpsPublicBinding
    if ($dpsRecord.sha256 -cne $ExpectedDpsPublicBindingSha256) { throw 'DPS binding digest differs.' }
    $dpsContext = & {
        . (Join-Path $repo 'verification/test-inputs/validators/Report-Functions.ps1')
        . (Join-Path $repo 'tooling/verification-runner/Checks.ps1')
        . (Join-Path $repo 'tooling/verification-runner/DpsPublicCoverageContract.ps1')
        Read-DpsCoverageBinding $dpsRecord $repo $fiscalBinding.productJar.sha256
    }
    if ($as4Pools -and $as4Context.productClassesSha256 -cne $dpsContext.binding.productClassesSha256) {
        throw 'The DPS and AS4/ODF bindings must identify the same package.'
    }
    . (Join-Path $repo 'tooling/verification-runner/DpsPublicCoverageContract.ps1')
    $dpsSpec=New-DpsCoverageSpec $dpsContext
    foreach ($id in $dpsSpec.populations[0].ids) {
        if (!$seenIds.Add($id)) { throw 'DPS case identifier overlaps an inherited group.' }
    }
    foreach ($caller in $dpsContext.binding.callers) {
        $pin=RepoRecord $caller.path
        if ($pin.sha256 -cne $caller.sha256 -or !$curatedPaths.Add($pin.path)) { throw 'DPS caller source differs.' }
        $dpsCuration += $pin
        $sources.sources += [ordered]@{changes=@();path=$caller.path;pool='public';sha256=$caller.sha256}
    }
}
$esocialCuration=@()
if ($esocialPublic) {
    if (![IO.Path]::IsPathFullyQualified($EsocialPublicBinding)) { throw 'An absolute eSocial binding is required.' }
    $esocialRecord = Get-BuildRecord $EsocialPublicBinding
    if ($esocialRecord.sha256 -cne $ExpectedEsocialPublicBindingSha256) { throw 'eSocial binding digest differs.' }
    $esocialContext = & {
        . (Join-Path $repo 'verification/test-inputs/validators/Report-Functions.ps1')
        . (Join-Path $repo 'tooling/verification-runner/Checks.ps1')
        . (Join-Path $repo 'tooling/verification-runner/EsocialPublicCoverageContract.ps1')
        Read-EsocialCoverageBinding $esocialRecord $repo $fiscalBinding.productJar.sha256
    }
    if ($as4Pools -and $as4Context.productClassesSha256 -cne $esocialContext.binding.productClassesSha256) {
        throw 'The eSocial and AS4/ODF bindings must identify the same package.'
    }
    . (Join-Path $repo 'tooling/verification-runner/EsocialPublicCoverageContract.ps1')
    $esocialSpec=New-EsocialCoverageSpec $esocialContext
    foreach ($id in $esocialSpec.populations[0].ids) {
        if (!$seenIds.Add($id)) { throw 'eSocial case identifier overlaps an inherited group.' }
    }
    foreach ($caller in $esocialContext.binding.callers) {
        $pin=RepoRecord $caller.path
        if ($pin.sha256 -cne $caller.sha256 -or !$curatedPaths.Add($pin.path)) { throw 'eSocial caller source differs.' }
        $esocialCuration += $pin
        $sources.sources += [ordered]@{changes=@();path=$caller.path;pool='public';sha256=$caller.sha256}
    }
}
$reinfCuration=@()
if ($reinfPublic) {
    if (![IO.Path]::IsPathFullyQualified($ReinfPublicBinding)) { throw 'An absolute Reinf R-1000 binding is required.' }
    $reinfRecord = Get-BuildRecord $ReinfPublicBinding
    if ($reinfRecord.sha256 -cne $ExpectedReinfPublicBindingSha256) { throw 'Reinf R-1000 binding digest differs.' }
    $reinfContext = & {
        . (Join-Path $repo 'verification/test-inputs/validators/Report-Functions.ps1')
        . (Join-Path $repo 'tooling/verification-runner/Checks.ps1')
        . (Join-Path $repo 'tooling/verification-runner/ReinfPublicCoverageContract.ps1')
        Read-ReinfCoverageBinding $reinfRecord $repo $fiscalBinding.productJar.sha256
    }
    if ($as4Pools -and $as4Context.productClassesSha256 -cne $reinfContext.binding.productClassesSha256) {
        throw 'The Reinf R-1000 and AS4/ODF bindings must identify the same package.'
    }
    . (Join-Path $repo 'tooling/verification-runner/ReinfPublicCoverageContract.ps1')
    $reinfSpec=New-ReinfCoverageSpec $reinfContext
    foreach ($id in $reinfSpec.populations[0].ids) {
        if (!$seenIds.Add($id)) { throw 'Reinf R-1000 case identifier overlaps an inherited group.' }
    }
    foreach ($caller in $reinfContext.binding.callers) {
        $pin=RepoRecord $caller.path
        if ($pin.sha256 -cne $caller.sha256 -or !$curatedPaths.Add($pin.path)) { throw 'Reinf R-1000 caller source differs.' }
        $reinfCuration += $pin
        $sources.sources += [ordered]@{changes=@();path=$caller.path;pool='public';sha256=$caller.sha256}
    }
}
$odfRead = [bool]$OdfReadBinding
if ($odfRead -ne [bool]$ExpectedOdfReadBindingSha256 -or ($odfRead -and (!$odfCreation -or $as4Odf))) {
    throw 'ODF read requires the exact ODF creation scope and a digest, without the combined AS4/ODF binding.'
}
$fiscalStandalone = [bool]$FiscalStandaloneBinding
if ($fiscalStandalone -ne [bool]$ExpectedFiscalStandaloneBindingSha256 -or
    ($fiscalStandalone -and (!$odfCreation -or !$fiscalExpanded -or $as4Odf))) {
    throw 'Fiscal standalone requires the exact cumulative ODF creation scope and a digest, without the combined AS4/ODF binding.'
}
if ($CanonicalWireDefaults -and (!$fiscalStandalone -or !$as4Ordinary -or !$odfRead)) {
    throw 'Canonical wire defaults require the cumulative AS4, ODF and fiscal scope.'
}
$odfCreationCuration = @()
if ($odfCreation) {
    if (![IO.Path]::IsPathFullyQualified($OdfCreationBinding)) { throw 'An absolute ODF creation binding is required.' }
    $odfCreationRecord = Get-BuildRecord $OdfCreationBinding
    if ($odfCreationRecord.sha256 -cne $ExpectedOdfCreationBindingSha256) { throw 'ODF creation binding digest differs.' }
    $odfCreationContext = & {
        . (Join-Path $repo 'verification/test-inputs/validators/Report-Functions.ps1')
        . (Join-Path $repo 'tooling/verification-runner/Checks.ps1')
        . (Join-Path $repo 'tooling/verification-runner/OdfCreationPublicContract.ps1')
        Read-OdfCreationCoverageBinding $odfCreationRecord $repo $fiscalBinding.productJar.sha256
    }
    . (Join-Path $repo 'tooling/verification-runner/OdfCreationPublicContract.ps1')
    $odfCreationSpec = New-OdfCreationCoverageSpec $odfCreationContext
    foreach ($id in $odfCreationSpec.populations[0].ids) {
        if (!$seenIds.Add($id)) { throw 'ODF creation case identifier overlaps an inherited group.' }
    }
    foreach ($caller in $odfCreationContext.binding.callers) {
        $pin = RepoRecord $caller.path
        if ($pin.sha256 -cne $caller.sha256 -or !$curatedPaths.Add($pin.path)) { throw 'ODF creation caller source differs.' }
        $odfCreationCuration += $pin
        $sources.sources += [ordered]@{ changes = @(); path = $caller.path; pool = 'public'; sha256 = $caller.sha256 }
    }
}
$odfReadCuration = @()
$odfReadSpecs = @()
if ($odfRead) {
    if (![IO.Path]::IsPathFullyQualified($OdfReadBinding)) { throw 'An absolute ODF read binding is required.' }
    $odfReadRecord = Get-BuildRecord $OdfReadBinding
    if ($odfReadRecord.sha256 -cne $ExpectedOdfReadBindingSha256) { throw 'ODF read binding digest differs.' }
    . (Join-Path $repo 'tooling/verification-runner/As4OdfContract.ps1')
    . (Join-Path $repo 'tooling/verification-runner/OdfReadContract.ps1')
    $odfReadContext = & {
        . (Join-Path $repo 'verification/test-inputs/validators/Report-Functions.ps1')
        . (Join-Path $repo 'tooling/verification-runner/Checks.ps1')
        Read-OdfReadBinding $odfReadRecord $repo $fiscalBinding.productJar.sha256
    }
    for ($i = 0; $i -lt $odfReadContext.groups.Count; $i++) {
        $spec = New-OdfReadSpec $odfReadContext.groups[$i] $odfReadContext.definitions[$i] $odfReadRecord.sha256
        foreach ($id in $spec.populations[0].ids) {
            if (!$seenIds.Add($id)) { throw 'ODF reader case identifier overlaps an inherited group.' }
        }
        $odfReadSpecs += $spec
    }
    foreach ($caller in $odfReadContext.callers) {
        $pin = RepoRecord $caller.path
        if ($pin.sha256 -cne $caller.sha256 -or !$curatedPaths.Add($pin.path)) { throw 'ODF reader caller source differs.' }
        $odfReadCuration += $pin
        $sources.sources += [ordered]@{ changes = @(); path = $caller.path; pool = $caller.pool; sha256 = $caller.sha256 }
    }
}
$fiscalStandaloneCuration = @()
$fiscalStandaloneSpecs = @()
if ($fiscalStandalone) {
    if (![IO.Path]::IsPathFullyQualified($FiscalStandaloneBinding)) { throw 'An absolute fiscal standalone binding is required.' }
    $fiscalStandaloneRecord = Get-BuildRecord $FiscalStandaloneBinding
    if ($fiscalStandaloneRecord.sha256 -cne $ExpectedFiscalStandaloneBindingSha256) { throw 'Fiscal standalone binding digest differs.' }
    $definitions = & {
        . (Join-Path $repo 'verification/test-inputs/validators/Report-Functions.ps1')
        . (Join-Path $repo 'tooling/verification-runner/Checks.ps1')
        . (Join-Path $repo 'tooling/verification-runner/FiscalStandaloneCoverageContract.ps1')
        $context = Read-FiscalStandaloneBinding $fiscalStandaloneRecord $repo $fiscalBinding.productJar.sha256
        foreach ($cohort in $context.cohorts) {
            @{spec=(New-FiscalStandaloneSpec $cohort); callers=@(Get-FiscalStandaloneCallerSources $cohort $repo)}
        }
    }
    foreach ($definition in $definitions) {
        foreach ($id in $definition.spec.populations[0].ids) {
            if (!$seenIds.Add($id)) { throw 'Fiscal standalone case identifier overlaps an inherited group.' }
        }
        $fiscalStandaloneSpecs += $definition.spec
        foreach ($caller in $definition.callers) {
            $pin = RepoRecord $caller.path
            if ($pin.sha256 -cne $caller.sha256 -or !$curatedPaths.Add($pin.path)) { throw 'Fiscal standalone caller source differs.' }
            $fiscalStandaloneCuration += $pin
            $sources.sources += [ordered]@{changes=@();path=$caller.path;pool=$caller.pool;sha256=$caller.sha256}
        }
    }
}
$canonicalWireCuration = @()
if ($CanonicalWireDefaults) {
    . (Join-Path $repo 'tooling/verification-runner/Checks.ps1')
    $wire = Read-CanonicalWireDefaultsContract $repo
    foreach ($id in $wire.spec.populations[0].ids) {
        if (!$seenIds.Add($id)) { throw 'Canonical wire identifier overlaps an inherited group.' }
    }
    foreach ($pin in @($wire.source, $wire.spec.matrixFile)) {
        if (!$curatedPaths.Add($pin.path)) { throw 'Canonical wire input overlaps an inherited path.' }
        $canonicalWireCuration += RepoRecord $pin.path
    }
    $sources.sources += [ordered]@{changes = @(); path = $wire.source.path; pool = 'public'; sha256 = $wire.source.sha256}
}
$soapPublicPolicyCuration = @()
if ($SoapPublicPolicy) {
    . (Join-Path $repo 'tooling/verification-runner/Checks.ps1')
    $soapPolicy = Read-SoapPublicPolicyContract $repo
    foreach ($id in $soapPolicy.spec.populations[0].ids) {
        if (!$seenIds.Add($id)) { throw 'SOAP public policy case identifier overlaps an inherited group.' }
    }
    foreach ($pin in @($soapPolicy.source, $soapPolicy.spec.matrixFile)) {
        if (!$curatedPaths.Add($pin.path)) { throw 'SOAP public policy input overlaps an inherited path.' }
        $soapPublicPolicyCuration += RepoRecord $pin.path
    }
    $sources.sources += [ordered]@{changes=@(); path=$soapPolicy.source.path; pool='public'; sha256=$soapPolicy.source.sha256}
}
$fiscalProfile076 = [bool]$FiscalProfile076Binding
if ($fiscalProfile076 -ne [bool]$ExpectedFiscalProfile076BindingSha256 -or
    ($fiscalProfile076 -and (!$SoapPublicPolicy -or !$CanonicalWireDefaults -or !$fiscalStandalone -or !$PublicAsicHost -or !$PublicSoapTokenSelection))) {
    throw 'Fiscal 076 requires the exact cumulative ASiC, SOAP and fiscal scope and a binding digest.'
}
$fiscalProfile076Curation = @()
if ($fiscalProfile076) {
    if (![IO.Path]::IsPathFullyQualified($FiscalProfile076Binding)) { throw 'An absolute fiscal 076 binding is required.' }
    $fiscalProfile076Record = Get-BuildRecord $FiscalProfile076Binding
    if ($fiscalProfile076Record.sha256 -cne $ExpectedFiscalProfile076BindingSha256) { throw 'Fiscal 076 binding digest differs.' }
    $extension = & {
        . (Join-Path $repo 'verification/test-inputs/validators/Report-Functions.ps1')
        . (Join-Path $repo 'tooling/verification-runner/Checks.ps1')
        . (Join-Path $repo 'tooling/verification-runner/FiscalProfile076Contract.ps1')
        $context = Read-FiscalProfile076Binding $fiscalProfile076Record $repo $fiscalBinding.productJar.sha256
        @{spec=(New-FiscalProfile076Spec $context);callers=$context.callers}
    }
    foreach ($id in $extension.spec.populations[0].ids) {
        if (!$seenIds.Add($id)) { throw 'Fiscal 076 case identifier overlaps an inherited group.' }
    }
    foreach ($caller in $extension.callers) {
        $pin = RepoRecord $caller.path
        if ($pin.sha256 -cne $caller.sha256 -or !$curatedPaths.Add($pin.path)) { throw 'Fiscal 076 caller source differs.' }
        $fiscalProfile076Curation += $pin
        $sources.sources += [ordered]@{changes=@();path=$caller.path;pool=$caller.pool;sha256=$caller.sha256}
    }
}
foreach ($pool in $sources.pools) {
    $pool.sources = @($sources.sources | Where-Object pool -CEQ $pool.name).Count
}
$sources.sourceMemberships = $sources.sources.Count
$sources.uniqueSourcePaths = @($sources.sources.path | Sort-Object -Unique -CaseSensitive).Count

$opcGroup = [ordered]@{
    group = $scopeDefinition.group
    matrix = $contract.matrix
    entrypoint = $contract.entrypoint
    pool = 'public'
    callerRuntimeProfile = 'legacy'
    argumentMode = 'OWNED_OPC_WORK_DIRECTORY'
    arguments = @()
    expectedNativeExit = 0
    expectedAllPassed = $true
    collectionProtocol = 'OPC_ORDERED_NATIVE_ROWS'
    matrixFile = $contractPin
    matrixSha256 = $contractPin.sha256
    populations = @([ordered]@{ label = 'cases'; count = $ids.Count; ids = $ids })
}
if ($Supplemental) { $opcGroup.deterministicInputs = $contract.deterministicInputs }
$registry.groups += $opcGroup
if ($PublicTransforms) { $registry.groups += $transformSpec }
if ($PublicCertificate) { $registry.groups += $certificateSpec }
if ($PublicManifest) { $registry.groups += $manifestSpec }
if ($PublicOpcPositive) { $registry.groups += $positiveSpec }
if ($PublicXades) { $registry.groups += $xadesSpecs }
if ($PublicSaml) { $registry.groups += $samlSpec }
if ($PublicOpcBranches) { $registry.groups += $branchSpec }
if ($PublicSoapArtMatrix) { $registry.groups += $soapSpec }
if ($PublicProfilePilots) { $registry.groups += $profilePilotSpecs }
if ($InternalSignatureLimits) { $registry.groups += $constructorSpec }
if ($PublicAsicHost) { $registry.groups += $asicSpec }
if ($PublicSoapTokenSelection) { $registry.groups += $soapTokenSpec }
if ($fiscalExpanded) { $registry.groups += $fiscalSpec }
if ($as4Pools) { $registry.groups += $as4Specs }
if ($dpsPublic) { $registry.groups += $dpsSpec }
if ($esocialPublic) { $registry.groups += $esocialSpec }
if ($reinfPublic) { $registry.groups += $reinfSpec }
if ($odfCreation) { $registry.groups += $odfCreationSpec }
if ($odfRead) { $registry.groups += $odfReadSpecs }
if ($fiscalStandalone) { $registry.groups += $fiscalStandaloneSpecs }
if ($CanonicalWireDefaults) { $registry.groups += $wire.spec }
if ($SoapPublicPolicy) { $registry.groups += $soapPolicy.spec }
if ($fiscalProfile076) { $registry.groups += $extension.spec }
$registry.groupsPerEngine = $registry.groups.Count
$registry.executableIdsPerEngine = $legacyIds + $ids.Count + [int]$PublicTransforms.IsPresent * 18 +
    [int]$PublicCertificate.IsPresent * 25 + [int]$PublicManifest.IsPresent * 24 + [int]$PublicOpcPositive.IsPresent * 4 + [int]$PublicXades.IsPresent * 50 + [int]$PublicSaml.IsPresent * 11 +
    [int]$PublicOpcBranches.IsPresent * 28 + [int]$PublicSoapArtMatrix.IsPresent * 65 + [int]$PublicProfilePilots.IsPresent * 30 +
    [int]$InternalSignatureLimits.IsPresent * 12 + [int]$PublicAsicHost.IsPresent * 13 + [int]$PublicSoapTokenSelection.IsPresent * 12 + [int]$fiscalExpanded * 225 + [int]$as4Odf * 54 + [int]$as4Ordinary * 20 + $(if ($dpsPublic) { $dpsSpec.populations[0].count } else { 0 }) + [int]$esocialPublic * 27 + [int]$reinfPublic * 20 + [int]$odfCreation * 8 + [int]$odfRead * 32 + [int]$fiscalStandalone * 126 + [int]$CanonicalWireDefaults.IsPresent * 7 + [int]$SoapPublicPolicy.IsPresent * 9 + [int]$fiscalProfile076 * 11
$registry.expectedExecutablePass =
    $registry.executableIdsPerEngine - $registry.expectedSupplementalRawFail - $registry.expectedHostNotExecuted.Count

Write-BuildJson "$destination/registry.json" $registry
Write-BuildJson "$destination/source-manifest.json" $sources
$curation.files = @($curation.files | Where-Object { $_.path -cnotin @($registryPath, $sourcePath) })
$curation.files += @(
    (RepoRecord "$relativeTarget/registry.json"), (RepoRecord "$relativeTarget/source-manifest.json"),
    $contractPin
) + $sourcePins + $transformCuration + $certificateCuration + $manifestCuration + $positiveCuration + $xadesCuration + $samlCuration + $branchCuration + $soapCuration + $profilePilotCuration + $constructorCuration + $asicCuration + $soapTokenCuration + $fiscalCuration + $as4Curation + $dpsCuration + $esocialCuration + $reinfCuration + $odfCreationCuration + $odfReadCuration + $fiscalStandaloneCuration + $canonicalWireCuration + $soapPublicPolicyCuration + $fiscalProfile076Curation
$curation.sources = $sources.uniqueSourcePaths
$curation.sourceMemberships = $sources.sourceMemberships
$curation.pools = $sources.pools.Count
$curation.groups = $registry.groupsPerEngine
$curation.executableCasesPerEngine = $registry.executableIdsPerEngine
Write-BuildJson "$destination/curation-manifest.json" $curation

foreach ($pin in $baseline) {
    if ((Get-BuildRecord $pin.path).sha256 -cne $pin.sha256) { throw 'Legacy manifest changed during preparation.' }
}
$scope = @{
    schema = 'opc-core-coverage-scope-v1'; attempt = $Attempt; scope = 'OpcCore'
    baseline = $baseline
    registry = Get-BuildRecord "$destination/registry.json"
    sourceManifest = Get-BuildRecord "$destination/source-manifest.json"
    curation = Get-BuildRecord "$destination/curation-manifest.json"
    groupsPerEngine = $registry.groupsPerEngine
    casesPerEngine = $registry.executableIdsPerEngine
    expectedPassingCasesPerEngine = $registry.expectedExecutablePass
    sources = $sources.uniqueSourcePaths
    sourceMemberships = $sources.sourceMemberships
    qualified = $false
}
if ($ProductShape -cne 'OpcCore') { $scope.productShape = $ProductShape }
if ($PublicOpcPositive) { $scope.publicOpcPositive = $true }
if ($PublicXades) { $scope.publicXades = $true }
if ($PublicSaml) { $scope.publicSaml = $true }
if ($PublicOpcBranches) { $scope.publicOpcBranches = $true }
if ($PublicSoapArtMatrix) { $scope.publicSoapArtMatrix = $true }
if ($PublicProfilePilots) { $scope.publicProfilePilots = $true }
if ($InternalSignatureLimits) { $scope.internalSignatureLimits = $true }
if ($PublicAsicHost) { $scope.publicAsicHost = $true }
if ($PublicSoapTokenSelection) { $scope.publicSoapTokenSelection = $true }
if ($as4Odf) { $scope.as4OdfBinding = $as4Record }
if ($as4Ordinary) { $scope.as4OrdinaryBinding = $as4Record }
if ($dpsPublic) { $scope.dpsPublicBinding = $dpsRecord }
if ($esocialPublic) { $scope.esocialPublicBinding = $esocialRecord }
if ($reinfPublic) { $scope.reinfPublicBinding = $reinfRecord }
if ($odfCreation) { $scope.odfCreationBinding = $odfCreationRecord }
if ($odfRead) { $scope.odfReadBinding = $odfReadRecord }
if ($CanonicalWireDefaults) { $scope.canonicalWireDefaults = $true }
if ($SoapPublicPolicy) { $scope.soapPublicPolicy = $true }
if ($fiscalProfile076) { $scope.fiscalProfile076Binding = $fiscalProfile076Record }
if ($fiscalStandalone) { $scope.fiscalStandaloneBinding = $fiscalStandaloneRecord }
if ($fiscalExpanded) { $scope.fiscalExpandedBinding = $fiscalRecord }
if ($PublicManifest) {
    $scope.workload = 'OpcSupplementalWithTransformsCertificateAndManifest'
} elseif ($PublicCertificate) {
    $scope.workload = 'OpcSupplementalWithTransformsAndCertificate'
} elseif ($PublicTransforms) {
    $scope.workload = 'OpcSupplementalWithTransforms'
}
Write-BuildJson "$destination/scope.json" $scope
Get-Content -LiteralPath "$destination/scope.json"
