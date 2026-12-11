param([string]$RepositoryRoot = [IO.Path]::GetFullPath('../..',$PSScriptRoot))
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath($RepositoryRoot)
$inputRoot = Join-Path $root 'evidence-verification/test-inputs'
function Require([bool]$Condition,[string]$Code) { if (!$Condition) { throw $Code } }
function Path-InRepository([string]$Path,[string]$Prefix) {
    Require ($Path -cmatch '^[A-Za-z0-9_./-]+$' -and $Path.StartsWith($Prefix,[StringComparison]::Ordinal) -and $Path -cnotmatch '(^|/)\.\.(/|$)') 'INPUT_PATH'
    [IO.Path]::GetFullPath($Path,$root)
}
function Check-Record($Record,[string]$Prefix) {
    $path = Path-InRepository $Record.path $Prefix
    $item = Get-Item -LiteralPath $path
    Require (!$item.PSIsContainer -and $item.Length -eq $Record.bytes -and $Record.sha256 -cmatch '^[a-f0-9]{64}$') 'INPUT_RECORD'
    Require ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $Record.sha256) 'INPUT_HASH'
}
$inputs = Get-Content "$inputRoot/input-manifest.json" -Raw | ConvertFrom-Json -AsHashtable
Require ($inputs.schema -ceq 'evidence412-public-input-manifest-v1') 'INPUT_MANIFEST_SCHEMA'
foreach ($file in $inputs.files) { Check-Record $file 'evidence-verification/test-inputs/' }
$actualInputs = @(Get-ChildItem -LiteralPath $inputRoot -Recurse -File | ForEach-Object { [IO.Path]::GetRelativePath($root,$_.FullName).Replace([char]92,[char]47) } | Sort-Object)
$expectedInputs = @(@($inputs.files.path) + 'evidence-verification/test-inputs/input-manifest.json' | Sort-Object)
Require (($actualInputs -join ';') -ceq ($expectedInputs -join ';')) 'INPUT_INVENTORY'
$sources = Get-Content "$inputRoot/source-manifest.json" -Raw | ConvertFrom-Json -AsHashtable
Require ($sources.schema -ceq 'evidence-pkix-source-manifest-v1' -and $sources.count -eq 105 -and $sources.sources.Count -eq $sources.count -and $sources.license -ceq 'Apache-2.0') 'SOURCE_MANIFEST'
foreach ($source in $sources.sources) { Check-Record $source 'evidence-verification/src/main/kotlin/' }
$actualSources = @(Get-ChildItem "$root/evidence-verification/src/main/kotlin" -Recurse -File -Filter '*.kt' | ForEach-Object { [IO.Path]::GetRelativePath($root,$_.FullName).Replace([char]92,[char]47) } | Sort-Object)
Require (($actualSources -join ';') -ceq (@($sources.sources.path | Sort-Object) -join ';')) 'SOURCE_INVENTORY'
$registry = Get-Content "$inputRoot/registry.json" -Raw | ConvertFrom-Json -AsHashtable
$counts = [ordered]@{request=75;'request-native'=6;'request-integration'=27;response=95;'response-native'=8;'response-boundaries'=53;'response-algorithms'=29;'response-schema'=119;'pkix-existing-der'=28;'pkix-signed'=32;'pkix-hardening'=17;'pkix-algorithm'=30;'pkix-public-boundaries-lifecycle'=22;'pkix-representation'=8;'pkix-generic-offline'=13;'pkix-internal-contracts'=130;'ocsp-request-sha256'=34;'ocsp-response-offline'=38;'crl-direct-offline'=43;'crl-embedded-chronology'=21;'embedded-revocation-offline'=20;'timestamp-signature-key-profiles-v1'=5;'ocsp-issuer-profiles-v1'=11}
$declaredCases = ($counts.Values | Measure-Object -Sum).Sum
Require ($registry.schema -ceq 'evidence-public-registry-v2' -and $registry.status -ceq 'REUSABLE_CONTRACT_NOT_EXECUTION_RESULT' -and
    $registry.groups.Count -eq $counts.Count -and $registry.corporaPerEngine -eq $counts.Count -and
    $registry.caseCountPerEngine -eq $declaredCases -and $registry.sourceCount -eq $sources.count) 'REGISTRY'
Require ($registry.androidExecution -ceq 'NEX' -and $registry.actualArtEquivalenceClaimed -is [bool] -and !$registry.actualArtEquivalenceClaimed -and !$registry.releaseQualified) 'REGISTRY_SCOPE'
$certificatePackage = 'kotlinxmlsigner.verification.certificate.'
$pathProfiles = @{
    'pkix-existing-der' = @{format='PKIX_EXISTING_DER_JSON';task='runExistingDerPathContracts';probe='OfflinePathExistingProbe';members=0;maxBytes=0}
    'pkix-signed' = @{format='PKIX_SIGNED_JSON';task='runSignedPathContracts';probe='RunSignedPathCorpus';members=27;maxBytes=32768}
    'pkix-hardening' = @{format='PKIX_HARDENING_JSON';task='runHardeningPathContracts';probe='RunHardeningPathCorpus';members=22;maxBytes=16384}
    'pkix-algorithm' = @{format='PKIX_ALGORITHM_JSON';task='runAlgorithmPathContracts';probe='RunAlgorithmPathCorpus';members=36;maxBytes=16384}
    'pkix-public-boundaries-lifecycle' = @{format='PKIX_ORDERED_JSON';task='runPublicPathBoundaryLifecycleContracts';probe='RunPublicPathBoundaryLifecycleCorpus';members=6;maxBytes=16384}
    'pkix-representation' = @{format='PKIX_ORDERED_JSON';task='runPathRepresentationContracts';probe='RunPathRepresentationCorpus';members=6;maxBytes=16384}
    'pkix-generic-offline' = @{format='PKIX_ORDERED_JSON';task='runGenericOfflinePathContracts';probe='RunGenericOfflinePathCorpus';members=27;maxBytes=32768}
    'pkix-internal-contracts' = @{format='PKIX_ORDERED_JSON';task='runInternalEvidenceContracts';probe='qualification.evidence.RunInternalEvidenceCorpus';members=2;maxBytes=91}
}
$ocspFixtures = @(
    'ROOT.der', 'INTERMEDIATE.der', 'TIMESTAMP.der', 'ROOT_INTERMEDIATE_REQUEST.der',
    'INTERMEDIATE_TIMESTAMP_REQUEST.der', 'DEPTH_AT.der', 'DEPTH_OVER.der', 'NODES_AT.der', 'NODES_OVER.der',
    'LAYOUT_V1.der', 'SERIAL_21_OCTETS.der', 'SERIAL_ZERO.der', 'SERIAL_NEGATIVE.der',
    'OUTER_SIGNATURE_TYPE.der', 'OUTER_ALGORITHM_TYPE.der', 'SPKI_EXTRA_FIELD.der', 'SPKI_ALGORITHM_TYPE.der',
    'SPKI_EMPTY_KEY.der', 'SPKI_PADDED_KEY.der', 'TRAILING_OCTET.der'
)
$statusProfiles = @{
    'ocsp-request-sha256' = @{format='OCSP_REQUEST_JSON';task='runOcspRequestContracts';probe='RunOcspRequestContracts';idPrefix='O';fixtures=$ocspFixtures;maxBytes=16384}
    'ocsp-response-offline' = @{
        format='OCSP_RESPONSE_JSON';task='runOfflineOcspResponseContracts';probe='RunOfflineOcspResponseContracts';idPrefix='C';skippedIds=@(16,29,30)
        fixtures=@('ISSUER.der','TARGET.der','DIRECT.der','BY_KEY.der','DELEGATED.der','REVOKED.der','UNKNOWN.der','WITHOUT_NOCHECK.der','WITHOUT_OCSP_EKU.der','TRY_LATER.der','MALFORMED_REQUEST.der','INTERNAL_ERROR.der','SIGNATURE_REQUIRED.der','UNAUTHORIZED.der','WITHOUT_NEXT_UPDATE.der','WITHOUT_REVOCATION_REASON.der','FOREIGN_TARGET.der')
        maxBytes=16384
    }
    'crl-direct-offline' = @{
        format='CRL_DIRECT_JSON';task='runOfflineCrlContracts';probe='RunOfflineCrlContracts';idPrefix='CRL'
        fixtures=@('DIRECT_COMPLETE.der','ISSUER.der','LISTED.der','UNLISTED.der','FOREIGN.der','DIRECT_EMPTY.der','DIRECT_REVOKED_WITHOUT_REASON.der','OTHER_CA.der','NO_NEXT_UPDATE_LISTED.der','NO_NEXT_UPDATE_EMPTY.der','CRL_BOUNDARY_ISSUER.der','CRL_BOUNDARY_TARGET.der','UTC_TO_GENERALIZED.der','GENERALIZED_CRL_NUMBER.der','CRL_RSA_ISSUER.der','CRL_RSA_TARGET.der','CRL_RSA_RENEWED_ISSUER.der','CRL_EC_ISSUER.der','CRL_EC_TARGET.der','CRL_CERTIFICATE_HOLD.der','CRL_DELTA.der','CRL_FRESHEST.der','CRL_ONLY_USER_CERTIFICATES.der','CRL_RSA_SHA384.der','CRL_ECDSA_SHA256.der')
        maxBytes=16384
    }
    'crl-embedded-chronology' = @{
        format='CRL_EMBEDDED_JSON';task='runEmbeddedCrlChronologyContracts';probe='RunEmbeddedCrlChronologyContracts';idPrefix='ECRL'
        fixtures=@('CANONICAL_INPUT.xml','TSA.der','ISSUER.der','ROOT.der','TIMESTAMP_TOKEN.der','CRL_EMPTY.der','INTERMEDIATE_CRL_EMPTY.der','CRL_REVOKED.der')
        maxBytes=16384
    }
    'embedded-revocation-offline' = @{
        format='EMBEDDED_REVOCATION_JSON';task='runEmbeddedRevocationContracts';probe='RunEmbeddedRevocationContracts';idPrefix='ECRV'
        fixtures=@('CANONICAL_INPUT.xml','TSA.der','ISSUER.der','ROOT.der','OCSP_GOOD.der','TIMESTAMP_TOKEN.der','CRL_EMPTY.der','INTERMEDIATE_CRL_EMPTY.der','CRL_REVOKED.der')
        maxBytes=16384
    }
    'timestamp-signature-key-profiles-v1' = @{
        format='TIMESTAMP_SIGNATURE_KEYS_JSON';task='runTimestampSignatureKeyProfilesContracts';probe='RunTimestampSignatureKeyProfiles';idPrefix='TSKC'
        package='kotlinxmlsigner.verification.timestampkeys.'
        fixtures=@(
            'TSKC001_CERTIFICATE.der','TSKC001_REQUEST.der','TSKC001_RESPONSE.der',
            'TSKC002_CERTIFICATE.der','TSKC002_REQUEST.der','TSKC002_RESPONSE.der',
            'TSKC003_CERTIFICATE.der','TSKC003_REQUEST.der','TSKC003_RESPONSE.der',
            'TSKC004_CERTIFICATE.der','TSKC004_REQUEST.der','TSKC004_RESPONSE.der',
            'TSKC005_CERTIFICATE.der','TSKC005_REQUEST.der','TSKC005_RESPONSE.der'
        )
        maxBytes=8192
    }
    'ocsp-issuer-profiles-v1' = @{
        format='OCSP_ISSUER_PROFILES_JSON';task='runOcspIssuerProfileContracts';probe='RunOcspIssuerProfileContracts';idPrefix='OIC'
        fixtures=@(
            'ECISSUER.der','ECTARGET.der','ISSUER.der',
            'NESTED.der','OIC001.der','OIC002.der',
            'OIC003.der','OIC004.der','OIC005.der',
            'OIC006.der','OIC007.der','OIC008.der',
            'OIC009.der','SUBCA.der','TARGET.der'
        )
        maxBytes=8192
    }
}
$orderedFixtures = @{
    'pkix-public-boundaries-lifecycle' = [string[]]@('H071.response','H071.der','DEPTH_AT.der','DEPTH_OVER.der','NODES_AT.der','NODES_OVER.der')
    'pkix-representation' = [string[]]@('UNSUPPORTED_VERSION.der','EXPLICIT_DEFAULT_VERSION.der','DUPLICATED_EXTENSION_WRAPPER.der','WRONG_EXTENSION_WRAPPER_CHILD.der','FRACTIONAL_GENERALIZED_VALIDITY.der','GENERALIZED_FOR_UTC_RANGE.der')
    'pkix-internal-contracts' = [string[]]@('EC_256_01.der','EC_256_02.der')
}
Require (@($registry.groups.id | Select-Object -Unique).Count -eq $registry.corporaPerEngine) 'GROUP_DUPLICATE'
$allIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$sourceText = @($sources.sources | ForEach-Object { [IO.File]::ReadAllText((Join-Path $root $_.path)) }) -join "`n"
$total = 0; $hostOnly = 0
foreach ($group in $registry.groups) {
    Require ($counts.Contains($group.id) -and $group.count -eq $counts[$group.id]) 'GROUP_COUNT'
    $profile = $pathProfiles[$group.id]
    $internalGroup = $group.id -ceq 'pkix-internal-contracts'
    $statusProfile = $statusProfiles[$group.id]
    $isStatus = $null -ne $statusProfile
    $sharesCrlFixtures = $group.id -ceq 'crl-embedded-chronology'
    $usesFixtures = $isStatus -or ($null -ne $profile -and $profile.members -gt 0)
    $orderedOnly = $null -ne $profile -and $profile.format -ceq 'PKIX_ORDERED_JSON'
    $sharesSignedFixtures = $group.id -ceq 'pkix-generic-offline'
    $expectedArgs = if ($usesFixtures) { 'PUBLIC_CORPUS_DIRECTORY;PUBLIC_CORPUS_MANIFEST_SHA256' } else { '' }
    if (($orderedOnly -and !$sharesSignedFixtures) -or $sharesCrlFixtures) { $expectedArgs += ';BASE_CORPUS_DIRECTORY;BASE_CORPUS_MANIFEST_SHA256' }
    Require (($group.arguments -join ';') -ceq $expectedArgs -and $group.expectedNativeExit -eq 0 -and $group.expectedCompleted -and $group.expectedAllPassed -and $group.orderedRows) 'ARGUMENT_CONTRACT'
    Check-Record $group.contract 'evidence-verification/test-inputs/matrices/'
    $contract = Get-Content (Join-Path $root $group.contract.path) -Raw | ConvertFrom-Json -AsHashtable
    $contractSchema = if ($isStatus -or $null -ne $profile) { 'evidence-json-case-contract-v1' } else { 'evidence412-corpus-contract-v1' }
    Require ($contract.schema -ceq $contractSchema -and $contract.matrix -ceq $group.matrix -and $contract.caseCount -eq $group.count -and $contract.cases.Count -eq $group.count -and $contract.expectedRows.Count -eq $group.count) 'CORPUS_CONTRACT'
    Require (($contract.cases.id -join ';') -ceq ($group.ids -join ';') -and ($contract.expectedRows.id -join ';') -ceq ($group.ids -join ';')) 'CORPUS_IDS'
    foreach ($row in $contract.expectedRows) { Require ($allIds.Add($row.id) -and $row.status -ceq 'PASS' -and $row.observation -cmatch '^[A-Z][A-Z0-9_]+$') 'EXPECTED_ROW' }
    if ($isStatus) {
        $entryPackage = if ($statusProfile.ContainsKey('package')) { $statusProfile.package } else { $certificatePackage }
        Require ($group.reportFormat -ceq $statusProfile.format -and $group.task -ceq $statusProfile.task -and
            $group.matrix -ceq $group.id -and $group.entrypoint -ceq ($entryPackage + $statusProfile.probe) -and
            $null -eq $group.reportedMatrixSha256 -and $group.ContainsKey('baseCorpusManifest') -eq $sharesCrlFixtures) 'OFFLINE_STATUS_FORMAT'
        Require ($contract.Count -eq 8 -and $contract.androidExecution -ceq 'NEX' -and
            $contract.releaseQualified -is [bool] -and !$contract.releaseQualified) 'OFFLINE_STATUS_CONTRACT_SCOPE'
        if ($sharesCrlFixtures) {
            $base = $group.baseCorpusManifest
            $direct = $registry.groups | Where-Object id -CEQ 'crl-direct-offline'
            $pin = $direct.publicCorpusManifest
            Require ($base.Count -eq 3 -and $base.path -ceq $pin.path -and $base.bytes -eq $pin.bytes -and
                $base.sha256 -ceq $pin.sha256) 'OFFLINE_STATUS_SHARED_CRL_MANIFEST'
            Check-Record $base 'evidence-verification/test-inputs/fixtures/crl-direct-offline/'
        }
        $matrixPin = $contract.publicCorpusManifest
        $registryPin = $group.publicCorpusManifest
        Require ($matrixPin.Count -eq 3 -and $registryPin.Count -eq 3 -and
            $matrixPin.path -ceq $registryPin.path -and $matrixPin.bytes -eq $registryPin.bytes -and
            $matrixPin.sha256 -ceq $registryPin.sha256) 'OFFLINE_STATUS_FIXTURE_MANIFEST'
        for ($index = 0; $index -lt $group.count; $index++) {
            $case = $contract.cases[$index]
            $expected = $contract.expectedRows[$index]
            $sequence = $index + 1
            foreach ($skipped in $statusProfile['skippedIds']) {
                if ($sequence -ge $skipped) { $sequence++ }
            }
            $id = $statusProfile.idPrefix + $sequence.ToString('D3')
            Require ($case.Count -eq 3 -and $expected.Count -eq 3 -and $case.id -ceq $id -and
                $case.status -ceq 'NEX' -and $case.expectedObservation -ceq $expected.observation) 'OFFLINE_STATUS_CASE'
        }
        if ($group.id -ceq 'ocsp-response-offline') {
            $timing = @(
                'NEGATIVE_MAX_AGE_REJECTED',
                'INFINITE_MAX_AGE_REJECTED',
                'ZERO_AGE_AT_PRODUCTION_GOOD',
                'DIRECT_BEFORE_NEXT_UPDATE_GOOD',
                'DELEGATED_PAST_ZERO_AGE_STALE',
                'DIRECT_AT_ISSUER_NOT_AFTER_GOOD',
                'DIRECT_AFTER_ISSUER_NOT_AFTER_REJECTED',
                'DELEGATED_AT_CERTIFICATE_EXPIRY_STALE_THEN_OUTSIDE_VALIDITY'
            )
            Require (($contract.expectedRows[27..34].observation -join ';') -ceq ($timing -join ';')) 'OCSP_TIMING_CASES'
        }
    } elseif ($null -ne $profile) {
        $entrypoint = if ($internalGroup) { $profile.probe } else { $certificatePackage + $profile.probe }
        Require ($group.reportFormat -ceq $profile.format -and $group.task -ceq $profile.task -and $group.matrix -ceq $group.id -and $group.entrypoint -ceq $entrypoint -and $null -eq $group.reportedMatrixSha256) 'PKIX_FORMAT'
        Require ($contract.expectedMatrixComplete -is [bool] -and !$contract.expectedMatrixComplete -and $contract.expectedExecutedSubcases -eq $group.count) 'PKIX_PARTIAL_SCOPE'
        $coveredParents = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        for ($index = 0; $index -lt $contract.caseCount; $index++) {
            $case = $contract.cases[$index]
            $observation = if ($orderedOnly) { $case.expectedObservation } else { $case.expectedPath }
            $idPattern = if ($internalGroup) { '^[VKLPUQT][0-9]{2}-[a-z-]+$' } else { '^P[0-9]{3}([.][a-zA-Z0-9-]+)+$' }
            Require ($case.id -cmatch $idPattern -and $case.status -ceq 'NEX' -and $observation -ceq $contract.expectedRows[$index].observation) 'PKIX_CASE'
            $null = $coveredParents.Add($case.id.Substring(0, 4))
        }
        if ($orderedOnly) {
            Require (!$contract.ContainsKey('expectedParents')) 'PKIX_ORDERED_SCOPE'
            if ($internalGroup) {
                $cohorts = [ordered]@{V=12;K=35;L=22;P=30;U=10;Q=15;T=6}
                $expectedCohorts = foreach ($prefix in $cohorts.Keys) { for ($n = 1; $n -le $cohorts[$prefix]; $n++) { $prefix + $n.ToString('D2') } }
                $observedCohorts = $group.ids | ForEach-Object { $_.Substring(0,3) }
                Require (($expectedCohorts -join ';') -ceq ($observedCohorts -join ';') -and @($contract.expectedRows | Where-Object observation -CNE PASS).Count -eq 0) 'PKIX_INTERNAL_COHORTS'
            }
        } else {
            Require ($contract.expectedParents.Count -eq 74) 'PKIX_PARENT_SCOPE'
            for ($number = 1; $number -le 74; $number++) {
                $id = 'P' + $number.ToString('D3')
                $expected = if ($coveredParents.Contains($id)) { 'PASS' } else { 'NEX' }
                $parent = $contract.expectedParents[$number - 1]
                Require ($parent.Count -eq 2 -and $parent.id -ceq $id -and $parent.status -ceq $expected) 'PKIX_PARENT'
            }
            Require (@($contract.expectedParents | Where-Object status -CEQ PASS).Count -eq $coveredParents.Count) 'PKIX_PARENT_SCOPE'
        }
    } else {
        Require (!$group.ContainsKey('reportFormat')) 'TIMESTAMP_FORMAT'
    }
    if ($sharesSignedFixtures) {
        $signed = $registry.groups | Where-Object id -CEQ 'pkix-signed'
        $shared = $group.publicCorpusManifest
        $pin = $signed.publicCorpusManifest
        Require (!$group.ContainsKey('baseCorpusManifest') -and $shared.Count -eq 3 -and
            $shared.path -ceq $pin.path -and $shared.bytes -eq $pin.bytes -and $shared.sha256 -ceq $pin.sha256) 'PKIX_SHARED_FIXTURE_MANIFEST'
    } elseif ($usesFixtures) {
        $scope = if ($isStatus) { 'OFFLINE_STATUS' } else { 'PKIX' }
        $fixturePrefix = "evidence-verification/test-inputs/fixtures/$($group.id)/"
        $pin = $group.publicCorpusManifest
        Require ($pin.path -ceq ($fixturePrefix + 'PUBLIC-CORPUS.tsv')) "${scope}_FIXTURE_MANIFEST"
        Check-Record $pin $fixturePrefix
        $tsv = Path-InRepository $pin.path $fixturePrefix
        Require ([IO.File]::ReadAllLines($tsv)[0] -ceq "id`tbytes`tsha256") "${scope}_FIXTURE_MANIFEST"
        $fixtures = @(Import-Csv -LiteralPath $tsv -Delimiter ([char]9))
        $members = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $expectedCount = if ($isStatus) { $statusProfile.fixtures.Count } else { $profile.members }
        $maximumBytes = if ($isStatus) { $statusProfile.maxBytes } else { $profile.maxBytes }
        Require ($fixtures.Count -eq $expectedCount) "${scope}_FIXTURE_COUNT"
        foreach ($fixture in $fixtures) {
            $allowedName = $fixture.id -cmatch '^[A-Z0-9_]+[.](der|response)$' -or
                ($group.id -cin @('crl-embedded-chronology','embedded-revocation-offline') -and $fixture.id -ceq 'CANONICAL_INPUT.xml')
            Require ($allowedName -and $fixture.bytes -cmatch '^[1-9][0-9]{0,4}$' -and
                [int]$fixture.bytes -le $maximumBytes -and $members.Add($fixture.id)) "${scope}_FIXTURE_MEMBER"
            Check-Record @{path=$fixturePrefix + $fixture.id;bytes=[int]$fixture.bytes;sha256=$fixture.sha256} $fixturePrefix
        }
        $expectedFiles = @($members | ForEach-Object { $fixturePrefix + $_ }) + $pin.path
        $packageFiles = @($inputs.files.path | Where-Object { $_.StartsWith($fixturePrefix,[StringComparison]::Ordinal) })
        Require ((($expectedFiles | Sort-Object) -join ';') -ceq (($packageFiles | Sort-Object) -join ';')) "${scope}_FIXTURE_INVENTORY"
        if ($isStatus) {
            Require (($fixtures.id -join ';') -ceq ($statusProfile.fixtures -join ';')) 'OFFLINE_STATUS_FIXTURE_MEMBER'
        } elseif ($orderedOnly) {
            Require ($members.SetEquals($orderedFixtures[$group.id])) 'PKIX_FIXTURE_MEMBER'
            if ($internalGroup) { Require (@($fixtures | Where-Object bytes -CNE '91').Count -eq 0) 'PKIX_PUBLIC_KEY_LENGTH' }
            $base = $group.baseCorpusManifest
            $signed = $registry.groups | Where-Object id -CEQ 'pkix-signed'
            $pin = $signed.publicCorpusManifest
            Require ($base.Count -eq 3 -and $base.path -ceq $pin.path -and $base.bytes -eq $pin.bytes -and $base.sha256 -ceq $pin.sha256) 'PKIX_BASE_FIXTURE_MANIFEST'
            Check-Record $base 'evidence-verification/test-inputs/fixtures/pkix-signed/'
        } else {
            foreach ($case in $contract.cases) {
                Require ($members.Contains($case.signer + '.response') -and $members.Contains($case.anchor + '.der') -and $case.path.Count -gt 0) 'PKIX_CASE_INPUT'
                foreach ($certificate in $case.path) { Require ($members.Contains($certificate + '.der')) 'PKIX_CASE_INPUT' }
            }
        }
    }
    Require ($group.reportHashIsPublicContractFileChecksum -is [bool] -and !$group.reportHashIsPublicContractFileChecksum) 'REPORT_IDENTITY_SCOPE'
    if ($null -ne $group.reportedMatrixSha256) { Require ($group.reportedMatrixSha256 -cmatch '^[a-f0-9]{64}$' -and $sourceText.Contains($group.reportedMatrixSha256,[StringComparison]::Ordinal)) 'REPORT_IDENTITY' }
    $isHostOnly = $group.id -cin @('request-native','response-native','pkix-internal-contracts')
    Require ($group.hostOnlyInternalFailureControls -is [bool] -and $group.hostOnlyInternalFailureControls -eq $isHostOnly -and $group.androidStatus -ceq 'NEX') 'GROUP_SCOPE'
    if ($isHostOnly) { $hostOnly += $group.count }
    $total += $group.count
}
Require ($total -eq $registry.caseCountPerEngine -and $allIds.Count -eq $total -and $hostOnly -eq 144 -and $registry.hostOnlyInternalCaseCount -eq $hostOnly -and $registry.publicProtocolAndLifecycleCaseCount -eq ($total - $hostOnly)) 'TOTALS'
$embedded = Get-Content "$inputRoot/embedded-fixture-manifest.json" -Raw | ConvertFrom-Json -AsHashtable
Require ($embedded.schema -ceq 'evidence412-embedded-public-fixtures-v1' -and $embedded.count -eq 316 -and $embedded.fixtures.Count -eq 316 -and !$embedded.privateKeyMaterialIncluded) 'EMBEDDED_FIXTURE_SCOPE'
$symbols = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($fixture in $embedded.fixtures) {
    Require ($symbols.Add($fixture.source + '#' + $fixture.symbol)) 'EMBEDDED_SYMBOL_DUPLICATE'
    $path = Path-InRepository $fixture.source 'evidence-verification/src/main/kotlin/'
    $text = [IO.File]::ReadAllText($path)
    $matches = [regex]::Matches($text,'(?:private\s+)?const val '+[regex]::Escape($fixture.symbol)+': String\s*=\s*"([A-Za-z0-9+/=]+)"')
    Require ($matches.Count -eq 1) 'EMBEDDED_LITERAL'
    $bytes = [Convert]::FromBase64String($matches[0].Groups[1].Value)
    Require ($bytes.Length -eq $fixture.bytes -and $bytes.Length -le 131072 -and [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -ceq $fixture.sha256) 'EMBEDDED_BYTES'
}
@{ schema='evidence-public-input-readback-v2'; passed=$true; sources=$sources.count; corpora=$registry.corporaPerEngine; expectedHostCases=$total; embeddedLiterals=$embedded.count; hostOnlyInternalCases=$hostOnly; publicProtocolAndLifecycleCases=$registry.publicProtocolAndLifecycleCaseCount; inputFiles=$inputs.files.Count; nativeExecuted=$false; androidExecution='NEX'; behaviorExecuted=$false; releaseQualified=$false } | ConvertTo-Json
