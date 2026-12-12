function Assert-FileRecord($Record) {
    Require ($null -ne $Record -and $Record.path -is [string] -and [IO.Path]::IsPathFullyQualified($Record.path)) 'An absolute generated file path is required.'
    Require ($Record.sha256 -cmatch '^[0-9a-f]{64}$' -and $Record.bytes -gt 0) 'Generated file identity is invalid.'
    Require (Test-Path -LiteralPath $Record.path -PathType Leaf) 'Generated file is missing.'
    Require ((Get-Item -LiteralPath $Record.path).Length -eq $Record.bytes -and (Hash $Record.path) -ceq $Record.sha256) 'Generated file bytes changed.'
}


function Get-CoreKotlinSources([string]$SourceDirectory) {
    # Both roots contribute to one artifact. Identities are relative to each Kotlin root.
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($relative in @('main/kotlin', 'xmlFoundation/kotlin')) {
        $root = [IO.Path]::GetFullPath((Join-Path $SourceDirectory $relative))
        $files = @(Get-ChildItem -LiteralPath $root -File -Recurse -Filter '*.kt' -ErrorAction Stop)
        if (!$files.Count) { throw "Empty core source root: $relative" }
        foreach ($file in $files) {
            $name = [IO.Path]::GetRelativePath($root, $file.FullName).Replace('\', '/')
            if (!$names.Add($name)) { throw "Duplicate core source path: $name" }
            @{ name = $name; path = $file.FullName }
        }
    }
}

function Get-CoverageProductShape([string]$Name) {
    switch -CaseSensitive ($Name) {
        'Full37' { return @{ name = 'Full37'; productSources = 167; productClasses = 346; parserClasses = 8; resources = 354 } }
        'OpcCore' { return @{ name = 'OpcCore'; productSources = 186; productClasses = 435; parserClasses = 8; resources = 443 } }
        'OpcTransforms' { return @{ name = 'OpcTransforms'; productSources = 192; productClasses = 451; parserClasses = 8; resources = 459 } }
        'OpcManifests' { return @{ name = 'OpcManifests'; productSources = 199; productClasses = 493; parserClasses = 8; resources = 501 } }
        'OpcManifestsXades' { return @{ name = 'OpcManifestsXades'; productSources = 203; productClasses = 515; parserClasses = 8; resources = 523 } }
        'OpcManifestsXadesSaml' { return @{ name = 'OpcManifestsXadesSaml'; productSources = 222; productClasses = 587; parserClasses = 8; resources = 595 } }
        'OpcManifestsXadesSamlSoapPinned' { return @{ name = 'OpcManifestsXadesSamlSoapPinned'; productSources = 239; productClasses = 639; parserClasses = 8; resources = 647 } }
        'OpcManifestsXadesSamlSoapPinnedOdf' { return @{ name = 'OpcManifestsXadesSamlSoapPinnedOdf'; productSources = 248; productClasses = 670; parserClasses = 8; resources = 678 } }
        'OpcManifestsXadesSamlSoapPinnedOdfAsic' { return @{ name = 'OpcManifestsXadesSamlSoapPinnedOdfAsic'; productSources = 261; productClasses = 740; parserClasses = 8; resources = 748 } }
        'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4' { return @{ name = 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4'; productSources = 293; productClasses = 909; parserClasses = 8; resources = 917 } }
        'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4Nfcom' { return @{ name = 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4Nfcom'; productSources = 310; productClasses = 978; parserClasses = 8; resources = 986 } }
        'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDps' { return @{ name = 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDps'; productSources = 313; productClasses = 992; parserClasses = 8; resources = 1000 } }
        'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial' { return @{ name = 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial'; productSources = 316; productClasses = 1006; parserClasses = 8; resources = 1014 } }
        'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf' { return @{ name = 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf'; productSources = 319; productClasses = 1019; parserClasses = 8; resources = 1027 } }
        'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation' { return @{ name = 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation'; productSources = 323; productClasses = 1040; parserClasses = 8; resources = 1048 } }
        # This inventory does not select a coverage workload.
        'Core424' { return @{ name = 'Core424'; productSources = 424; productClasses = 1407; parserClasses = 8; resources = 1415 } }
        default { throw 'Unknown coverage product shape.' }
    }
}

function Get-DeclaredCoverageScopeKey($Scope,[string]$Name) {
    $keys = if ($Scope -is [Collections.IDictionary]) { $Scope.Keys } else { $Scope.PSObject.Properties.Name }
    $matches = @($keys | Where-Object { $_ -ieq $Name })
    if ($matches.Count -eq 0) { return $null }
    if ($matches.Count -ne 1 -or $matches[0] -cne $Name) { throw "Invalid OPC coverage scope field: $Name." }
    return $matches[0]
}

function Get-OpcCoverageProductShape($Declaration) {
    $key = Get-DeclaredCoverageScopeKey $Declaration 'productShape'
    if ($null -eq $key) { return Get-CoverageProductShape 'OpcCore' }
    $name = $Declaration.productShape
    if ($name -isnot [string] -or $name -cnotin @('OpcCore', 'OpcTransforms', 'OpcManifests', 'OpcManifestsXades', 'OpcManifestsXadesSaml', 'OpcManifestsXadesSamlSoapPinned', 'OpcManifestsXadesSamlSoapPinnedOdf', 'OpcManifestsXadesSamlSoapPinnedOdfAsic', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4Nfcom', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDps', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation')) {
        throw 'Unknown OPC coverage product shape.'
    }
    return Get-CoverageProductShape $name
}

function Get-OpcCoverageWorkload($Scope) {
    $shape = Get-OpcCoverageProductShape $Scope
    $fiscalProductShapes = @('OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4Nfcom', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDps', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf', 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation')
    $asicProductShapes = @('OpcManifestsXadesSamlSoapPinnedOdfAsic') + $fiscalProductShapes
    $pinnedSoapShapes = @('OpcManifestsXadesSamlSoapPinned', 'OpcManifestsXadesSamlSoapPinnedOdf') + $asicProductShapes
    $samlShapes = @('OpcManifestsXadesSaml') + $pinnedSoapShapes
    $key = Get-DeclaredCoverageScopeKey $Scope 'workload'
    $publicTransforms = $null -ne $key
    $workloadName = if ($publicTransforms) { $Scope.workload }
    $publicManifest = $workloadName -ceq 'OpcSupplementalWithTransformsCertificateAndManifest'
    $positiveKey = Get-DeclaredCoverageScopeKey $Scope 'publicOpcPositive'
    $publicOpcPositive = $null -ne $positiveKey
    if ($publicOpcPositive -and ($Scope.publicOpcPositive -isnot [bool] -or !$Scope.publicOpcPositive -or
        !$publicManifest -or $shape.name -cnotin (@('OpcManifestsXades') + $samlShapes))) {
        throw 'Unexpected OPC interoperability workload.'
    }
    $xadesKey = Get-DeclaredCoverageScopeKey $Scope 'publicXades'
    $publicXades = $null -ne $xadesKey
    if ($publicXades -and ($Scope.publicXades -isnot [bool] -or !$Scope.publicXades -or !$publicOpcPositive -or
        $shape.name -cnotin $samlShapes)) { throw 'Unexpected public XAdES workload.' }
    if ($shape.name -cin $samlShapes -and !$publicXades) {
        throw 'Public XAdES workloads are required for the current SAML product shape.'
    }
    $samlKey = Get-DeclaredCoverageScopeKey $Scope 'publicSaml'
    $publicSaml = $null -ne $samlKey
    if ($publicSaml -and ($Scope.publicSaml -isnot [bool] -or !$Scope.publicSaml -or !$publicXades)) {
        throw 'Public SAML workload requires the complete current XAdES scope.'
    }
    $branchKey = Get-DeclaredCoverageScopeKey $Scope 'publicOpcBranches'
    $publicOpcBranches = $null -ne $branchKey
    if ($publicOpcBranches -and ($Scope.publicOpcBranches -isnot [bool] -or !$Scope.publicOpcBranches -or !$publicSaml)) {
        throw 'Public OPC branch workload requires the cumulative SAML scope.'
    }
    $soapKey = Get-DeclaredCoverageScopeKey $Scope 'publicSoapArtMatrix'
    $publicSoapArtMatrix = $null -ne $soapKey
    if ($publicSoapArtMatrix -and ($Scope.publicSoapArtMatrix -isnot [bool] -or !$Scope.publicSoapArtMatrix -or
        !$publicOpcBranches -or $shape.name -cnotin $pinnedSoapShapes)) {
        throw 'Public SOAP ART matrix workload requires the cumulative OPC branch scope and pinned SOAP product shape.'
    }
    $profilePilotKey = Get-DeclaredCoverageScopeKey $Scope 'publicProfilePilots'
    $publicProfilePilots = $null -ne $profilePilotKey
    if ($publicProfilePilots -and ($Scope.publicProfilePilots -isnot [bool] -or !$Scope.publicProfilePilots -or !$publicSoapArtMatrix)) {
        throw 'Private profile pilot workloads require the cumulative SOAP matrix.'
    }
    $constructorKey = Get-DeclaredCoverageScopeKey $Scope 'internalSignatureLimits'
    $internalSignatureLimits = $null -ne $constructorKey
    if ($internalSignatureLimits -and ($Scope.internalSignatureLimits -isnot [bool] -or
        !$Scope.internalSignatureLimits -or !$publicProfilePilots)) {
        throw 'Internal signature constructor workloads require the cumulative profile pilots.'
    }
    $asicKey = Get-DeclaredCoverageScopeKey $Scope 'publicAsicHost'
    $publicAsicHost = $null -ne $asicKey
    if ($publicAsicHost -and ($Scope.publicAsicHost -isnot [bool] -or !$Scope.publicAsicHost -or
        !$internalSignatureLimits -or $shape.name -cnotin $asicProductShapes)) {
        throw 'The public ASiC host workload requires the integrated ASiC shape and internal signature constructor scope.'
    }
    $soapTokenKey = Get-DeclaredCoverageScopeKey $Scope 'publicSoapTokenSelection'
    $publicSoapTokenSelection = $null -ne $soapTokenKey
    if ($publicSoapTokenSelection -and ($Scope.publicSoapTokenSelection -isnot [bool] -or
        !$Scope.publicSoapTokenSelection -or !$internalSignatureLimits)) {
        throw 'Public SOAP token selection requires the cumulative constructor workload.'
    }
    $fiscalField = Get-DeclaredCoverageScopeKey $Scope 'fiscalExpandedBinding'
    $fiscalExpanded = $null -ne $fiscalField
    if ($fiscalExpanded -and (!$publicAsicHost -or !$publicSoapTokenSelection -or
        $shape.name -cnotin $fiscalProductShapes -or $null -eq $Scope.fiscalExpandedBinding)) {
        throw 'Fiscal collector requires the explicit private binding and the combined, cumulative scope.'
    }
    $fiscalCases = [int]$fiscalExpanded * 225
    $as4Odf = $null -ne (Get-DeclaredCoverageScopeKey $Scope 'as4OdfBinding')
    if ($as4Odf -and (!$fiscalExpanded -or $null -eq $Scope.as4OdfBinding)) {
        throw 'AS4/ODF admission requires the cumulative fiscal scope with the explicit private binding.'
    }
    $as4Ordinary = $null -ne (Get-DeclaredCoverageScopeKey $Scope 'as4OrdinaryBinding')
    if ($as4Ordinary -and (!$fiscalExpanded -or $as4Odf -or $null -eq $Scope.as4OrdinaryBinding -or
        $shape.name -cne 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation')) {
        throw 'AS4-only admission requires the exact cumulative 323 scope and an exclusive AS4 binding.'
    }
    $as4Pools = $as4Odf -or $as4Ordinary
    $as4Cases = [int]$as4Odf * 54 + [int]$as4Ordinary * 20
    $dpsPublic = $null -ne (Get-DeclaredCoverageScopeKey $Scope 'dpsPublicBinding')
    if ($dpsPublic -and (!$fiscalExpanded -or $shape.name -cnotin @('OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDps','OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial','OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf','OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation') -or
        $null -eq $Scope.dpsPublicBinding)) {
        throw 'DPS public coverage requires the full fiscal scope and exact DPS package.'
    }
    $dpsBoundary = $dpsPublic -and $shape.name -cin @('OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial','OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf','OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation')
    $dpsCases = [int]$dpsPublic * 32 + [int]$dpsBoundary * 32
    $esocialPublic = $null -ne (Get-DeclaredCoverageScopeKey $Scope 'esocialPublicBinding')
    if ($esocialPublic -and (!$fiscalExpanded -or $shape.name -cnotin @('OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial','OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf','OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation') -or
        $null -eq $Scope.esocialPublicBinding)) {
        throw 'eSocial public coverage requires the full fiscal scope and exact eSocial package.'
    }
    $esocialCases = [int]$esocialPublic * 27
    $reinfPublic = $null -ne (Get-DeclaredCoverageScopeKey $Scope 'reinfPublicBinding')
    if ($reinfPublic -and (!$fiscalExpanded -or $shape.name -cnotin @('OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf','OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation') -or
        $null -eq $Scope.reinfPublicBinding)) {
        throw 'Reinf R-1000 public coverage requires the full fiscal scope and exact Reinf R-1000 package.'
    }
    $reinfCases = [int]$reinfPublic * 20
    $odfCreation = $shape.name -ceq 'OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation'
    $odfBinding = Get-DeclaredCoverageScopeKey $Scope 'odfCreationBinding'
    if (($null -ne $odfBinding) -ne $odfCreation -or
        ($odfCreation -and ($null -eq $Scope.odfCreationBinding -or !$dpsBoundary -or !$esocialPublic -or !$reinfPublic -or $as4Odf))) {
        throw 'ODF creation coverage requires the exact cumulative product and private binding.'
    }
    $odfCreationCases = [int]$odfCreation * 8
    $odfRead = $null -ne (Get-DeclaredCoverageScopeKey $Scope 'odfReadBinding')
    if ($odfRead -and (!$odfCreation -or $as4Odf -or $null -eq $Scope.odfReadBinding)) {
        throw 'ODF read requires the ODF creation scope and excludes the combined AS4/ODF binding.'
    }
    $odfReadCases = [int]$odfRead * 32
    $fiscalStandalone = $null -ne (Get-DeclaredCoverageScopeKey $Scope 'fiscalStandaloneBinding')
    if ($fiscalStandalone -and (!$odfCreation -or !$fiscalExpanded -or $as4Odf -or $null -eq $Scope.fiscalStandaloneBinding)) {
        throw 'Fiscal standalone requires the exact cumulative ODF creation scope and a digest, without the combined AS4/ODF binding.'
    }
    $fiscalStandaloneCases = [int]$fiscalStandalone * 126
    $canonicalWireDefaults = $null -ne (Get-DeclaredCoverageScopeKey $Scope 'canonicalWireDefaults')
    if ($canonicalWireDefaults -and ($Scope.canonicalWireDefaults -isnot [bool] -or
        !$Scope.canonicalWireDefaults -or !$fiscalStandalone -or !$as4Ordinary -or !$odfRead)) {
        throw 'Canonical wire defaults require the cumulative AS4, ODF and fiscal scope.'
    }
    $canonicalWireCases = [int]$canonicalWireDefaults * 7
    $soapPublicPolicy = $null -ne (Get-DeclaredCoverageScopeKey $Scope 'soapPublicPolicy')
    if ($soapPublicPolicy -and ($Scope.soapPublicPolicy -isnot [bool] -or !$Scope.soapPublicPolicy -or
        !$publicSoapArtMatrix -or !$odfCreation)) {
        throw 'SOAP public policy requires the exact 323-source product and the SOAP ART fixture catalog.'
    }
    $soapPublicPolicyCases = [int]$soapPublicPolicy * 9
    $fiscalProfile076 = $null -ne (Get-DeclaredCoverageScopeKey $Scope 'fiscalProfile076Binding')
    if ($fiscalProfile076 -and (!$soapPublicPolicy -or !$canonicalWireDefaults -or !$fiscalStandalone -or
        !$publicAsicHost -or !$publicSoapTokenSelection -or $null -eq $Scope.fiscalProfile076Binding)) {
        throw 'Fiscal 076 requires the exact cumulative ASiC, SOAP and fiscal scope and a binding digest.'
    }
    $fiscalProfile076Cases = [int]$fiscalProfile076 * 11
    $manifestShapes = @('OpcManifests', 'OpcManifestsXades') + $samlShapes
    $compatibleShapes = if ($publicManifest) { $manifestShapes } else { @('OpcTransforms') }
    if ($publicTransforms -and ($workloadName -isnot [string] -or
        $workloadName -cnotin @('OpcSupplementalWithTransforms','OpcSupplementalWithTransformsAndCertificate',
            'OpcSupplementalWithTransformsCertificateAndManifest') -or $shape.name -cnotin $compatibleShapes)) {
        throw 'Unknown or incompatible OPC coverage workload.'
    }
    if (!$publicTransforms -and $shape.name -cin $manifestShapes) { throw 'The Manifest workload is required.' }
    $publicCertificate = $publicManifest -or $workloadName -ceq 'OpcSupplementalWithTransformsAndCertificate'
    $cases = $Scope.casesPerEngine
    $asicCases = [int]$publicAsicHost * 13
    $soapTokenCases = [int]$publicSoapTokenSelection * 12
    $baseCases = $cases - [int]$publicOpcPositive * 4 - [int]$publicXades * 50 - [int]$publicSaml * 11 - [int]$publicOpcBranches * 28 - [int]$publicSoapArtMatrix * 65 - [int]$publicProfilePilots * 30 - [int]$internalSignatureLimits * 12 - $asicCases - $soapTokenCases - $fiscalCases - $as4Cases - $dpsCases - $esocialCases - $reinfCases - $odfCreationCases - $odfReadCases - $fiscalStandaloneCases - $canonicalWireCases - $soapPublicPolicyCases - $fiscalProfile076Cases
    $opc = if ($publicManifest -and $baseCases -eq 2355) {
        @{ cases = 79; sources = 275; publicSources = 31; group = 'opcSupplemental'; contract = 'verification/src/opcsupplemental/contract.json' }
    } elseif ($publicCertificate -and !$publicManifest -and $cases -eq 2331) {
        @{ cases = 79; sources = 272; publicSources = 28; group = 'opcSupplemental'; contract = 'verification/src/opcsupplemental/contract.json' }
    } elseif ($publicTransforms -and !$publicCertificate -and $cases -eq 2306) {
        @{ cases = 79; sources = 270; publicSources = 26; group = 'opcSupplemental'; contract = 'verification/src/opcsupplemental/contract.json' }
    } elseif (!$publicTransforms) {
        switch ($cases) {
            2222 { @{ cases = 13; sources = 259; publicSources = 15; group = 'opc13'; contract = 'verification/src/opc/contract.json' } }
            2242 { @{ cases = 33; sources = 260; publicSources = 16; group = 'opc33'; contract = 'verification/src/opc/expanded-contract.json' } }
            2288 { @{ cases = 79; sources = 264; publicSources = 20; group = 'opcSupplemental'; contract = 'verification/src/opcsupplemental/contract.json' } }
        }
    }
    if ($null -eq $opc) { throw 'Unexpected OPC coverage workload population.' }
    $extraCases = [int]$publicTransforms * 18 + [int]$publicCertificate * 25 + [int]$publicManifest * 24 + [int]$publicOpcPositive * 4 + [int]$publicXades * 50 + [int]$publicSaml * 11 + [int]$publicOpcBranches * 28 + [int]$publicSoapArtMatrix * 65 + [int]$publicProfilePilots * 30 + [int]$internalSignatureLimits * 12 + $asicCases + $soapTokenCases + $fiscalCases + $as4Cases + $dpsCases + $esocialCases + $reinfCases + $odfCreationCases + $odfReadCases + $fiscalStandaloneCases + $canonicalWireCases + $soapPublicPolicyCases + $fiscalProfile076Cases
    $groups = 38 + [int]$publicTransforms + [int]$publicCertificate + [int]$publicManifest + [int]$publicOpcPositive + [int]$publicXades * 4 + [int]$publicSaml + [int]$publicOpcBranches + [int]$publicSoapArtMatrix + [int]$publicProfilePilots * 3 + [int]$internalSignatureLimits + [int]$publicAsicHost + [int]$publicSoapTokenSelection + [int]$fiscalExpanded + [int]$as4Odf * 6 + [int]$as4Ordinary * 2 + [int]$dpsPublic + [int]$esocialPublic + [int]$reinfPublic + [int]$odfCreation + [int]$odfRead * 4 + [int]$fiscalStandalone * 5 + [int]$canonicalWireDefaults + [int]$soapPublicPolicy + [int]$fiscalProfile076
    $passing = 2190 + $opc.cases + $extraCases
    $additionalSources = [int]$publicOpcPositive + [int]$publicXades * 4 + [int]$publicSaml * 3 + [int]$publicOpcBranches + [int]$publicSoapArtMatrix * 6 + [int]$publicProfilePilots * 5 + [int]$publicAsicHost * 3 + [int]$publicSoapTokenSelection + [int]$fiscalExpanded * 3 + [int]$as4Odf * 4 + [int]$as4Ordinary * 2 + [int]$dpsPublic * 2 + [int]$dpsBoundary + [int]$esocialPublic * 2 + [int]$reinfPublic * 2 + [int]$odfCreation * 2 + [int]$odfRead * 2 + [int]$fiscalStandalone * 10 + [int]$canonicalWireDefaults + [int]$soapPublicPolicy + [int]$fiscalProfile076 * 3
    $sourceCount = $opc.sources + $additionalSources + [int]$internalSignatureLimits + [int]$fiscalExpanded * 12 + [int]$as4Odf * 3 + [int]$as4Ordinary * 2 + [int]$odfRead
    $memberships = $sourceCount + 4
    foreach ($field in @('groupsPerEngine', 'casesPerEngine', 'expectedPassingCasesPerEngine', 'sources', 'sourceMemberships')) {
        $value = $Scope.$field
        if ($value -isnot [int] -and $value -isnot [long]) { throw "Invalid OPC coverage workload count: $field." }
    }
    if ($Scope.groupsPerEngine -ne $groups -or $cases -ne (2209 + $opc.cases + $extraCases) -or
        $Scope.expectedPassingCasesPerEngine -ne $passing -or $Scope.sources -ne $sourceCount -or
        $Scope.sourceMemberships -ne $memberships) {
        throw 'Unexpected OPC coverage workload counts.'
    }
    return @{
        name = if ($publicTransforms) { $workloadName } else { $opc.group }
        publicTransforms = $publicTransforms; publicCertificate = $publicCertificate; publicManifest = $publicManifest
        publicOpcPositive = $publicOpcPositive; publicXades = $publicXades; publicSaml = $publicSaml; publicOpcBranches = $publicOpcBranches
        groups = $groups; cases = $cases; passing = $passing
        publicSoapArtMatrix = $publicSoapArtMatrix
        publicProfilePilots = $publicProfilePilots
        internalSignatureLimits = $internalSignatureLimits
        publicSoapTokenSelection = $publicSoapTokenSelection
        publicAsicHost = $publicAsicHost
        canonicalWireDefaults = $canonicalWireDefaults
        soapPublicPolicy = $soapPublicPolicy
        fiscalProfile076 = $fiscalProfile076; fiscalStandalone = $fiscalStandalone; odfRead = $odfRead; odfCreation = $odfCreation; reinfPublic = $reinfPublic; esocialPublic = $esocialPublic; dpsPublic = $dpsPublic; dpsBoundary = $dpsBoundary; as4Odf = $as4Odf; as4Ordinary = $as4Ordinary; as4Pools = $as4Pools; pools = 8 + [int]$as4Pools * 2
        fiscalExpanded = $fiscalExpanded
        sources = $sourceCount; memberships = $memberships; productShape = $shape; publicSources = $opc.publicSources + $additionalSources
        opcCases = $opc.cases; opcGroup = $opc.group; opcContract = $opc.contract
    }
}

function Get-RunnerCoverageScope($Manifest) {
    if ($null -eq $Manifest.PSObject.Properties['coverageScope']) {
        return @{
            opc = $false; expandedOpc = $false; supplementalOpc = $false; publicTransforms = $false; publicCertificate = $false; publicManifest = $false; publicOpcPositive = $false; publicXades = $false; publicSaml = $false; publicOpcBranches = $false
            publicSoapArtMatrix = $false
            publicProfilePilots = $false
            internalSignatureLimits = $false
            publicSoapTokenSelection = $false
            publicAsicHost = $false
            canonicalWireDefaults = $false
            soapPublicPolicy = $false
            fiscalProfile076 = $false; fiscalStandalone = $false; odfRead = $false; odfCreation = $false; reinfPublic = $false; esocialPublic = $false; dpsPublic = $false; dpsBoundary = $false; as4Odf = $false; as4Ordinary = $false; as4Pools = $false; pools = 8
            fiscalExpanded = $false
            productShape = Get-CoverageProductShape 'Full37'
            groups = 37; cases = 2209; passing = 2190; sources = 257; memberships = 261
            sourceManifestPath = Join-Path $Manifest.repositoryRoot 'verification/test-inputs/source-manifest.json'
        }
    }
    Assert-FileRecord $Manifest.coverageScope
    $scope = Json $Manifest.coverageScope.path
    Require ($scope.schema -ceq 'opc-core-coverage-scope-v1' -and $scope.scope -ceq 'OpcCore' -and
        $scope.attempt -cmatch '^attempt-[0-9]{3}$' -and $scope.qualified -eq $false) 'Unexpected OPC coverage scope.'
    $workload = Get-OpcCoverageWorkload $scope
    $directory = Join-Path $Manifest.repositoryRoot "build/core-verification/$($scope.attempt)/scope"
    Require ([IO.Path]::GetFullPath($Manifest.coverageScope.path).Equals(
        (Join-Path $directory 'scope.json'), [StringComparison]::OrdinalIgnoreCase)) 'Unexpected OPC scope location.'
    $workload.opc = $true
    $workload.expandedOpc = $workload.opcCases -ge 33
    $workload.supplementalOpc = $workload.opcCases -eq 79
    $workload.sourceManifestPath = Join-Path $directory 'source-manifest.json'
    $workload.declaration = $scope
    return $workload
}

function Assert-SoapArtMatrixManifest($Manifest, $Scope) {
    $field = Get-DeclaredCoverageScopeKey $Manifest 'soapArtMatrixManifest'
    Require (($null -ne $field) -eq $Scope.publicSoapArtMatrix) 'SOAP ART matrix manifest must match the selected workload.'
    if (!$Scope.publicSoapArtMatrix) { return }
    $record = $Manifest.soapArtMatrixManifest
    Require ($null -ne $record -and
        $record.sha256 -ceq '42099201ae70e610485e623a1f3d3639760848982f48c2c7f0d53e28e767d3a3') 'Original SOAP ART matrix manifest is not pinned.'
    Assert-FileRecord $record
}

function Assert-ProfilePilotManifest($Manifest, $Scope) {
    $field = Get-DeclaredCoverageScopeKey $Manifest 'profilePilotManifest'
    Require (($null -ne $field) -eq $Scope.publicProfilePilots) 'Private profile manifest must match the selected workload.'
    if ($Scope.publicProfilePilots) { Assert-FileRecord $Manifest.profilePilotManifest }
}

function Read-CollectorSoapTokenInputs($Spec, $Manifest) {
    Assert-FileRecord $Manifest.runnerRecipe
    $recipe = Json $Manifest.runnerRecipe.path
    $toolRoot = Join-Path $Manifest.repositoryRoot 'tooling/verification-runner'
    $adapters = @(foreach ($name in 'SoapTokenSelectionContract.ps1', 'PublicProfileContract.ps1') {
        $pins = @($recipe.files | Where-Object path -CEQ $name)
        Require ($pins.Count -eq 1) 'Missing or duplicate SOAP token adapter pin.'
        $path = Join-Path $toolRoot $name
        Assert-FileRecord ([pscustomobject]@{ path = $path; bytes = $pins[0].bytes; sha256 = $pins[0].sha256 })
        $path
    })
    . $adapters[0]
    $contract = Read-SoapTokenSelectionContract $Spec $Manifest.repositoryRoot
    return @{
        adapters = $adapters; contract = $contract
        fixtures = @(Read-PublicProfileFixtures $contract $Manifest.repositoryRoot 'SOAP-TOKEN-SELECTION')
    }
}

function Read-SignatureLimitConstructorContract([string]$RepositoryRoot) {
    $relativeContract = 'verification/test-inputs/matrices/signatureLimitConstructors12.json'
    $relativeSource = 'verification/src/main/kotlin/kotlinxmlsigner/qualification/limits/SignatureLimitConstructorProbe.kt'
    $absoluteContract = Join-Path $RepositoryRoot $relativeContract
    $absoluteSource = Join-Path $RepositoryRoot $relativeSource
    $contractRecord = [pscustomobject]@{ path = $absoluteContract; bytes = 1458; sha256 = '07a70bea159c7c0bc4d2428694b6dfcf4309f788b883c68f6cbc76f61444da96' }
    Assert-FileRecord $contractRecord
    $contract = Json $absoluteContract
    Require ($contract.schema -ceq 'signature-limit-constructor-contract-v1' -and
        $contract.group -ceq 'signatureLimitConstructors12' -and $contract.matrix -ceq 'signature-limit-constructors12-v1' -and
        $contract.entrypoint -ceq 'kotlinxmlsigner.qualification.limits.SignatureLimitConstructorProbeKt' -and $contract.arguments.Count -eq 0 -and
        $contract.source.path -ceq $relativeSource -and $contract.cases.Count -eq 12) 'Signature constructor contract differs.'
    $expectedIds = @(1..12 | ForEach-Object { 'SC{0:D3}' -f $_ })
    Require (($contract.engines -join '|') -ceq 'INTELLIJ|JACOCO' -and
        ($contract.cases.id -join '|') -ceq ($expectedIds -join '|')) 'Signature constructor engines or ID order differs.'
    $sourceRecord = [pscustomobject]@{ path = $absoluteSource; bytes = $contract.source.bytes; sha256 = $contract.source.sha256 }
    Assert-FileRecord $sourceRecord
    return @{contract = $contract; contractPath = $relativeContract; sourcePath = $relativeSource
        files = @($contractRecord, $sourceRecord)}
}

function Assert-SignatureLimitConstructorSpec($Spec,$Definition) {
    $contract = $Definition.contract
    Require ($Spec.group -ceq $contract.group -and $Spec.matrix -ceq $contract.matrix -and
        $Spec.entrypoint -ceq $contract.entrypoint -and $Spec.pool -ceq 'internal' -and $Spec.callerRuntimeProfile -ceq 'legacy' -and
        $Spec.arguments.Count -eq 0 -and $Spec.argumentMode -ceq 'EMPTY' -and
        $Spec.collectionProtocol -ceq 'SIGNATURE_LIMIT_CONSTRUCTOR_ORDERED_ROWS' -and
        $Spec.expectedNativeExit -eq 0 -and $Spec.expectedAllPassed -is [bool] -and $Spec.expectedAllPassed -and
        $Spec.matrixFile.path -ceq $Definition.contractPath -and
        $Spec.matrixFile.bytes -eq $Definition.files[0].bytes -and
        $Spec.matrixFile.sha256 -ceq $Definition.files[0].sha256 -and $Spec.matrixSha256 -ceq $Definition.files[0].sha256 -and
        $Spec.populations.Count -eq 1 -and $Spec.populations[0].label -ceq 'cases' -and
        $Spec.populations[0].count -eq 12) 'Signature constructor registry contract differs.'
    SameIds @($Spec.populations[0].ids) @($contract.cases.id) $true
}

function Read-SignatureLimitConstructorReport($Spec,$Definition,$Native) {
    Assert-SignatureLimitConstructorSpec $Spec $Definition
    $lines = @($Definition.contract.cases | ForEach-Object { 'PASS ' + $_.label })
    $actual = $Native.stdout
    $lf = [string][char]10
    Require ($Native.nativeExit -eq 0 -and $actual -is [string] -and
        $actual.Replace(([string][char]13 + $lf), $lf) -ceq (($lines -join $lf) + $lf)) 'Signature constructor native labels differ.'
    return [ordered]@{
        schema = 'signature-limit-constructor-derived-report-v1'; matrix = $Spec.matrix; matrixSha256 = $Spec.matrixSha256
        completed = $true; allPassed = $true
        cases = @($Definition.contract.cases | ForEach-Object { [ordered]@{id = $_.id; status = 'PASS'; label = $_.label} })
    }
}

function Read-RunnerFiscalExpandedInputs($Spec, $Manifest) {
    $scope = Get-RunnerCoverageScope $Manifest
    Require $scope.fiscalExpanded 'Fiscal collector requires an explicit scope.'
    Assert-FileRecord $Manifest.runnerRecipe
    $recipe = Json $Manifest.runnerRecipe.path
    $name = 'FiscalExpandedContract.ps1'
    $pins = @($recipe.files | Where-Object path -CEQ $name)
    Require ($pins.Count -eq 1) 'Fiscal collector adapter is not pinned.'
    $adapter = [pscustomobject]@{path = Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$name";
        bytes = $pins[0].bytes; sha256 = $pins[0].sha256}
    Assert-FileRecord $adapter
    . $adapter.path
    $context = Read-FiscalExpandedBinding $scope.declaration.fiscalExpandedBinding $Manifest.repositoryRoot
    Assert-FiscalExpandedSpec $Spec $context.binding $Manifest.productJar.sha256
    return $context + @{adapter = $adapter}
}

function Read-RunnerDpsCoverageInputs($Spec,$Manifest) {
    $scope = Get-RunnerCoverageScope $Manifest
    Require $scope.dpsPublic 'DPS collector requires an explicit scope.'
    Assert-FileRecord $Manifest.runnerRecipe
    $name = 'DpsPublicCoverageContract.ps1'
    $pins = @((Json $Manifest.runnerRecipe.path).files | Where-Object path -CEQ $name)
    Require ($pins.Count -eq 1) 'DPS collector adapter is not pinned.'
    $adapter = [pscustomobject]@{path=Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$name";
        bytes=$pins[0].bytes;sha256=$pins[0].sha256}
    Assert-FileRecord $adapter
    . $adapter.path
    $context = Read-DpsCoverageBinding $scope.declaration.dpsPublicBinding $Manifest.repositoryRoot $Manifest.productJar.sha256
    $expected = New-DpsCoverageSpec $context
    foreach ($field in 'group','matrix','entrypoint','pool','callerRuntimeProfile','argumentMode','collectionProtocol',
        'expectedNativeExit','expectedAllPassed','matrixSha256') {
        Require ($Spec.$field -ceq $expected.$field) "DPS workload field differs: $field."
    }
    Require ($Spec.arguments.Count -eq 0 -and $Spec.populations.Count -eq 1 -and
        $Spec.populations[0].label -ceq 'cases' -and $Spec.populations[0].count -eq $expected.populations[0].count -and
        ($Spec.populations[0].ids -join '|') -ceq ($expected.populations[0].ids -join '|')) 'DPS workload case list differs.'
    $context.files = @($context.files) + @(Read-RunnerPinnedPkcs12Fixture $Manifest)
    $context + @{adapter=$adapter}
}

function Read-RunnerPinnedPkcs12Fixture($Manifest) {
    Assert-FileRecord $Manifest.runnerRecipe
    $name = 'OwnedPkcs12Fixture.ps1'
    $pins = @((Json $Manifest.runnerRecipe.path).files | Where-Object path -CEQ $name)
    Require ($pins.Count -eq 1) 'Owned PKCS#12 fixture helper is not pinned.'
    $helper = [pscustomobject]@{path=Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$name";
        bytes=$pins[0].bytes;sha256=$pins[0].sha256}
    Assert-FileRecord $helper
    $helper
}

function Read-RunnerFiscalStandaloneInputs($Spec,$Manifest) {
    $scope = Get-RunnerCoverageScope $Manifest
    Require $scope.fiscalStandalone 'Fiscal standalone collector requires an explicit scope.'
    Assert-FileRecord $Manifest.runnerRecipe
    $name = 'FiscalStandaloneCoverageContract.ps1'
    $pins = @((Json $Manifest.runnerRecipe.path).files | Where-Object path -CEQ $name)
    Require ($pins.Count -eq 1) 'Fiscal standalone collector adapter is not pinned.'
    $adapter = [pscustomobject]@{path=Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$name";
        bytes=$pins[0].bytes;sha256=$pins[0].sha256}
    Assert-FileRecord $adapter
    $helper = Read-RunnerPinnedPkcs12Fixture $Manifest
    . $adapter.path
    $binding = Read-FiscalStandaloneBinding $scope.declaration.fiscalStandaloneBinding $Manifest.repositoryRoot $Manifest.productJar.sha256
    Assert-FiscalStandaloneProducer $binding $Manifest.producerManifests.artifacts $Manifest.productJar
    $cohorts = @($binding.cohorts | Where-Object { "fiscalStandalone-$($_.cohort.family)" -ceq $Spec.group })
    Require ($cohorts.Count -eq 1) 'Fiscal standalone group is outside the closed scope.'
    $context = $cohorts[0]
    Assert-FiscalStandaloneSpec $Spec $context
    $context.callers = @(Get-FiscalStandaloneCallerSources $context $Manifest.repositoryRoot)
    $context.files = @($binding.files) + @($Manifest.producerManifests.artifacts,$helper)
    $context.adapter = $adapter
    $context.fixtureHelper = $helper
    $context
}

function Read-RunnerFiscalProfile076Inputs($Spec,$Manifest) {
    $scope = Get-RunnerCoverageScope $Manifest
    Require $scope.fiscalProfile076 'Fiscal 076 collector requires an explicit scope.'
    Assert-FileRecord $Manifest.runnerRecipe
    $recipe = Json $Manifest.runnerRecipe.path
    $adapters = @(foreach ($name in 'FiscalProfile076Contract.ps1','FiscalStandaloneCoverageContract.ps1') {
        $pins = @($recipe.files | Where-Object path -CEQ $name)
        Require ($pins.Count -eq 1) 'Fiscal 076 tooling is not pinned.'
        $adapter = [pscustomobject]@{path=Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$name";
            bytes=$pins[0].bytes;sha256=$pins[0].sha256}
        Assert-FileRecord $adapter
        $adapter
    })
    $owner = Read-RunnerPinnedPkcs12Fixture $Manifest
    . $adapters[0].path
    $context = Read-FiscalProfile076Binding $scope.declaration.fiscalProfile076Binding $Manifest.repositoryRoot $Manifest.productJar.sha256
    Assert-FiscalStandaloneProducer $context $Manifest.producerManifests.artifacts $Manifest.productJar
    Assert-FiscalProfile076Spec $Spec $context
    $context.adapter = $adapters[0]
    $context.fixtureHelper = $owner
    $context.files = @($context.files) + @($adapters[1],$owner,$Manifest.producerManifests.artifacts,$context.sealedProducer)
    $context
}

function Read-RunnerEsocialCoverageInputs($Spec,$Manifest) {
    $scope = Get-RunnerCoverageScope $Manifest
    Require $scope.esocialPublic 'eSocial collector requires an explicit scope.'
    Assert-FileRecord $Manifest.runnerRecipe
    $name = 'EsocialPublicCoverageContract.ps1'
    $pins = @((Json $Manifest.runnerRecipe.path).files | Where-Object path -CEQ $name)
    Require ($pins.Count -eq 1) 'eSocial collector adapter is not pinned.'
    $adapter = [pscustomobject]@{path=Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$name";
        bytes=$pins[0].bytes;sha256=$pins[0].sha256}
    Assert-FileRecord $adapter
    . $adapter.path
    $context = Read-EsocialCoverageBinding $scope.declaration.esocialPublicBinding $Manifest.repositoryRoot $Manifest.productJar.sha256
    $expected = New-EsocialCoverageSpec $context
    foreach ($field in 'group','matrix','entrypoint','pool','callerRuntimeProfile','argumentMode','collectionProtocol',
        'expectedNativeExit','expectedAllPassed','matrixSha256') {
        Require ($Spec.$field -ceq $expected.$field) "eSocial workload field differs: $field."
    }
    Require ($Spec.arguments.Count -eq 0 -and $Spec.populations.Count -eq 1 -and
        $Spec.populations[0].label -ceq 'cases' -and $Spec.populations[0].count -eq 27 -and
        ($Spec.populations[0].ids -join '|') -ceq ($expected.populations[0].ids -join '|')) 'eSocial workload case list differs.'
    $context + @{adapter=$adapter}
}

function Read-RunnerReinfCoverageInputs($Spec,$Manifest) {
    $scope = Get-RunnerCoverageScope $Manifest
    Require $scope.reinfPublic 'Reinf R-1000 collector requires an explicit scope.'
    Assert-FileRecord $Manifest.runnerRecipe
    $name = 'ReinfPublicCoverageContract.ps1'
    $pins = @((Json $Manifest.runnerRecipe.path).files | Where-Object path -CEQ $name)
    Require ($pins.Count -eq 1) 'Reinf R-1000 collector adapter is not pinned.'
    $adapter = [pscustomobject]@{path=Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$name";
        bytes=$pins[0].bytes;sha256=$pins[0].sha256}
    Assert-FileRecord $adapter
    . $adapter.path
    $context = Read-ReinfCoverageBinding $scope.declaration.reinfPublicBinding $Manifest.repositoryRoot $Manifest.productJar.sha256
    $expected = New-ReinfCoverageSpec $context
    foreach ($field in 'group','matrix','entrypoint','pool','callerRuntimeProfile','argumentMode','collectionProtocol',
        'expectedNativeExit','expectedAllPassed','matrixSha256') {
        Require ($Spec.$field -ceq $expected.$field) "Reinf R-1000 workload field differs: $field."
    }
    Require ($Spec.arguments.Count -eq 0 -and $Spec.populations.Count -eq 1 -and
        $Spec.populations[0].label -ceq 'cases' -and $Spec.populations[0].count -eq 20 -and
        ($Spec.populations[0].ids -join '|') -ceq ($expected.populations[0].ids -join '|')) 'Reinf R-1000 workload case list differs.'
    $context + @{adapter=$adapter}
}

function Read-RunnerOdfCreationCoverageInputs($Spec,$Manifest) {
    $scope = Get-RunnerCoverageScope $Manifest
    Require $scope.odfCreation 'ODF creation collector requires an explicit scope.'
    Assert-FileRecord $Manifest.runnerRecipe
    $name = 'OdfCreationPublicContract.ps1'
    $pins = @((Json $Manifest.runnerRecipe.path).files | Where-Object path -CEQ $name)
    Require ($pins.Count -eq 1) 'ODF creation collector adapter is not pinned.'
    $adapter = [pscustomobject]@{path=Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$name";
        bytes=$pins[0].bytes;sha256=$pins[0].sha256}
    Assert-FileRecord $adapter
    . $adapter.path
    $context = Read-OdfCreationCoverageBinding $scope.declaration.odfCreationBinding $Manifest.repositoryRoot $Manifest.productJar.sha256
    $expected = New-OdfCreationCoverageSpec $context
    foreach ($field in 'group','matrix','entrypoint','pool','callerRuntimeProfile','argumentMode','collectionProtocol',
        'expectedNativeExit','expectedAllPassed','matrixSha256') {
        Require ($Spec.$field -ceq $expected.$field) "ODF creation workload field differs: $field."
    }
    Require ($Spec.arguments.Count -eq 0 -and $Spec.populations.Count -eq 1 -and
        $Spec.populations[0].label -ceq 'cases' -and $Spec.populations[0].count -eq 8 -and
        ($Spec.populations[0].ids -join '|') -ceq ($expected.populations[0].ids -join '|')) 'ODF creation workload case list differs.'
    $context + @{adapter=$adapter}
}

function Read-RunnerOdfReadInputs($Spec, $Manifest) {
    $scope = Get-RunnerCoverageScope $Manifest
    Require $scope.odfRead 'ODF reader collector requires an explicit scope.'
    Assert-FileRecord $Manifest.runnerRecipe
    $recipe = Json $Manifest.runnerRecipe.path
    $adapters = @(foreach ($name in @('As4OdfContract.ps1','OdfReadContract.ps1')) {
        $pins = @($recipe.files | Where-Object path -CEQ $name)
        Require ($pins.Count -eq 1) 'ODF reader collector adapter is not pinned.'
        $adapter = [pscustomobject]@{path = Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$name";
            bytes = $pins[0].bytes; sha256 = $pins[0].sha256}
        Assert-FileRecord $adapter
        $adapter
    })
    . $adapters[0].path
    . $adapters[1].path
    $record = $scope.declaration.odfReadBinding
    $binding = Read-OdfReadBinding $record $Manifest.repositoryRoot $Manifest.productJar.sha256
    $definitions = @($binding.definitions | Where-Object name -CEQ $Spec.group)
    $groups = @($binding.groups | Where-Object name -CEQ $Spec.group)
    Require ($definitions.Count -eq 1 -and $groups.Count -eq 1) 'ODF reader group is missing or ambiguous.'
    Assert-As4OdfSpec $Spec (New-OdfReadSpec $groups[0] $definitions[0] $record.sha256)
    @{group=$groups[0];callers=$binding.callers;legacyAdapter=$adapters[0];adapter=$adapters[1];
        files=@($binding.pins)+@($groups[0].fixtures)+@($groups[0].native)}
}

function Read-RunnerAs4OdfInputs($Spec, $Manifest) {
    $scope = Get-RunnerCoverageScope $Manifest
    Require $scope.as4Pools 'AS4 collector requires an explicit scope.'
    Assert-FileRecord $Manifest.runnerRecipe
    $recipe = Json $Manifest.runnerRecipe.path
    $name = 'As4OdfContract.ps1'
    $pins = @($recipe.files | Where-Object path -CEQ $name)
    Require ($pins.Count -eq 1) 'AS4/ODF collector adapter is not pinned.'
    $adapter = [pscustomobject]@{path = Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$name";
        bytes = $pins[0].bytes; sha256 = $pins[0].sha256}
    Assert-FileRecord $adapter
    . $adapter.path
    $binding = if ($scope.as4Ordinary) {
        $contractPins = @($recipe.files | Where-Object path -CEQ 'As4OrdinaryContract.ps1')
        Require ($contractPins.Count -eq 1) 'AS4-only collector adapter is not pinned.'
        $contract = [pscustomobject]@{path=Join-Path $Manifest.repositoryRoot 'tooling/verification-runner/As4OrdinaryContract.ps1';
            bytes=$contractPins[0].bytes;sha256=$contractPins[0].sha256}
        Assert-FileRecord $contract
        . $contract.path
        Assert-As4OrdinaryScopeMode $scope.declaration
        $productProducer = $Manifest.producerManifests.artifacts
        Assert-FileRecord $productProducer
        $productManifest = Json $productProducer.path
        Read-As4OrdinaryBinding -Record $scope.declaration.as4OrdinaryBinding -RepositoryRoot $Manifest.repositoryRoot `
            -Producer $productProducer -ProductAar $productManifest.artifacts.aar -ProductClasses $Manifest.productJar -RequireIntegratedCaller
    } else {
        Read-As4OdfBinding $scope.declaration.as4OdfBinding $Manifest.repositoryRoot
    }
    Require ($binding.productClassesSha256 -ceq $Manifest.productJar.sha256) 'AS4/ODF product classes differ.'
    $activeDefinitions = if ($scope.as4Ordinary) { $binding.definitions } else { Get-As4OdfGroups }
    $definitions = @($activeDefinitions | Where-Object name -CEQ $Spec.group)
    $groups = @($binding.groups | Where-Object name -CEQ $Spec.group)
    Require ($definitions.Count -eq 1 -and $groups.Count -eq 1) 'AS4/ODF group is missing or ambiguous.'
    $record = if ($scope.as4Ordinary) { $scope.declaration.as4OrdinaryBinding } else { $scope.declaration.as4OdfBinding }
    $expected = New-As4OdfSpec $groups[0] $definitions[0] $record.sha256
    Assert-As4OdfSpec $Spec $expected
    $files = if ($scope.as4Ordinary) { @($contract) + @($binding.pins) } else { @($record) }
    return @{ group = $groups[0]; callers = $binding.callers; adapter = $adapter;
        files = @($files) + @($groups[0].fixtures) }
}

function Read-RunnerAsicPublicHostInputs($Spec,$Manifest) {
    Assert-FileRecord $Manifest.runnerRecipe
    $name = 'AsicPublicHostContract.ps1'
    $pins = @((Json $Manifest.runnerRecipe.path).files | Where-Object path -CEQ $name)
    Require ($pins.Count -eq 1) 'The ASiC public host contract adapter must be pinned exactly once.'
    $adapter = [pscustomobject]@{
        path = Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$name"
        bytes = $pins[0].bytes
        sha256 = $pins[0].sha256
    }
    Assert-FileRecord $adapter
    . $adapter.path
    $context = Read-AsicPublicHostContract $Spec $Manifest.repositoryRoot
    $context.adapter = $adapter
    return $context
}

function Read-CanonicalWireDefaultsContract([string]$RepositoryRoot) {
    $relative = 'verification/src/canonicalwire/contract.json'
    $caller = 'verification/src/canonicalwire/kotlin/kotlinxmlsigner/verification/canonicalwire/CanonicalWireDefaults.kt'
    $path = Join-Path $RepositoryRoot $relative
    $digest = 'cd96a8eff6e56cdd449822bd0c913903ef640a6dba2aa58c292b03a401a4318b'
    Require ((Hash $path) -ceq $digest) 'The reviewed canonical wire contract differs.'
    $definition = Json $path
    $ids = @(1..7 | ForEach-Object { 'CWIRE{0:D3}' -f $_ })
    $source = $definition.source
    $actual = Get-Item -LiteralPath (Join-Path $RepositoryRoot $caller) -Force
    Require ($definition.schema -ceq 'canonical-wire-defaults-contract-v1' -and
        $definition.matrix -ceq 'canonical-wire-defaults-v1' -and
        ($definition.cases.id -join '|') -ceq ($ids -join '|') -and
        @($definition.cases | Where-Object { $_.status -cne 'PASS' -or
            [string]::IsNullOrWhiteSpace($_.observation) }).Count -eq 0 -and
        $source.path -ceq $caller -and $actual -is [IO.FileInfo] -and
        !($actual.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        $source.bytes -eq $actual.Length -and $source.sha256 -ceq (Hash $actual.FullName)) 'Canonical wire cases or caller bytes differ.'
    $spec = [ordered]@{
        group = 'canonicalWireDefaults7'; matrix = $definition.matrix
        entrypoint = 'kotlinxmlsigner.verification.canonicalwire.CanonicalWireDefaults'
        pool = 'public'; callerRuntimeProfile = 'legacy'; argumentMode = 'EMPTY'; arguments = @()
        expectedNativeExit = 0; expectedAllPassed = $true; collectionProtocol = 'CANONICAL_WIRE_ORDERED_NATIVE_ROWS'
        matrixFile = [ordered]@{path = $relative; bytes = (Get-Item -LiteralPath $path).Length; sha256 = $digest}
        matrixSha256 = $digest
        populations = @([ordered]@{label = 'cases'; count = $ids.Count; ids = $ids})
    }
    return @{spec = $spec; source = $source}
}

function Read-SoapPublicPolicyContract([string]$RepositoryRoot) {
    $relative = 'verification/src/soappolicy/contract.json'
    $caller = 'verification/src/soappolicy/kotlin/kotlinxmlsigner/qualification/soap/policy/SoapPolicyConsumer.kt'
    $path = Join-Path $RepositoryRoot $relative
    $digest = 'e13d2e530f48d5bab57ec8b80dbc49b214747c74fe6bc5b15e0394ce9f898b4e'
    Require ((Hash $path) -ceq $digest) 'The reviewed SOAP public policy contract differs.'
    $definition = Json $path
    $ids = @(1..9 | ForEach-Object { 'SPOL{0:D3}' -f $_ })
    $source = $definition.source
    $actual = Get-Item -LiteralPath (Join-Path $RepositoryRoot $caller) -Force
    Require ($definition.schema -ceq 'soap-public-policy-contract-v1' -and
        $definition.matrix -ceq 'soap-public-policy-v1' -and
        ($definition.cases.id -join '|') -ceq ($ids -join '|') -and
        @($definition.cases | Where-Object { $_.status -cne 'PASS' -or
            [string]::IsNullOrWhiteSpace($_.observation) }).Count -eq 0 -and
        ($definition.arguments.name -join '|') -ceq 'signer.spki|current.pk8' -and
        $source.path -ceq $caller -and $actual -is [IO.FileInfo] -and
        !($actual.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        $source.bytes -eq $actual.Length -and $source.sha256 -ceq (Hash $actual.FullName)) 'SOAP public policy cases or caller differ.'
    $spec = [ordered]@{
        group = 'soapPublicPolicy9'; matrix = $definition.matrix
        entrypoint = 'kotlinxmlsigner.qualification.soap.policy.SoapPolicyConsumer'
        pool = 'public'; callerRuntimeProfile = 'legacy'; argumentMode = 'EXACT_SOAP_POLICY_KEY_FILES'; arguments = @()
        expectedNativeExit = 0; expectedAllPassed = $true; collectionProtocol = 'SOAP_POLICY_ORDERED_NATIVE_ROWS'
        matrixFile = [ordered]@{path = $relative; bytes = (Get-Item -LiteralPath $path).Length; sha256 = $digest}
        matrixSha256 = $digest
        populations = @([ordered]@{label = 'cases'; count = $ids.Count; ids = $ids})
    }
    return @{spec = $spec; source = $source; arguments = $definition.arguments; fixtureManifestSha256 = $definition.fixtureManifestSha256}
}

function Read-SoapPublicPolicyInputs($Spec, $Manifest) {
    $context = Read-SoapPublicPolicyContract $Manifest.repositoryRoot
    Require (($Spec | ConvertTo-Json -Depth 30 -Compress) -ceq
        ($context.spec | ConvertTo-Json -Depth 30 -Compress)) 'SOAP public policy registry group differs.'
    Require ($Manifest.productJar.sha256 -ceq 'fd3078a8b5343baf3a51cdb3bb2ac2c472d3eded42dded3b3e3697be433b5475') 'SOAP public policy product classes differ.'
    Assert-FileRecord $Manifest.runnerRecipe
    $recipe = Json $Manifest.runnerRecipe.path
    $runnerRoot = Join-Path $Manifest.repositoryRoot 'tooling/verification-runner'
    foreach ($name in 'SoapArtMatrixContract.ps1','PublicProfileContract.ps1') {
        $pins = @($recipe.files | Where-Object path -CEQ $name)
        Require ($pins.Count -eq 1) 'SOAP public policy fixture adapter is not uniquely pinned.'
        Assert-FileRecord ([pscustomobject]@{path=Join-Path $runnerRoot $name; bytes=$pins[0].bytes; sha256=$pins[0].sha256})
    }
    . (Join-Path $runnerRoot 'SoapArtMatrixContract.ps1')
    $manifestRecord = $Manifest.soapArtMatrixManifest
    Assert-FileRecord $manifestRecord
    $origin = Read-SoapArtOriginalMatrix $manifestRecord.path
    Require ($origin.record.path -ceq $manifestRecord.path -and $origin.record.bytes -eq $manifestRecord.bytes -and
        $origin.record.sha256 -ceq $manifestRecord.sha256 -and
        $origin.record.sha256 -ceq $context.fixtureManifestSha256) 'SOAP public policy fixture manifest differs.'
    $root = Get-Item -LiteralPath $origin.assetRoot -Force
    Require ($root -is [IO.DirectoryInfo] -and !($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Unexpected SOAP public policy fixture root.'
    $files = @(foreach ($expected in $context.arguments) {
        $path = Join-Path $root.FullName $expected.name
        $matches = @($origin.matrix.assets | Where-Object assetPath -CEQ $expected.name)
        Require ($matches.Count -eq 1 -and $matches[0].path -ceq $path -and
            $matches[0].bytes -eq $expected.bytes -and $matches[0].sha256 -ceq $expected.sha256) 'SOAP public policy fixture registration differs.'
        $file = Get-Item -LiteralPath $path -Force
        Require ($file -is [IO.FileInfo] -and !($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Unexpected SOAP public policy fixture file.'
        Assert-FileRecord ([pscustomobject]@{path=$path; bytes=$expected.bytes; sha256=$expected.sha256})
        $path
    })
    return $context + @{files=$files}
}

function Initialize-RunnerCoverageRegistry($Manifest, $Registry) {
    $scope = Get-RunnerCoverageScope $Manifest
    Assert-SoapArtMatrixManifest $Manifest $scope
    Assert-ProfilePilotManifest $Manifest $scope
    if (!$scope.opc) { return }
    foreach ($record in @($scope.declaration.registry, $scope.declaration.curation, $scope.declaration.sourceManifest) + @($scope.declaration.baseline)) {
        Assert-FileRecord $record
    }
    Require ($Manifest.registry.path -ieq $scope.declaration.registry.path -and
        $Manifest.registry.sha256 -ceq $scope.declaration.registry.sha256 -and
        $Manifest.testInputs.path -ieq $scope.declaration.curation.path -and
        $Manifest.testInputs.sha256 -ceq $scope.declaration.curation.sha256 -and
        $scope.sourceManifestPath -ieq $scope.declaration.sourceManifest.path) 'Runner manifest does not use the selected OPC scope.'
    $candidate = Json $Manifest.registry.path
    $baseline = Json (Join-Path $Manifest.repositoryRoot 'verification/test-inputs/registry.json')
    Require ($candidate.groups.Count -eq $scope.groups -and $Registry.groups.Count -eq $baseline.groups.Count -and
        $candidate.executableIdsPerEngine -eq $scope.cases -and $candidate.expectedExecutablePass -eq $scope.passing) 'Unexpected expanded registry size.'
    for ($index = 0; $index -lt $baseline.groups.Count; $index++) {
        Require (($baseline.groups[$index] | ConvertTo-Json -Depth 30 -Compress) -ceq
            ($candidate.groups[$index] | ConvertTo-Json -Depth 30 -Compress)) 'Legacy workload changed in the expanded registry.'
    }
    $opc = $candidate.groups[$baseline.groups.Count]
    $relativeContract = $scope.opcContract
    $contractPath = Join-Path $Manifest.repositoryRoot $relativeContract
    Require ($opc.group -ceq $scope.opcGroup -and $opc.pool -ceq 'public' -and $opc.callerRuntimeProfile -ceq 'legacy' -and
        $opc.argumentMode -ceq 'OWNED_OPC_WORK_DIRECTORY' -and $opc.collectionProtocol -ceq 'OPC_ORDERED_NATIVE_ROWS' -and
        $opc.matrixFile.path -ceq $relativeContract -and
        $opc.matrixSha256 -ceq $opc.matrixFile.sha256 -and
        (Hash $contractPath) -ceq $opc.matrixSha256 -and $opc.expectedNativeExit -eq 0 -and
        $opc.expectedAllPassed -eq $true -and $opc.populations.Count -eq 1) 'Unexpected public OPC collector contract.'
    $contract = Json $contractPath
    Require ($opc.entrypoint -ceq $contract.entrypoint -and $opc.matrix -ceq $contract.matrix -and
        $opc.populations[0].label -ceq 'cases' -and $opc.populations[0].ids.Count -eq $scope.opcCases -and
        ($opc.populations[0].ids -join '|') -ceq ($contract.cases.id -join '|')) 'OPC cases differ from the pinned contract.'
    if ($scope.supplementalOpc) {
        Require ($opc.deterministicInputs.Count -eq 55 -and
            ($opc.deterministicInputs -join '|') -ceq ($contract.deterministicInputs -join '|')) 'OPC deterministic inputs differ from the pinned contract.'
    }
    if ($scope.publicTransforms) {
        $transform = $candidate.groups[$baseline.groups.Count + 1]
        Assert-FileRecord $Manifest.runnerRecipe
        $adapter = Join-Path $Manifest.repositoryRoot 'tooling/verification-runner/TransformPublicContract.ps1'
        $recipe = Json $Manifest.runnerRecipe.path
        $adapterPins = @($recipe.files | Where-Object path -CEQ 'TransformPublicContract.ps1')
        Require ($adapterPins.Count -eq 1 -and $adapterPins[0].bytes -eq (Get-Item -LiteralPath $adapter).Length -and
            $adapterPins[0].sha256 -ceq (Hash $adapter)) 'Public transform contract adapter is not pinned.'
        . $adapter
        $transformContract = Read-TransformPublicContract $transform $Manifest.repositoryRoot
        $null = Get-TransformPublicFixtureRoot $transformContract $Manifest.repositoryRoot
        $curation = Json $Manifest.testInputs.path
        $contractPins = @($curation.files | Where-Object path -CEQ $transform.matrixFile.path)
        Require ($contractPins.Count -eq 1 -and $contractPins[0].sha256 -ceq $transform.matrixSha256 -and
            $contractPins[0].bytes -eq (Get-Item -LiteralPath (Join-Path $Manifest.repositoryRoot $transform.matrixFile.path)).Length) 'Public transform contract is not curated.'
        foreach ($fixture in $transformContract.fixtures) {
            $relative = 'verification/test-inputs/public-transforms/' + $fixture.path
            $pins = @($curation.files | Where-Object path -CEQ $relative)
            Require ($pins.Count -eq 1 -and $pins[0].bytes -eq $fixture.bytes -and $pins[0].sha256 -ceq $fixture.sha256) 'Public transform fixture is not curated.'
        }
        $existingIds = @($candidate.groups[0..($baseline.groups.Count)].populations | ForEach-Object ids)
        foreach ($id in $transform.populations[0].ids) {
            Require ($id -cnotin $existingIds) 'Public transform case overlaps the existing workload.'
        }
    }
    if ($scope.publicCertificate) {
        $certificate = $candidate.groups[$baseline.groups.Count + 2]
        $adapterName = 'OpcCertificateContract.ps1'
        $adapter = Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$adapterName"
        $adapterPins = @($recipe.files | Where-Object path -CEQ $adapterName)
        Require ($adapterPins.Count -eq 1 -and $adapterPins[0].bytes -eq (Get-Item -LiteralPath $adapter).Length -and
            $adapterPins[0].sha256 -ceq (Hash $adapter)) 'OPC certificate contract adapter is not pinned.'
        . $adapter
        $certificateContract = Read-OpcCertificateContract $certificate $Manifest.repositoryRoot
        $null = Get-OpcCertificateFixtureRoot $certificateContract $Manifest.repositoryRoot
        $pins = @($curation.files | Where-Object path -CEQ $certificate.matrixFile.path)
        Require ($pins.Count -eq 1 -and $pins[0].sha256 -ceq $certificate.matrixSha256 -and
            $pins[0].bytes -eq $certificate.matrixFile.bytes) 'OPC certificate contract is not curated.'
        foreach ($fixture in $certificateContract.fixtures) {
            $relative = 'verification/test-inputs/public-opc-certificate/' + $fixture.path
            $pins = @($curation.files | Where-Object path -CEQ $relative)
            Require ($pins.Count -eq 1 -and $pins[0].bytes -eq $fixture.bytes -and
                $pins[0].sha256 -ceq $fixture.sha256) 'OPC certificate fixture is not curated.'
        }
        $existingIds = @($candidate.groups[0..($baseline.groups.Count + 1)].populations | ForEach-Object ids)
        foreach ($id in $certificate.populations[0].ids) {
            Require ($id -cnotin $existingIds) 'OPC certificate case overlaps the existing workload.'
        }
    }
    if ($scope.publicManifest) {
        $manifestGroup = $candidate.groups[$baseline.groups.Count + 3]
        $adapterName = 'ManifestPublicContract.ps1'
        $adapter = Join-Path $Manifest.repositoryRoot "tooling/verification-runner/$adapterName"
        $adapterPins = @($recipe.files | Where-Object path -CEQ $adapterName)
        Require ($adapterPins.Count -eq 1 -and $adapterPins[0].bytes -eq (Get-Item -LiteralPath $adapter).Length -and
            $adapterPins[0].sha256 -ceq (Hash $adapter)) 'Public Manifest contract adapter is not pinned.'
        . $adapter
        $manifestContract = Read-ManifestPublicContract $manifestGroup $Manifest.repositoryRoot
        $fixtures = @(Read-ManifestPublicFixtures $manifestContract $Manifest.repositoryRoot)
        $contractPath = Join-Path $Manifest.repositoryRoot $manifestGroup.matrixFile.path
        $records = $fixtures + @(@{path = $contractPath; bytes = $manifestGroup.matrixFile.bytes; sha256 = $manifestGroup.matrixSha256})
        foreach ($record in $records) {
            $relative = [IO.Path]::GetRelativePath($Manifest.repositoryRoot, $record.path).Replace([char]92, [char]47)
            $pins = @($curation.files | Where-Object path -CEQ $relative)
            Require ($pins.Count -eq 1 -and $pins[0].bytes -eq $record.bytes -and $pins[0].sha256 -ceq $record.sha256) 'Public Manifest input is not curated.'
        }
        $existingIds = @($candidate.groups[0..($baseline.groups.Count + 2)].populations | ForEach-Object ids)
        foreach ($id in $manifestGroup.populations[0].ids) {
            Require ($id -cnotin $existingIds) 'Public Manifest case overlaps the existing workload.'
        }
    }
    if ($scope.publicOpcPositive) {
        $positive = $candidate.groups[$baseline.groups.Count + 4]
        $adapter = Join-Path $Manifest.repositoryRoot 'tooling/verification-runner/OpcPositiveContract.ps1'
        $adapterPin = @($recipe.files | Where-Object path -CEQ 'OpcPositiveContract.ps1')
        Require ($adapterPin.Count -eq 1 -and $adapterPin[0].bytes -eq (Get-Item -LiteralPath $adapter).Length -and
            $adapterPin[0].sha256 -ceq (Hash $adapter)) 'OPC interoperability contract adapter is not pinned.'
        . $adapter
        $contract = Read-OpcPositiveContract $positive $Manifest.repositoryRoot
        $fixtures = @(Read-OpcPositiveFixtures $contract $Manifest.repositoryRoot)
        $contractPath = Join-Path $Manifest.repositoryRoot $positive.matrixFile.path
        $records = $fixtures + @(@{path = $contractPath; bytes = $positive.matrixFile.bytes; sha256 = $positive.matrixSha256})
        foreach ($record in $records) {
            $relative = [IO.Path]::GetRelativePath($Manifest.repositoryRoot, $record.path).Replace([char]92, [char]47)
            $pins = @($curation.files | Where-Object path -CEQ $relative)
            Require ($pins.Count -eq 1 -and $pins[0].bytes -eq $record.bytes -and $pins[0].sha256 -ceq $record.sha256) 'OPC interoperability input is not curated.'
        }
        $existingIds = @($candidate.groups[0..($baseline.groups.Count + 3)].populations | ForEach-Object ids)
        foreach ($id in $positive.populations[0].ids) {
            Require ($id -cnotin $existingIds) 'OPC interoperability case overlaps the existing workload.'
        }
    }
    $Registry.groups += $opc
    if ($scope.publicTransforms) { $Registry.groups += $transform }
    if ($scope.publicCertificate) { $Registry.groups += $certificate }
    if ($scope.publicManifest) { $Registry.groups += $manifestGroup }
    if ($scope.publicOpcPositive) { $Registry.groups += $positive }
    if ($scope.publicXades) {
        $adapter = Join-Path $Manifest.repositoryRoot 'tooling/verification-runner/XadesPublicContract.ps1'
        $pins = @($recipe.files | Where-Object path -CEQ 'XadesPublicContract.ps1')
        Require ($pins.Count -eq 1 -and $pins[0].bytes -eq (Get-Item -LiteralPath $adapter).Length -and
            $pins[0].sha256 -ceq (Hash $adapter)) 'Public XAdES contract adapter is not pinned.'
        $shared = Join-Path $Manifest.repositoryRoot 'tooling/verification-runner/PublicProfileContract.ps1'
        $sharedPin = @($recipe.files | Where-Object path -CEQ 'PublicProfileContract.ps1')
        Require ($sharedPin.Count -eq 1 -and $sharedPin[0].bytes -eq (Get-Item -LiteralPath $shared).Length -and
            $sharedPin[0].sha256 -ceq (Hash $shared)) 'Shared profile contract adapter is not pinned.'
        . $adapter
        $orderedGroups = @(
            'xadesSigningCertificateDigest12', 'xadesSigningCertificateReference8',
            'xadesTimestampValidationMaterial24', 'xadesTimestampDiscovery6'
        )
        $xadesGroups = @($candidate.groups | Select-Object -Skip $Registry.groups.Count -First $orderedGroups.Count)
        Require (($xadesGroups.group -join '|') -ceq ($orderedGroups -join '|')) 'Public XAdES workload order differs.'
        $allIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($id in @($Registry.groups.populations | ForEach-Object ids)) { $null = $allIds.Add($id) }
        foreach ($group in $xadesGroups) {
            $contract = Read-XadesPublicContract $group $Manifest.repositoryRoot
            $inputRecords = @(Read-XadesPublicFixtures $contract $Manifest.repositoryRoot)
            $inputRecords += @{ path = Join-Path $Manifest.repositoryRoot $group.matrixFile.path
                bytes = $group.matrixFile.bytes; sha256 = $group.matrixSha256 }
            foreach ($record in $inputRecords) {
                $relative = [IO.Path]::GetRelativePath($Manifest.repositoryRoot, $record.path).Replace([char]92, [char]47)
                $matches = @($curation.files | Where-Object path -CEQ $relative)
                Require ($matches.Count -eq 1 -and $matches[0].bytes -eq $record.bytes -and
                    $matches[0].sha256 -ceq $record.sha256) 'Public XAdES input is not curated.'
            }
            foreach ($id in $group.populations[0].ids) {
                Require ($allIds.Add($id)) 'Public XAdES case overlaps the existing workload.'
            }
        }
        $Registry.groups += $xadesGroups
    }
    if ($scope.publicSaml) {
        $adapter = Join-Path $Manifest.repositoryRoot 'tooling/verification-runner/SamlPublicContract.ps1'
        $pins = @($recipe.files | Where-Object path -CEQ 'SamlPublicContract.ps1')
        Require ($pins.Count -eq 1 -and $pins[0].bytes -eq (Get-Item -LiteralPath $adapter).Length -and
            $pins[0].sha256 -ceq (Hash $adapter)) 'Public SAML contract adapter is not pinned.'
        . $adapter
        $group = $candidate.groups[$Registry.groups.Count]
        $contract = Read-SamlPublicContract $group $Manifest.repositoryRoot
        $inputRecords = @(Read-SamlPublicFixtures $contract $Manifest.repositoryRoot)
        $inputRecords += @{ path = Join-Path $Manifest.repositoryRoot $group.matrixFile.path
            bytes = $group.matrixFile.bytes; sha256 = $group.matrixSha256 }
        foreach ($record in $inputRecords) {
            $relative = [IO.Path]::GetRelativePath($Manifest.repositoryRoot, $record.path).Replace([char]92, [char]47)
            $matches = @($curation.files | Where-Object path -CEQ $relative)
            Require ($matches.Count -eq 1 -and $matches[0].bytes -eq $record.bytes -and
                $matches[0].sha256 -ceq $record.sha256) 'Public SAML input is not curated.'
        }
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'Public SAML case overlaps the existing workload.'
        }
        $Registry.groups += $group
    }
    if ($scope.publicOpcBranches) {
        $adapter = Join-Path $Manifest.repositoryRoot 'tooling/verification-runner/OpcBranchContract.ps1'
        $pins = @($recipe.files | Where-Object path -CEQ 'OpcBranchContract.ps1')
        Require ($pins.Count -eq 1 -and $pins[0].bytes -eq (Get-Item -LiteralPath $adapter).Length -and
            $pins[0].sha256 -ceq (Hash $adapter)) 'Public OPC branch contract adapter is not pinned.'
        . $adapter
        $group = $candidate.groups[$Registry.groups.Count]
        $contract = Read-OpcBranchContract $group $Manifest.repositoryRoot
        $inputRecords = @(Read-OpcBranchFixtures $contract $Manifest.repositoryRoot)
        $inputRecords += @{path = Join-Path $Manifest.repositoryRoot $group.matrixFile.path
            bytes = $group.matrixFile.bytes; sha256 = $group.matrixSha256}
        foreach ($record in $inputRecords) {
            $relative = [IO.Path]::GetRelativePath($Manifest.repositoryRoot, $record.path).Replace([char]92, [char]47)
            $matches = @($curation.files | Where-Object path -CEQ $relative)
            Require ($matches.Count -eq 1 -and $matches[0].bytes -eq $record.bytes -and
                $matches[0].sha256 -ceq $record.sha256) 'Public OPC branch input is not curated.'
        }
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'Public OPC branch case overlaps the existing workload.'
        }
        $Registry.groups += $group
    }
    if ($scope.publicSoapArtMatrix) {
        $adapter = Join-Path $Manifest.repositoryRoot 'tooling/verification-runner/SoapArtMatrixContract.ps1'
        $pins = @($recipe.files | Where-Object path -CEQ 'SoapArtMatrixContract.ps1')
        Require ($pins.Count -eq 1 -and $pins[0].bytes -eq (Get-Item -LiteralPath $adapter).Length -and
            $pins[0].sha256 -ceq (Hash $adapter)) 'Public SOAP ART matrix contract adapter is not pinned.'
        . $adapter
        $group = $candidate.groups[$Registry.groups.Count]
        Require ($group.matrixSha256 -ceq 'b0a20261fd056c67413e17caa7a71781e9353bc2ce1d6fbacbe49aeba48c7446') 'The reviewed SOAP ART matrix contract differs.'
        $manifestRecord = $Manifest.soapArtMatrixManifest
        $origin = Read-SoapArtOriginalMatrix $manifestRecord.path
        Require ($origin.record.path -ceq $manifestRecord.path -and
            $origin.record.bytes -eq $manifestRecord.bytes -and
            $origin.record.sha256 -ceq $manifestRecord.sha256) 'Original SOAP ART matrix manifest record changed.'
        $contract = Read-SoapArtContract $group $Manifest.repositoryRoot $origin.matrix
        $null = Read-SoapArtFixtures $contract $origin.matrix $origin.assetRoot
        $matches = @($curation.files | Where-Object path -CEQ $group.matrixFile.path)
        Require ($matches.Count -eq 1 -and $matches[0].bytes -eq $group.matrixFile.bytes -and
            $matches[0].sha256 -ceq $group.matrixSha256) 'Public SOAP ART matrix contract is not curated.'
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'Public SOAP ART matrix case overlaps the existing workload.'
        }
        $Registry.groups += $group
    }
    if ($scope.publicProfilePilots) {
        $adapter = Join-Path $Manifest.repositoryRoot 'tooling/verification-runner/ProfilePilotInputs.ps1'
        $pins = @($recipe.files | Where-Object path -CEQ 'ProfilePilotInputs.ps1')
        Require ($pins.Count -eq 1) 'The profile pilot contract adapter is not pinned.'
        Assert-FileRecord ([pscustomobject]@{path=$adapter;bytes=$pins[0].bytes;sha256=$pins[0].sha256})
        . $adapter
        $record = $Manifest.profilePilotManifest
        $binding = Read-ProfilePilotInputs $record.path $record.sha256 $Manifest.repositoryRoot
        foreach ($groupName in 'xpathBounded8','samlLayout12','xadesTimestampRepresentation10') {
            $group = $candidate.groups[$Registry.groups.Count]
            Require ($group.group -ceq $groupName) 'Unexpected private profile pilot registry order.'
            $null = Read-ProfilePilotContract $group $Manifest.repositoryRoot $binding
            $matches = @($curation.files | Where-Object path -CEQ $group.matrixFile.path)
            Require ($matches.Count -eq 1 -and $matches[0].bytes -eq $group.matrixFile.bytes -and
                $matches[0].sha256 -ceq $group.matrixSha256) 'The private profile pilot contract is not curated.'
            foreach ($id in $group.populations[0].ids) {
                Require ($allIds.Add($id)) 'The private profile pilot case overlaps an existing workload.'
            }
            $Registry.groups += $group
        }
    }
    if ($scope.internalSignatureLimits) {
        $group = $candidate.groups[$Registry.groups.Count]
        $definition = Read-SignatureLimitConstructorContract $Manifest.repositoryRoot
        Assert-SignatureLimitConstructorSpec $group $definition
        foreach ($record in $definition.files) {
            $relative = [IO.Path]::GetRelativePath($Manifest.repositoryRoot, $record.path).Replace([char]92, [char]47)
            $matches = @($curation.files | Where-Object path -CEQ $relative)
            Require ($matches.Count -eq 1 -and $matches[0].bytes -eq $record.bytes -and
                $matches[0].sha256 -ceq $record.sha256) 'Signature constructor input is not curated.'
        }
        $sourceManifest = Json $scope.sourceManifestPath
        $caller = @($sourceManifest.sources | Where-Object path -CEQ $definition.sourcePath)
        $pool = @($sourceManifest.pools | Where-Object name -CEQ 'internal')
        Require ($caller.Count -eq 1 -and $caller[0].pool -ceq 'internal' -and
            $caller[0].sha256 -ceq $definition.files[1].sha256 -and
            $pool.Count -eq 1 -and $pool[0].friendRequired -eq $true) 'Signature constructor caller must use the pinned friend pool.'
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'A signature constructor case overlaps the existing workload.'
        }
        $Registry.groups += $group
    }
    if ($scope.publicAsicHost) {
        $group = $candidate.groups[$Registry.groups.Count]
        $context = Read-RunnerAsicPublicHostInputs $group $Manifest
        foreach ($record in $context.files) {
            $relative = [IO.Path]::GetRelativePath($Manifest.repositoryRoot, $record.path).Replace([char]92, [char]47)
            $matches = @($curation.files | Where-Object path -CEQ $relative)
            Require ($matches.Count -eq 1 -and $matches[0].bytes -eq $record.bytes -and
                $matches[0].sha256 -ceq $record.sha256) 'The ASiC public host input is not curated.'
        }
        $sourceManifest = Json $scope.sourceManifestPath
        $pool = @($sourceManifest.pools | Where-Object name -CEQ 'public')
        Require ($pool.Count -eq 1 -and $pool[0].friendRequired -is [bool] -and !$pool[0].friendRequired) 'The ASiC host requires the existing public pool.'
        foreach ($record in $context.contract.callers) {
            $caller = @($sourceManifest.sources | Where-Object path -CEQ $record.path)
            Require ($caller.Count -eq 1 -and $caller[0].pool -ceq 'public' -and
                $caller[0].sha256 -ceq $record.sha256) 'The ASiC host caller is not the pinned public source.'
        }
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'The ASiC public host case overlaps an existing workload.'
        }
        $Registry.groups += $group
    }
    if ($scope.publicSoapTokenSelection) {
        $group = $candidate.groups[$Registry.groups.Count]
        $binding = Read-CollectorSoapTokenInputs $group $Manifest
        $records = @([pscustomobject]@{
            path = Join-Path $Manifest.repositoryRoot $group.matrixFile.path
            bytes = $group.matrixFile.bytes; sha256 = $group.matrixSha256
        }) + $binding.fixtures
        foreach ($record in $records) {
            $relative = [IO.Path]::GetRelativePath($Manifest.repositoryRoot, $record.path).Replace([char]92, [char]47)
            $matches = @($curation.files | Where-Object path -CEQ $relative)
            Require ($matches.Count -eq 1 -and $matches[0].bytes -eq $record.bytes -and
                $matches[0].sha256 -ceq $record.sha256) 'SOAP token input is not curated.'
        }
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'A SOAP token case overlaps the existing workload.'
        }
        $Registry.groups += $group
    }
    if ($scope.fiscalExpanded) {
        $group = $candidate.groups[$Registry.groups.Count]
        $fiscalContext = Read-RunnerFiscalExpandedInputs $group $Manifest
        $fiscalSources = Json $scope.sourceManifestPath
        foreach ($caller in $fiscalContext.binding.callers) {
            $curatedCaller = @($fiscalSources.sources | Where-Object path -CEQ $caller.path)
            Require ($curatedCaller.Count -eq 1 -and $curatedCaller[0].pool -ceq $caller.pool -and
                $curatedCaller[0].sha256 -ceq $caller.sha256) 'Fiscal source pool or bytes differ.'
        }
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'Fiscal case identifier overlaps the inherited registry.'
        }
        $Registry.groups += $group
    }
    if ($scope.as4Pools) {
        $as4OdfNames = if ($scope.as4Ordinary) { @('as4PublicEnvelope9','as4MultipartOrdinary11') } else {
            @('as4PublicEnvelope9','as4MultipartInternal13','odfPublicConformance22',
                'odfInternalSignatureLimits5','odfPublicPositive3','odfPublicBounds2')
        }
        $as4OdfSources = Json $scope.sourceManifestPath
        foreach ($groupName in $as4OdfNames) {
            $group = $candidate.groups[$Registry.groups.Count]
            Require ($group.group -ceq $groupName) 'AS4/ODF registry group order differs.'
            $context = Read-RunnerAs4OdfInputs $group $Manifest
            foreach ($caller in $context.callers) {
                $matching = @($as4OdfSources.sources | Where-Object path -CEQ $caller.path)
                Require ($matching.Count -eq 1 -and $matching[0].pool -ceq $caller.pool -and
                    $matching[0].sha256 -ceq $caller.sha256) 'AS4/ODF source pool or bytes differ.'
            }
            foreach ($id in $group.populations[0].ids) {
                Require ($allIds.Add($id)) 'AS4/ODF case identifier overlaps an inherited workload.'
            }
            $Registry.groups += $group
        }
    }
    if ($scope.dpsPublic) {
        $group = $candidate.groups[$Registry.groups.Count]
        $dps = Read-RunnerDpsCoverageInputs $group $Manifest
        $manifestSources = Json $scope.sourceManifestPath
        foreach ($caller in $dps.binding.callers) {
            $matching = @($manifestSources.sources | Where-Object path -CEQ $caller.path)
            Require ($matching.Count -eq 1 -and $matching[0].pool -ceq 'public' -and
                $matching[0].sha256 -ceq $caller.sha256) 'DPS public caller differs.'
        }
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'DPS case identifier overlaps an inherited group.'
        }
        $Registry.groups += $group
    }
    if ($scope.esocialPublic) {
        $group = $candidate.groups[$Registry.groups.Count]
        $esocial = Read-RunnerEsocialCoverageInputs $group $Manifest
        $manifestSources = Json $scope.sourceManifestPath
        foreach ($caller in $esocial.binding.callers) {
            $matching = @($manifestSources.sources | Where-Object path -CEQ $caller.path)
            Require ($matching.Count -eq 1 -and $matching[0].pool -ceq 'public' -and
                $matching[0].sha256 -ceq $caller.sha256) 'eSocial public caller differs.'
        }
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'eSocial case identifier overlaps an inherited group.'
        }
        $Registry.groups += $group
    }
    if ($scope.reinfPublic) {
        $group = $candidate.groups[$Registry.groups.Count]
        $reinf = Read-RunnerReinfCoverageInputs $group $Manifest
        $manifestSources = Json $scope.sourceManifestPath
        foreach ($caller in $reinf.binding.callers) {
            $matching = @($manifestSources.sources | Where-Object path -CEQ $caller.path)
            Require ($matching.Count -eq 1 -and $matching[0].pool -ceq 'public' -and
                $matching[0].sha256 -ceq $caller.sha256) 'Reinf R-1000 public caller differs.'
        }
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'Reinf R-1000 case identifier overlaps an inherited group.'
        }
        $Registry.groups += $group
    }
    if ($scope.odfCreation) {
        $group = $candidate.groups[$Registry.groups.Count]
        $odfCreation = Read-RunnerOdfCreationCoverageInputs $group $Manifest
        $manifestSources = Json $scope.sourceManifestPath
        foreach ($caller in $odfCreation.binding.callers) {
            $matching = @($manifestSources.sources | Where-Object path -CEQ $caller.path)
            Require ($matching.Count -eq 1 -and $matching[0].pool -ceq 'public' -and
                $matching[0].sha256 -ceq $caller.sha256) 'ODF creation public caller differs.'
        }
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'ODF creation case identifier overlaps an inherited group.'
        }
        $Registry.groups += $group
    }
    if ($scope.odfRead) {
        $manifestSources = Json $scope.sourceManifestPath
        foreach ($name in @('odfPublicConformance22','odfInternalSignatureLimits5','odfPublicPositive3','odfPublicBounds2')) {
            $group = $candidate.groups[$Registry.groups.Count]
            Require ($group.group -ceq $name) 'ODF reader group order differs.'
            $context = Read-RunnerOdfReadInputs $group $Manifest
            foreach ($caller in $context.callers) {
                $matching = @($manifestSources.sources | Where-Object path -CEQ $caller.path)
                Require ($matching.Count -eq 1 -and $matching[0].pool -ceq $caller.pool -and
                    $matching[0].sha256 -ceq $caller.sha256) 'ODF reader caller differs.'
            }
            foreach ($id in $group.populations[0].ids) {
                Require ($allIds.Add($id)) 'ODF reader case identifier overlaps an inherited group.'
            }
            $Registry.groups += $group
        }
    }
    if ($scope.fiscalStandalone) {
        $manifestSources = Json $scope.sourceManifestPath
        foreach ($name in 'cte-400','mdfe-300','bpe-100','nf3e-100','nfcom-100') {
            $group = $candidate.groups[$Registry.groups.Count]
            Require ($group.group -ceq "fiscalStandalone-$name") 'Fiscal standalone group order differs.'
            $context = Read-RunnerFiscalStandaloneInputs $group $Manifest
            foreach ($caller in $context.callers) {
                $matching = @($manifestSources.sources | Where-Object path -CEQ $caller.path)
                Require ($matching.Count -eq 1 -and $matching[0].pool -ceq 'public' -and
                    $matching[0].sha256 -ceq $caller.sha256) 'Fiscal standalone public caller differs.'
            }
            foreach ($id in $group.populations[0].ids) {
                Require ($allIds.Add($id)) 'Fiscal standalone case identifier overlaps an inherited group.'
            }
            $Registry.groups += $group
        }
    }
    if ($scope.canonicalWireDefaults) {
        $definition = Read-CanonicalWireDefaultsContract $Manifest.repositoryRoot
        $group = $candidate.groups[$Registry.groups.Count]
        Require (($group | ConvertTo-Json -Depth 30 -Compress) -ceq
            ($definition.spec | ConvertTo-Json -Depth 30 -Compress)) 'Canonical wire registry group differs.'
        foreach ($pin in @($definition.source, $definition.spec.matrixFile)) {
            $curated = @($curation.files | Where-Object path -CEQ $pin.path)
            Require ($curated.Count -eq 1 -and $curated[0].bytes -eq $pin.bytes -and
                $curated[0].sha256 -ceq $pin.sha256) 'Canonical wire input is not curated.'
        }
        $manifestSources = Json $scope.sourceManifestPath
        $callers = @($manifestSources.sources | Where-Object path -CEQ $definition.source.path)
        Require ($callers.Count -eq 1 -and $callers[0].pool -ceq 'public' -and
            $callers[0].sha256 -ceq $definition.source.sha256 -and
            $callers[0].changes.Count -eq 0) 'Canonical wire public caller differs.'
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'Canonical wire identifier overlaps an inherited group.'
        }
        $Registry.groups += $group
    }
    if ($scope.soapPublicPolicy) {
        $group = $candidate.groups[$Registry.groups.Count]
        $definition = Read-SoapPublicPolicyInputs $group $Manifest
        foreach ($pin in @($definition.source, $definition.spec.matrixFile)) {
            $curated = @($curation.files | Where-Object path -CEQ $pin.path)
            Require ($curated.Count -eq 1 -and $curated[0].bytes -eq $pin.bytes -and
                $curated[0].sha256 -ceq $pin.sha256) 'SOAP public policy input is not curated.'
        }
        $manifestSources = Json $scope.sourceManifestPath
        $callers = @($manifestSources.sources | Where-Object path -CEQ $definition.source.path)
        Require ($callers.Count -eq 1 -and $callers[0].pool -ceq 'public' -and
            $callers[0].sha256 -ceq $definition.source.sha256 -and
            $callers[0].changes.Count -eq 0) 'SOAP public policy caller registration differs.'
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'SOAP public policy identifier overlaps an inherited group.'
        }
        $Registry.groups += $group
    }
    if ($scope.fiscalProfile076) {
        $group = $candidate.groups[$Registry.groups.Count]
        $context = Read-RunnerFiscalProfile076Inputs $group $Manifest
        $manifestSources = Json $scope.sourceManifestPath
        foreach ($caller in $context.callers) {
            $matching = @($manifestSources.sources | Where-Object path -CEQ $caller.path)
            $curated = @($curation.files | Where-Object path -CEQ $caller.path)
            Require ($matching.Count -eq 1 -and $matching[0].pool -ceq 'public' -and
                $matching[0].sha256 -ceq $caller.sha256 -and $matching[0].changes.Count -eq 0 -and
                $curated.Count -eq 1 -and $curated[0].sha256 -ceq $caller.sha256 -and
                $curated[0].bytes -eq $caller.bytes) 'Fiscal 076 public caller is not curated.'
        }
        foreach ($id in $group.populations[0].ids) {
            Require ($allIds.Add($id)) 'Fiscal 076 case identifier overlaps an inherited group.'
        }
        $Registry.groups += $group
    }
    $Registry.groupsPerEngine = $scope.groups
    $Registry.executableIdsPerEngine = $scope.cases
    $Registry.expectedExecutablePass = $scope.passing
}

function Read-ContainerResources($Container) {
    $items = [Collections.Generic.List[object]]::new()
    if ($Container.kind -ceq 'DIRECTORY') {
        Require (Test-Path -LiteralPath $Container.path -PathType Container) 'Caller directory is missing.'
        foreach ($file in Get-ChildItem -LiteralPath $Container.path -Recurse -File) {
            $items.Add([pscustomobject]@{ resource = [IO.Path]::GetRelativePath($Container.path, $file.FullName).Replace('\', '/'); sha256 = Hash $file.FullName; bytes = $file.Length })
        }
    } elseif ($Container.kind -ceq 'JAR') {
        Assert-FileRecord $Container
        $zip = [IO.Compression.ZipFile]::OpenRead($Container.path)
        try {
            foreach ($entry in $zip.Entries) {
                if ($entry.FullName.EndsWith('/', [StringComparison]::Ordinal)) { continue }
                $stream = $entry.Open()
                try { $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant() } finally { $stream.Dispose() }
                $items.Add([pscustomobject]@{ resource = $entry.FullName; sha256 = $hash; bytes = $entry.Length })
            }
        } finally { $zip.Dispose() }
    } else { throw 'Unknown caller container kind.' }
    return $items.ToArray()
}

function Get-CallerAs4Selection($Manifest) {
    $legacy = ($null -ne (Get-DeclaredCoverageScopeKey $Manifest 'as4OdfCollector')) -and $Manifest.as4OdfCollector -eq $true
    $ordinary = $null -ne (Get-DeclaredCoverageScopeKey $Manifest 'as4OrdinaryCollector')
    if ($ordinary -and ($Manifest.as4OrdinaryCollector -isnot [bool] -or !$Manifest.as4OrdinaryCollector -or $legacy)) {
        throw 'Invalid AS4-only caller selection.'
    }
    @{legacy=$legacy;ordinary=$ordinary;pools=($legacy -or $ordinary)}
}

function Get-CallerFiscalStandaloneSelection($Manifest) {
    if ($null -eq (Get-DeclaredCoverageScopeKey $Manifest 'fiscalStandaloneCollector')) { return $false }
    if ($Manifest.fiscalStandaloneCollector -isnot [bool] -or !$Manifest.fiscalStandaloneCollector) {
        throw 'Invalid fiscal standalone caller selection.'
    }
    return $true
}

function Get-CallerFiscalProfile076Selection($Manifest) {
    if ($null -eq (Get-DeclaredCoverageScopeKey $Manifest 'fiscalProfile076Collector')) { return $false }
    if ($Manifest.fiscalProfile076Collector -isnot [bool] -or !$Manifest.fiscalProfile076Collector) {
        throw 'Invalid fiscal 076 caller selection.'
    }
    return $true
}

function Get-ClosedCallerPoolNames([bool]$As4Odf) {
    @('internal','public','ecdsa-codec','ecdsa-engine-paired','enveloping','detached','multireference','multisignature')
    if ($As4Odf) { @('as4-bridge','as4-transport') }
}

function Get-ClosedCallerProfiles([bool]$As4Odf) {
    $profiles = [ordered]@{
        legacy = @('internal','public','ecdsa-codec','ecdsa-engine-paired')
        enveloping = @('enveloping'); detached = @('detached'); multireference = @('multireference')
        multisignature = @('multisignature')
    }
    if ($As4Odf) { $profiles['as4-multipart'] = @('as4-transport','as4-bridge') }
    return $profiles
}

function Assert-ClosedCallerProfiles($Profiles, [bool]$As4Odf) {
    $expected = Get-ClosedCallerProfiles $As4Odf
    $names = if ($Profiles -is [Collections.IDictionary]) { @($Profiles.psbase.Keys) } else { @($Profiles.PSObject.Properties.Name) }
    if ((@($names | Sort-Object -CaseSensitive) -join '|') -cne (@($expected.Keys | Sort-Object -CaseSensitive) -join '|')) {
        throw 'Missing, extra or duplicate IDs.'
    }
    foreach ($name in $expected.Keys) {
        if (($Profiles.$name -join '|') -cne ($expected[$name] -join '|')) { throw 'Missing, extra or duplicate IDs.' }
    }
}

function Get-CallerRuntimePools([string]$Profile) {
    $profiles = $runnerInputs.callerRuntimeProfiles
    $scope = Get-RunnerCoverageScope $runnerInputs
    Assert-ClosedCallerProfiles $profiles $scope.as4Pools
    Require ($Profile -cin (Get-ClosedCallerProfiles $scope.as4Pools).Keys) 'Unknown caller runtime profile.'
    foreach ($name in $profiles.$Profile) {
        $matches = @($runnerInputs.callerPools | Where-Object name -CEQ $name)
        Require ($matches.Count -eq 1) 'Caller runtime profile member is absent or ambiguous.'
        $matches[0]
    }
}

function Assert-CallerRuntimeProfiles($Groups, $Owned) {
    $scope = Get-RunnerCoverageScope $runnerInputs
    SameIds @($runnerInputs.callerPools | ForEach-Object name) @(Get-ClosedCallerPoolNames $scope.as4Pools) $false
    if ($scope.as4Pools) {
        $bridge = @($runnerInputs.callerPools | Where-Object name -CEQ 'as4-bridge')[0]
        $transport = @($runnerInputs.callerPools | Where-Object name -CEQ 'as4-transport')[0]
        Require ($bridge.kind -ceq 'JAR' -and $bridge.friend -is [bool] -and $bridge.friend -and
            $transport.kind -ceq 'DIRECTORY' -and $transport.friend -is [bool] -and !$transport.friend) 'AS4 bridge or transport origin differs.'
    }
    foreach ($profile in (Get-ClosedCallerProfiles $scope.as4Pools).Keys) {
        $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($pool in @(Get-CallerRuntimePools $profile)) {
            foreach ($resource in $pool.resources) {
                if (!$resource.resource.EndsWith('.class', [StringComparison]::Ordinal)) { continue }
                Require (!$Owned.ContainsKey($resource.resource) -and $names.Add($resource.resource)) 'Caller shadows product or another caller container within its runtime profile.'
            }
        }
    }
    foreach ($group in $Groups) {
        $expectedProfile = if (($scope.as4Odf -and $group.group -ceq 'as4MultipartInternal13') -or
            ($scope.as4Ordinary -and $group.group -ceq 'as4MultipartOrdinary11')) { 'as4-multipart' } elseif ($group.group -ceq 'enveloping92') { 'enveloping' } elseif ($group.group -ceq 'detached192') { 'detached' } elseif ($group.group -ceq 'multireference88') { 'multireference' } elseif ($group.group -ceq 'append42') { 'multisignature' } else { 'legacy' }
        Require ($group.callerRuntimeProfile -ceq $expectedProfile) 'Collector runtime profile differs from its closed group.'
        $null = @(Get-CallerRuntimePools $group.callerRuntimeProfile)
    }
}

function Assert-CallerSourceMembership($Manifest, $Scope = @{ memberships = 261; sources = 257 }) {
    Require ($Manifest.sources.Count -eq $Scope.memberships -and @($Manifest.sources.path | Sort-Object -Unique -CaseSensitive).Count -eq $Scope.sources) 'Curated source membership/unique counts differ.'
    $sharedSource = 'verification/src/main/kotlin/kotlinxmlsigner/privatefixtures/ecengine/PairedFixtureKeys.kt'
    foreach ($groupedSource in @($Manifest.sources | Group-Object path -CaseSensitive)) {
        if ($groupedSource.Count -eq 1) { continue }
        Require ($groupedSource.Name -ceq $sharedSource -and $groupedSource.Count -eq 5) 'Unexpected source shared between caller pools.'
        SameIds @($groupedSource.Group.pool) @('ecdsa-engine-paired', 'enveloping', 'detached', 'multireference', 'multisignature') $false
        Require (@($groupedSource.Group.sha256 | Sort-Object -Unique -CaseSensitive).Count -eq 1) 'Shared key-loader source bytes differ.'
    }
}

function Assert-CreationProbeInvocations($Shared, [string[]]$Classpath, $Java, [string]$SocketDirectory) {
    function Probe-Require([bool]$Condition, [string]$Code) { if (!$Condition) { throw $Code } }
    function Probe-Record($Record) {
        Probe-Require ($Record.path -is [string] -and [IO.Path]::IsPathFullyQualified($Record.path) -and $Record.sha256 -cmatch '^[a-f0-9]{64}$' -and $Record.bytes -gt 0) 'CREATION_PROBE_FILE_IDENTITY'
        Probe-Require ((Get-Item -LiteralPath $Record.path).Length -eq $Record.bytes -and (Get-FileHash -LiteralPath $Record.path -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $Record.sha256) 'CREATION_PROBE_FILE_CHANGED'
    }
    $comparer = if ($IsWindows) { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal }
    function Probe-SamePath([string]$Left, [string]$Right) { $comparer.Equals([IO.Path]::GetFullPath($Left), [IO.Path]::GetFullPath($Right)) }
    Probe-Record $Shared; Probe-Record $Java
    Probe-Require ($Shared.probes.Count -eq 2) 'CREATION_PROBE_PAIR_REQUIRED'
    $directories = [Collections.Generic.HashSet[string]]::new($comparer)
    $invocationFiles = [Collections.Generic.HashSet[string]]::new($comparer)
    foreach ($probe in $Shared.probes) {
        $directory = [IO.Path]::GetFullPath($probe.directory)
        $dataDirectory = [IO.Path]::GetFullPath($probe.dataDirectory)
        Probe-Require ($directories.Add($directory) -and (Probe-SamePath $dataDirectory (Join-Path $directory 'data'))) 'CREATION_PROBE_INVOCATION_DUPLICATE'
        foreach ($name in @('launch','processReceipt','argumentFile','canonicalArgumentFile','stdout','stderr','data','context')) { Probe-Record $probe.$name }
        foreach ($pair in @(@('launch','java/launch.json'),@('processReceipt','java/result.json'),@('argumentFile','java.args'),@('stdout','java/stdout.log'),@('stderr','java/stderr.log'),@('data','data/common-data.tsv'),@('context','data/process.properties'))) {
            $path = [IO.Path]::GetFullPath($probe.($pair[0]).path)
            Probe-Require ((Probe-SamePath $path (Join-Path $directory $pair[1])) -and $invocationFiles.Add($path)) 'CREATION_PROBE_INVOCATION_DUPLICATE'
        }
        Probe-Require ($probe.data.sha256 -ceq $Shared.sha256 -and $probe.data.bytes -eq $Shared.bytes -and $probe.argumentFile.sha256 -ceq $probe.canonicalArgumentFile.sha256 -and $probe.argumentFile.bytes -eq $probe.canonicalArgumentFile.bytes) 'CREATION_PROBE_DATA_OR_ARGUMENTS_CHANGED'
        $process = Get-Content -LiteralPath $probe.processReceipt.path -Raw | ConvertFrom-Json
        $launch = Get-Content -LiteralPath $probe.launch.path -Raw | ConvertFrom-Json
        Probe-Require ($process.passed -is [bool] -and $process.passed -and $process.nativeExit -eq 0 -and $process.exited -is [bool] -and $process.exited -and $process.timedOut -is [bool] -and !$process.timedOut -and $process.warnings.Count -eq 0 -and $process.pid -gt 0 -and $process.pid -eq $launch.pid) 'CREATION_PROBE_NATIVE_OUTCOME'
        Probe-Record $launch.executable
        Probe-Require ((Probe-SamePath $launch.executable.path $Java.path) -and $launch.executable.sha256 -ceq $Java.sha256 -and $launch.deadlineSeconds -eq 120 -and $launch.arguments.Count -eq 1 -and $launch.arguments[0].StartsWith('@',[StringComparison]::Ordinal) -and (Probe-SamePath $launch.arguments[0].Substring(1) $probe.argumentFile.path)) 'CREATION_PROBE_LAUNCH_CHANGED'
        $expected = @('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',($Classpath -join [IO.Path]::PathSeparator),'kotlinxmlsigner.privatefixtures.creationfixture.DeterministicRsaFixtureProbe')
        Probe-Require ($probe.arguments.Count -eq 6) 'CREATION_PROBE_PROGRAM_OR_DATA_DIRECTORY'
        for ($index=0; $index -lt $expected.Count; $index++) { Probe-Require ($probe.arguments[$index] -ceq $expected[$index]) 'CREATION_PROBE_PROGRAM_OR_DATA_DIRECTORY' }
        Probe-Require (Probe-SamePath $probe.arguments[5] $dataDirectory) 'CREATION_PROBE_PROGRAM_OR_DATA_DIRECTORY'
        # Canonical transport is produced by the existing Write-JdkArgumentFile, not a second codec.
        $canonical = $probe.canonicalTransport
        Probe-Require ($canonical.path -ceq $probe.canonicalArgumentFile.path -and $canonical.sha256 -ceq $probe.argumentFile.sha256 -and $canonical.argumentCount -eq 6 -and $canonical.encoding -ceq 'UTF8_NO_BOM_PRINTABLE_ASCII' -and $canonical.quotedOneArgumentPerLine -eq $true -and $canonical.logicalArguments.Count -eq 6) 'CREATION_PROBE_CANONICAL_TRANSPORT'
        for ($index=0; $index -lt 6; $index++) { Probe-Require ($canonical.logicalArguments[$index] -ceq $probe.arguments[$index]) 'CREATION_PROBE_CANONICAL_TRANSPORT' }
        $logicalHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @($probe.arguments) -Compress)))).ToLowerInvariant()
        Probe-Require ($canonical.logicalArgumentsSha256 -ceq $logicalHash) 'CREATION_PROBE_CANONICAL_TRANSPORT'
        Probe-Require ([IO.File]::ReadAllText($probe.stdout.path) -ceq $process.stdout -and [IO.File]::ReadAllText($probe.stderr.path) -ceq $process.stderr) 'CREATION_PROBE_NATIVE_LOG_CHANGED'
        $value = $process.stdout | ConvertFrom-Json
        Probe-Require ($value.completed -eq $true -and $value.allPassed -eq $true -and $value.roleCount -eq 2 -and $value.privateMaterialExported -eq $false -and $value.providerRegistered -eq $false -and $value.commonDataSha256 -ceq $Shared.sha256) 'CREATION_PROBE_RESULT_CHANGED'
        $noticePrefix = 'Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir='
        $diagnostics = @($process.stderr -split '\r?\n' | Where-Object { $_ -cne '' })
        Probe-Require ($diagnostics.Count -le 1) 'CREATION_PROBE_NATIVE_DIAGNOSTIC'
        foreach ($line in $diagnostics) {
            Probe-Require ($line.StartsWith($noticePrefix,[StringComparison]::Ordinal)) 'CREATION_PROBE_NATIVE_DIAGNOSTIC'
            $selectedSocket = $line.Substring($noticePrefix.Length)
            Probe-Require ([IO.Path]::IsPathFullyQualified($selectedSocket) -and $selectedSocket -cnotmatch '\s' -and (Probe-SamePath $selectedSocket $SocketDirectory)) 'CREATION_PROBE_NATIVE_DIAGNOSTIC'
        }
        $context = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        foreach ($line in [IO.File]::ReadAllLines($probe.context.path)) {
            $at = $line.IndexOf('=')
            Probe-Require ($at -gt 0 -and $at -lt $line.Length-1 -and $context.TryAdd($line.Substring(0,$at),$line.Substring($at+1))) 'CREATION_PROBE_CONTEXT_CHANGED'
        }
        Probe-Require ($context.Count -eq 3 -and $context['mode'] -ceq 'QUALIFICATION' -and $context['processId'] -ceq [string]$process.pid -and $context['commonDataSha256'] -ceq $Shared.sha256) 'CREATION_PROBE_CONTEXT_CHANGED'
    }
}

function Assert-TwoCreationProbes {
    $classpath = @(Get-CallerRuntimePools 'legacy' | ForEach-Object path) + @($runnerInputs.productJar.path) + @($runnerInputs.runtimeJars | ForEach-Object path)
    Assert-CreationProbeInvocations $runnerInputs.creationSharedData $classpath $runnerInputs.java $runnerInputs.socketDirectory
}

function Assert-PairedFixture {
    Assert-FileRecord $runnerInputs.pairedFixture.assessment
    $fixture = Json $runnerInputs.pairedFixture.assessment.path
    Require ($fixture.passed -eq $true -and $fixture.nativeExit -eq 0 -and $fixture.syntheticPrivateMaterialOnly -eq $true -and $fixture.keyPairs -eq 7 -and $fixture.keyFiles -eq 14 -and $fixture.keyMaterialOnStdout -eq $false -and $fixture.noGlobalProviderOrRngChange -eq $true -and $fixture.productMethodsExecuted -eq $false) 'Generated seven-key fixture is not admitted.'
    Assert-FileRecord $fixture.manifest
    Assert-FileRecord $runnerInputs.pairedFixture.publicFixtureDeclaration
    Assert-FileRecord $runnerInputs.pairedFixture.publicFixturePolicy
    Require (Same-PrimaryPath $runnerInputs.pairedFixture.publicFixturePolicy.path (Join-Path $runnerInputs.repositoryRoot 'development/interop-verification/tools/Detached-PublicFixture.ps1')) 'Public fixture policy source differs.'
    . $runnerInputs.pairedFixture.publicFixturePolicy.path
    $publicDeclaration=Read-DetachedPublicFixtureDeclaration $runnerInputs.pairedFixture.publicFixtureDeclaration.path $runnerInputs.pairedFixture.publicFixtureDeclaration.sha256
    Require ($publicDeclaration.sourceSyntheticManifestSha256 -ceq $fixture.manifest.sha256 -and $fixture.publicFixtureDeclaration.sha256 -ceq $publicDeclaration.record.sha256 -and (Same-PrimaryPath $fixture.publicFixtureDeclaration.path $publicDeclaration.record.path)) 'Predeclared public fixture source identity differs.'
    foreach($key in $fixture.keys){Require ($publicDeclaration.publicKeyHashes[$key.id] -ceq $key.publicKey.sha256) 'Predeclared public fixture key differs.'}
    Require ($fixture.keys.Count -eq 7 -and $fixture.expectedUseOrder.Count -eq 7) 'Seven fixture keys and uses are required.'
    $expected = $verificationRegistry.pairedSyntheticKeys.expectedUseOrder
    SameIds $fixture.expectedUseOrder $expected $true
    $manifestLines = [IO.File]::ReadAllLines($fixture.manifest.path)
    Require ($manifestLines.Count -eq 7) 'Seven-key manifest row count differs.'
    for ($index = 0; $index -lt 7; $index++) {
        $key = $fixture.keys[$index]
        Require ($key.id -ceq $expected[$index]) 'Seven-key generation order differs.'
        foreach ($record in @($key.publicKey, $key.syntheticPrivateKey)) { Assert-FileRecord $record }
        $fields = $manifestLines[$index].Split([char]9)
        Require ($fields.Count -eq 5 -and $fields[0] -ceq $key.id -and $fields[3] -ceq $key.publicKey.sha256 -and $fields[4] -ceq $key.syntheticPrivateKey.sha256) 'Synthetic key manifest identity differs.'
    }
}

function CheckResources([string]$Actual) {
    $expected = [IO.File]::ReadAllLines($runnerInputs.resourceManifest.path)
    $observed = [IO.File]::ReadAllLines($Actual)
    $resourceCount = $runnerInputs.measuredClasses.Count
    Require ($resourceCount -gt 8 -and $expected.Count -eq $resourceCount -and $observed.Count -eq $resourceCount) 'Actual runtime resource count differs.'
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($index = 0; $index -lt $resourceCount; $index++) {
        $fields = $observed[$index].Split([char]9)
        Require ($fields.Count -eq 3 -and $fields[1] -cmatch '^[0-9a-f]{64}$' -and $fields[2] -ne '' -and $names.Add($fields[0])) 'Runtime resource tuple is malformed or duplicated.'
        Require ($observed[$index] -ceq $expected[$index]) 'Actual ordered resource/hash/origin differs.'
    }
}

function Assert-RunnerInputs {
    Assert-FileRecord $runnerInputs.processIdentityHelper
    Require (Same-PrimaryPath $runnerInputs.processIdentityHelper.path (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-build/Read-CollectionIdentity.ps1')) 'The process identity helper differs.'
    Assert-FileRecord $runnerInputs.warningsPolicy
    Require (Same-PrimaryPath $runnerInputs.warningsPolicy.path (Join-Path $runnerInputs.repositoryRoot 'tooling/detekt-source/warnings-regex.txt')) 'Runtime warning policy differs.'
    Require ((Hash $runnerInputPath) -ceq $expectedRunnerInputHash) 'Runner input manifest changed.'
    foreach ($record in @($runnerInputs.java, $runnerInputs.registry, $runnerInputs.runnerRecipe, $runnerInputs.testInputs, $runnerInputs.productJar, $runnerInputs.resourceManifest, $runnerInputs.originAgent, $runnerInputs.agents.INTELLIJ, $runnerInputs.agents.JACOCO, $runnerInputs.currentR70Report, $runnerInputs.identities.core, $runnerInputs.identities.vendor) + @($runnerInputs.runtimeJars)) { Assert-FileRecord $record }
    Require ($runnerInputs.schema -ceq 'verification-runner-inputs-v1' -and $runnerInputs.deadlineSeconds -ge 10 -and $runnerInputs.deadlineSeconds -le 600) 'Runner profile or deadline differs.'
    Require (Test-Path -LiteralPath $runnerInputs.socketDirectory -PathType Container) 'Explicit short JDK socket directory is missing.'
    Require ($runnerInputs.socketDirectory -notmatch '\s' -and [IO.Path]::IsPathFullyQualified($runnerInputs.socketDirectory)) 'JDK socket option must be one explicit absolute token.'
    $originRows = [IO.File]::ReadAllLines($runnerInputs.resourceManifest.path)
    Require ($runnerInputs.runtimeJars.Count -eq 7 -and $runnerInputs.callerPools.Count -eq (Get-RunnerCoverageScope $runnerInputs).pools -and $runnerInputs.measuredClasses.Count -gt 8 -and $runnerInputs.measuredClasses.Count -eq $originRows.Count) 'Product/caller/dependency measurement scope differs.'
    $runtimePaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($container in @($runnerInputs.productJar) + @($runnerInputs.runtimeJars) + @($runnerInputs.callerPools)) { Require ($runtimePaths.Add([IO.Path]::GetFullPath($container.path))) 'Duplicate runtime classpath container.' }
    foreach ($jar in $runnerInputs.runtimeJars) { Require ([IO.Path]::GetFileName($jar.path) -cnotmatch '^(android|core-lambda-stubs|core-api|R)\.jar$') 'SDK/API stub entered the host runtime.' }
    $recipe = Json $runnerInputs.runnerRecipe.path
    foreach ($file in $recipe.files) { Require ($file.path -is [string] -and ![string]::IsNullOrWhiteSpace($file.path) -and ![IO.Path]::IsPathRooted($file.path) -and !$file.path.Contains([char]92) -and !$file.path.Contains(':') -and '..' -cnotin $file.path.Split('/') -and '.' -cnotin $file.path.Split('/') -and '' -cnotin $file.path.Split('/')) 'Unsafe recipe path.'; $actual = Join-Path $PSScriptRoot $file.path; Require ((Hash $actual) -ceq $file.sha256 -and (Get-Item -LiteralPath $actual).Length -eq $file.bytes) 'Runner recipe changed.' }
    $scope = Get-RunnerCoverageScope $runnerInputs
    Assert-SoapArtMatrixManifest $runnerInputs $scope
    Assert-ProfilePilotManifest $runnerInputs $scope
    $curation = Json $runnerInputs.testInputs.path
    Require ($curation.sources -eq $scope.sources -and $curation.pools -eq $scope.pools -and $curation.groups -eq $scope.groups -and $curation.executableCasesPerEngine -eq $scope.cases) 'Curated source/case membership differs.'
    $sourceRecords = @($curation.files | Where-Object { $_.path.StartsWith('verification/src/main/kotlin/', [StringComparison]::Ordinal) -or $_.path.StartsWith('verification/src/enveloping/kotlin/', [StringComparison]::Ordinal) -or $_.path.StartsWith('verification/src/detached/kotlin/', [StringComparison]::Ordinal) -or $_.path.StartsWith('verification/src/multireference/kotlin/', [StringComparison]::Ordinal) -or $_.path.StartsWith('verification/src/multisignature/kotlin/', [StringComparison]::Ordinal) -or ($scope.opc -and $_.path.StartsWith('verification/src/opc/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or ($scope.expandedOpc -and $_.path.StartsWith('verification/src/opcexpanded/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or ($scope.supplementalOpc -and $_.path.StartsWith('verification/src/opcsupplemental/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or ($scope.publicTransforms -and $_.path.StartsWith('verification/src/transformpublic/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or ($scope.publicCertificate -and $_.path.StartsWith('verification/src/opccertificate/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or 
        ($scope.publicManifest -and $_.path.StartsWith('verification/src/manifestpublic/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or
        ($scope.publicOpcPositive -and $_.path.StartsWith('verification/src/opcpositive/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or
        ($scope.publicXades -and $_.path.StartsWith('verification/src/xadespublic/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or
        ($scope.publicSaml -and $_.path.StartsWith('verification/src/samlpublic/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or
        ($scope.publicOpcBranches -and $_.path.StartsWith('verification/src/opcbranches/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or
        ($scope.publicSoapArtMatrix -and $_.path.StartsWith('verification/src/soapart/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or
        ($scope.fiscalExpanded -and $_.path -cmatch '\Averification/src/(?:fiscalpublic|fiscalinternal)/kotlin/.+[.]kt\z') -or
        ($scope.soapPublicPolicy -and $_.path -cmatch '\Averification/src/soappolicy/kotlin/.+[.]kt\z') -or
        ($scope.canonicalWireDefaults -and $_.path -cmatch '\Averification/src/canonicalwire/kotlin/.+[.]kt\z') -or
        ($scope.fiscalProfile076 -and $_.path -cmatch '\Averification/src/fiscalextension076/kotlin/.+[.]kt\z') -or
        ($scope.fiscalStandalone -and $_.path -cmatch '\Averification/src/fiscalstandalone/kotlin/.+[.]kt\z') -or
        ($scope.dpsPublic -and $_.path -cmatch '\Averification/src/dpspublic/kotlin/.+[.]kt\z') -or
        ($scope.dpsBoundary -and $_.path -cmatch '\Averification/src/dpsboundary/kotlin/.+[.]kt\z') -or
        ($scope.esocialPublic -and $_.path -cmatch '\Averification/src/esocialpublic/kotlin/.+[.]kt\z') -or
        ($scope.reinfPublic -and $_.path -cmatch '\Averification/src/reinfpublic/kotlin/.+[.]kt\z') -or
        ($scope.as4Pools -and $_.path -cmatch '\Averification/src/(?:as4public|as4bridge)/kotlin/.+[.]kt\z') -or
        ($scope.as4Odf -and $_.path -cmatch '\Averification/src/as4transport/kotlin/.+[.]kt\z') -or
        ($scope.as4Ordinary -and $_.path -cmatch '\Averification/src/as4transportordinary/kotlin/.+[.]kt\z') -or
        (($scope.odfRead -or $scope.as4Odf) -and $_.path -cmatch '\Averification/src/odf(?:public|internal)/kotlin/.+[.]kt\z') -or
        ($scope.odfCreation -and $_.path -cmatch '\Averification/src/odfcreationpublic/kotlin/.+[.]kt\z') -or
        ($scope.publicAsicHost -and $_.path.StartsWith('verification/src/asicpublic/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or
        ($scope.publicSoapTokenSelection -and $_.path.StartsWith('verification/src/soaptokenselection/kotlin/', [StringComparison]::Ordinal) -and $_.path.EndsWith('.kt', [StringComparison]::Ordinal)) -or
        ($scope.publicProfilePilots -and $_.path -cmatch '\Averification/src/(?:xpathbounded|samllayout|xadestimestamprepresentation)/kotlin/.+[.]kt\z') })
    $constructorPath = 'verification/src/main/kotlin/kotlinxmlsigner/qualification/limits/SignatureLimitConstructorProbe.kt'
    $constructorFile = Join-Path $runnerInputs.repositoryRoot $constructorPath
    $baselineMainSources = @(Get-ChildItem -LiteralPath (Join-Path $runnerInputs.repositoryRoot 'verification/src/main/kotlin') -File -Recurse -Filter '*.kt' |
        Where-Object FullName -CNE $constructorFile)
    $constructorSources = @($sourceRecords | Where-Object path -CEQ $constructorPath)
    Require ($sourceRecords.Count -eq $scope.sources -and $baselineMainSources.Count -eq 170 -and
        $constructorSources.Count -eq [int]$scope.internalSignatureLimits -and
        @(Get-ChildItem -LiteralPath (Join-Path $runnerInputs.repositoryRoot 'verification/src/enveloping/kotlin') -File -Recurse -Filter '*.kt').Count -eq 7 -and
        @(Get-ChildItem -LiteralPath (Join-Path $runnerInputs.repositoryRoot 'verification/src/detached/kotlin') -File -Recurse -Filter '*.kt').Count -eq 23 -and
        @(Get-ChildItem -LiteralPath (Join-Path $runnerInputs.repositoryRoot 'verification/src/multireference/kotlin') -File -Recurse -Filter '*.kt').Count -eq 33 -and
        @(Get-ChildItem -LiteralPath (Join-Path $runnerInputs.repositoryRoot 'verification/src/multisignature/kotlin') -File -Recurse -Filter '*.kt').Count -eq 24) 'Curated source/case membership differs.'
    foreach ($file in $curation.files) { Require ($file.path -is [string] -and ![string]::IsNullOrWhiteSpace($file.path) -and ![IO.Path]::IsPathRooted($file.path) -and !$file.path.Contains([char]92) -and !$file.path.Contains(':') -and '..' -cnotin $file.path.Split('/') -and '.' -cnotin $file.path.Split('/') -and '' -cnotin $file.path.Split('/')) 'Unsafe curated input path.'; $actual = Join-Path $runnerInputs.repositoryRoot $file.path; Require ((Hash $actual) -ceq $file.sha256 -and (Get-Item -LiteralPath $actual).Length -eq $file.bytes) 'Curated test source/input changed.' }
    if ($scope.opc) {
        Require (@(Get-ChildItem -LiteralPath (Join-Path $runnerInputs.repositoryRoot 'verification/src/opc/kotlin') -File -Recurse -Filter '*.kt').Count -eq 2) 'Curated OPC source membership differs.'
        if ($scope.expandedOpc) {
            $expandedSource = 'verification/src/opcexpanded/kotlin/kotlinxmlsigner/verification/opc/OpcExpandedPackageProbe.kt'
            $expandedRoot = Join-Path $runnerInputs.repositoryRoot 'verification/src/opcexpanded/kotlin'
            Require (@($sourceRecords | Where-Object path -CEQ $expandedSource).Count -eq 1 -and
                @(Get-ChildItem -LiteralPath $expandedRoot -File -Recurse -Filter '*.kt').Count -eq 1) 'Curated expanded OPC source membership differs.'
        }
        if ($scope.supplementalOpc) {
            $supplementalPrefix = 'verification/src/opcsupplemental/kotlin/'
            $actual = @(Get-ChildItem -LiteralPath (Join-Path $runnerInputs.repositoryRoot $supplementalPrefix) -File -Recurse -Filter '*.kt' |
                ForEach-Object { [IO.Path]::GetRelativePath($runnerInputs.repositoryRoot, $_.FullName).Replace([char]92,[char]47) } |
                Sort-Object -CaseSensitive)
            $expected = @($sourceRecords.path | Where-Object { $_.StartsWith($supplementalPrefix, [StringComparison]::Ordinal) } |
                Sort-Object -CaseSensitive)
            Require ($expected.Count -eq 4 -and ($actual -join '|') -ceq ($expected -join '|')) 'Curated supplemental OPC source membership differs.'
        }
        if ($scope.publicTransforms) {
            $publicTransformPrefix = 'verification/src/transformpublic/kotlin/'
            $actual = @(Get-ChildItem -LiteralPath (Join-Path $runnerInputs.repositoryRoot $publicTransformPrefix) -File -Recurse -Filter '*.kt' |
                ForEach-Object { [IO.Path]::GetRelativePath($runnerInputs.repositoryRoot, $_.FullName).Replace([char]92,[char]47) } |
                Sort-Object -CaseSensitive)
            $expected = @($sourceRecords.path | Where-Object { $_.StartsWith($publicTransformPrefix, [StringComparison]::Ordinal) } |
                Sort-Object -CaseSensitive)
            Require ($expected.Count -eq 6 -and ($actual -join '|') -ceq ($expected -join '|')) 'Curated public transform source membership differs.'
        }
        if ($scope.publicCertificate) {
            $prefix = 'verification/src/opccertificate/kotlin/'
            $actual = @(Get-ChildItem -LiteralPath (Join-Path $runnerInputs.repositoryRoot $prefix) -File -Recurse -Filter '*.kt' |
                ForEach-Object { [IO.Path]::GetRelativePath($runnerInputs.repositoryRoot, $_.FullName).Replace([char]92,[char]47) } |
                Sort-Object -CaseSensitive)
            $expected = @($sourceRecords.path | Where-Object { $_.StartsWith($prefix, [StringComparison]::Ordinal) } |
                Sort-Object -CaseSensitive)
            Require ($expected.Count -eq 2 -and ($actual -join '|') -ceq ($expected -join '|')) 'Curated OPC certificate source membership differs.'
        }
        if ($scope.publicManifest) {
            $prefix = 'verification/src/manifestpublic/kotlin/'
            $actual = @(Get-ChildItem -LiteralPath (Join-Path $runnerInputs.repositoryRoot $prefix) -File -Recurse -Filter '*.kt' |
                ForEach-Object { [IO.Path]::GetRelativePath($runnerInputs.repositoryRoot, $_.FullName).Replace([char]92,[char]47) } |
                Sort-Object -CaseSensitive)
            $expected = @($sourceRecords.path | Where-Object { $_.StartsWith($prefix, [StringComparison]::Ordinal) } |
                Sort-Object -CaseSensitive)
            Require ($expected.Count -eq 3 -and ($actual -join '|') -ceq ($expected -join '|')) 'Curated public Manifest source membership differs.'
        }
        if ($scope.publicOpcPositive) {
            $prefix = 'verification/src/opcpositive/kotlin/'
            $actual = @(Get-ChildItem -LiteralPath (Join-Path $runnerInputs.repositoryRoot $prefix) -File -Recurse -Filter '*.kt' |
                ForEach-Object { [IO.Path]::GetRelativePath($runnerInputs.repositoryRoot, $_.FullName).Replace([char]92,[char]47) })
            $expected = @($sourceRecords.path | Where-Object { $_.StartsWith($prefix, [StringComparison]::Ordinal) })
            Require ($expected.Count -eq 1 -and ($actual -join '|') -ceq ($expected -join '|')) 'Curated OPC interoperability source membership differs.'
        }
        foreach ($profile in @(
            @{ enabled = $scope.publicXades; directory = 'xadespublic'; count = 4 },
            @{ enabled = $scope.publicSaml; directory = 'samlpublic'; count = 3 },
            @{ enabled = $scope.publicOpcBranches; directory = 'opcbranches'; count = 1 },
            @{ enabled = $scope.publicSoapArtMatrix; directory = 'soapart'; count = 6 },
            @{ enabled = $scope.fiscalExpanded; directory = 'fiscalpublic'; count = 3 },
            @{ enabled = $scope.fiscalExpanded; directory = 'fiscalinternal'; count = 12 },
            @{ enabled = $scope.as4Pools; directory = 'as4public'; count = 2 },
            @{ enabled = $scope.as4Pools; directory = 'as4bridge'; count = 1 },
            @{ enabled = $scope.as4Odf; directory = 'as4transport'; count = 1 },
            @{ enabled = $scope.as4Ordinary; directory = 'as4transportordinary'; count = 1 },
            @{ enabled = ($scope.as4Odf -or $scope.odfRead); directory = 'odfpublic'; count = 2 },
            @{ enabled = ($scope.as4Odf -or $scope.odfRead); directory = 'odfinternal'; count = 1 },
            @{ enabled = $scope.soapPublicPolicy; directory = 'soappolicy'; count = 1 },
            @{ enabled = $scope.canonicalWireDefaults; directory = 'canonicalwire'; count = 1 },
            @{ enabled = $scope.fiscalProfile076; directory = 'fiscalextension076'; count = 3 },
            @{ enabled = $scope.fiscalStandalone; directory = 'fiscalstandalone'; count = 10 },
            @{ enabled = $scope.dpsPublic; directory = 'dpspublic'; count = 2 },
            @{ enabled = $scope.dpsBoundary; directory = 'dpsboundary'; count = 1 },
            @{ enabled = $scope.esocialPublic; directory = 'esocialpublic'; count = 2 },
            @{ enabled = $scope.reinfPublic; directory = 'reinfpublic'; count = 2 },
            @{ enabled = $scope.odfCreation; directory = 'odfcreationpublic'; count = 2 },
            @{ enabled = $scope.publicAsicHost; directory = 'asicpublic'; count = 3 },
            @{ enabled = $scope.publicSoapTokenSelection; directory = 'soaptokenselection'; count = 1 },
            @{ enabled = $scope.publicProfilePilots; directory = 'xpathbounded'; count = 1 },
            @{ enabled = $scope.publicProfilePilots; directory = 'samllayout'; count = 2 },
            @{ enabled = $scope.publicProfilePilots; directory = 'xadestimestamprepresentation'; count = 2 }
        )) {
            if (!$profile.enabled) { continue }
            $prefix = "verification/src/$($profile.directory)/kotlin/"
            $actual = @(Get-ChildItem -LiteralPath (Join-Path $runnerInputs.repositoryRoot $prefix) -File -Recurse -Filter '*.kt' |
                ForEach-Object { [IO.Path]::GetRelativePath($runnerInputs.repositoryRoot, $_.FullName).Replace([char]92,[char]47) } |
                Sort-Object -CaseSensitive)
            $expected = @($sourceRecords.path | Where-Object { $_.StartsWith($prefix, [StringComparison]::Ordinal) } |
                Sort-Object -CaseSensitive)
            Require ($expected.Count -eq $profile.count -and ($actual -join '|') -ceq ($expected -join '|')) 'Curated public profile source membership differs.'
        }
        Require ($runnerInputs.testInputs.path -ieq $scope.declaration.curation.path -and
            $runnerInputs.testInputs.sha256 -ceq $scope.declaration.curation.sha256 -and
            $runnerInputs.registry.path -ieq $scope.declaration.registry.path -and
            $runnerInputs.registry.sha256 -ceq $scope.declaration.registry.sha256) 'Runner manifest does not use the selected OPC scope.'
        Assert-FileRecord $scope.declaration.sourceManifest
    }
    Require ($verificationRegistry.groups.Count -eq $scope.groups -and $verificationRegistry.executableIdsPerEngine -eq $curation.executableCasesPerEngine) 'Shared registry scope differs.'
    $owned = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach ($class in $runnerInputs.measuredClasses) { Require ($class.relativePath -cmatch '^[A-Za-z0-9_/$]+\.class$' -and $class.sha256 -cmatch '^[0-9a-f]{64}$' -and !$owned.ContainsKey($class.relativePath)) 'Measured class identity is malformed/duplicated.'; $owned.Add($class.relativePath, $class.sha256) }
    $productCount = @($owned.Keys | Where-Object { $_.StartsWith('kotlinxmlsigner/', [StringComparison]::Ordinal) }).Count
    $parserCount = @($owned.Keys | Where-Object { $_ -cmatch '^nl/adaptivity/xmlutil/core/KtXmlReader(?:\$.*)?\.class$' }).Count
    Require ($productCount -gt 0 -and (!$scope.opc -or $productCount -eq $scope.productShape.productClasses) -and $parserCount -eq $scope.productShape.parserClasses -and $owned.Count -eq ($productCount + $parserCount)) 'Owned product or maintained parser class scope differs.'
    foreach ($pool in $runnerInputs.callerPools) {
        $resources = @(Read-ContainerResources $pool)
        Require ($resources.Count -eq $pool.resources.Count) 'Caller resources were added or removed.'
        Require (@($resources | Where-Object resource -CLike '*.kotlin_module').Count -eq 1) 'Caller module metadata count differs.'
        foreach ($resource in $resources) {
            $expected = @($pool.resources | Where-Object resource -CEQ $resource.resource)
            Require ($expected.Count -eq 1 -and $expected[0].sha256 -ceq $resource.sha256 -and $expected[0].bytes -eq $resource.bytes) 'Caller resource changed.'
        }
    }
    Assert-CallerRuntimeProfiles $verificationRegistry.groups $owned
    Require ($runnerInputs.compileReceipts.Count -eq $scope.pools -and $runnerInputs.primaryReceipts.Count -eq $scope.pools) 'Current compiler and primary receipts are required for all pools.'
    $compiledPools = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $sourceManifest = Json $scope.sourceManifestPath
    Assert-CallerSourceMembership $sourceManifest $scope
    foreach ($record in $runnerInputs.compileReceipts) {
        Assert-FileRecord $record
        $receipt = Json $record.path
        Require ($receipt.passed -eq $true -and $receipt.nativeExit -eq 0 -and $receipt.exited -eq $true -and $receipt.timedOut -eq $false -and $receipt.warnings.Count -eq 0) 'Current strict caller compilation did not pass.'
        Require ($receipt.scope -ceq 'GRADLE_KGP_POOL' -and $receipt.taskPath -ne '' -and $receipt.taskOutcome -cin @('EXECUTED', 'UP_TO_DATE') -and $compiledPools.Add($receipt.pool)) 'Caller pool compilation provenance differs.'
        Assert-FileRecord $receipt.controllerReceipt
        Assert-FileRecord $receipt.controllerLog
        Assert-FileRecord $receipt.productJar
        Require ($receipt.productJar.sha256 -ceq $runnerInputs.productJar.sha256) 'Caller compiler product input differs.'
        $pool = @($runnerInputs.callerPools | Where-Object name -CEQ $receipt.pool)
        $expectedFriend = $receipt.pool -cnotin @('public', 'enveloping', 'detached', 'multireference', 'multisignature', 'as4-transport')
        Require ($pool.Count -eq 1 -and $pool[0].friend -is [bool] -and $receipt.friend -is [bool] -and
            $pool[0].friend -eq $expectedFriend -and $receipt.friend -eq $expectedFriend) 'Caller pool/friend access differs.'
        $expectedSources = @($sourceManifest.sources | Where-Object pool -CEQ $receipt.pool)
        Require ($receipt.sourceInputs.Count -eq $expectedSources.Count -and $receipt.outputs.Count -eq $pool[0].resources.Count) 'Compiled source/output membership differs.'
        $sourceNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($source in $receipt.sourceInputs) {
            Assert-FileRecord $source
            Require ($sourceNames.Add([IO.Path]::GetFullPath($source.path))) 'Duplicate compiler source input.'
            if ([IO.Path]::GetFileName($source.path) -ceq 'XmlReferenceProbeAudit.kt') {
                Require ($receipt.pool -ceq 'internal' -and [IO.File]::ReadAllText($source.path).Contains('XmlReferenceAuditStatus.HASH_BOUND', [StringComparison]::Ordinal)) 'Compiled R70 declaration is pending or misplaced.'
            } else {
                $expected = @($expectedSources | Where-Object { [IO.Path]::GetFullPath((Join-Path $runnerInputs.repositoryRoot $_.path)) -ceq [IO.Path]::GetFullPath($source.path) })
                Require ($expected.Count -eq 1 -and $expected[0].sha256 -ceq $source.sha256) 'Compiler did not use the curated source bytes.'
            }
        }
        foreach ($resource in $receipt.outputs) { $expected = @($pool[0].resources | Where-Object resource -CEQ $resource.resource); Require ($expected.Count -eq 1 -and $expected[0].sha256 -ceq $resource.sha256 -and $expected[0].bytes -eq $resource.bytes) 'Caller runtime output differs from compiler receipt.' }
    }
    Assert-PrimaryReceiptSet
    $productZip = [IO.Compression.ZipFile]::OpenRead($runnerInputs.productJar.path)
    $measuredOrigins = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    try {
        $classes = @($productZip.Entries | Where-Object FullName -CLike '*.class')
        Require ($classes.Count -eq $productCount) 'Product JAR class inventory differs.'
        foreach ($entry in $classes) {
            Require ($entry.FullName.StartsWith('kotlinxmlsigner/', [StringComparison]::Ordinal)) 'Product JAR contains a class outside the owned package.'
            $stream = $entry.Open()
            try { $actual = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant() } finally { $stream.Dispose() }
            Require ($measuredOrigins.Add($entry.FullName) -and $owned.ContainsKey($entry.FullName) -and $owned[$entry.FullName] -ceq $actual) 'Measured product payload differs from the actual JAR.'
        }
    } finally { $productZip.Dispose() }
    foreach ($jar in $runnerInputs.runtimeJars) {
        $zip = [IO.Compression.ZipFile]::OpenRead($jar.path)
        try {
            foreach ($entry in $zip.Entries) {
                if (!$owned.ContainsKey($entry.FullName)) { continue }
                $stream = $entry.Open()
                try { $actual = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant() } finally { $stream.Dispose() }
                Require ($measuredOrigins.Add($entry.FullName) -and $owned[$entry.FullName] -ceq $actual) 'Dependency shadows or changes measured product/patch payload.'
            }
        } finally { $zip.Dispose() }
    }
    Require ($measuredOrigins.Count -eq $owned.Count) 'Measured parser/product resources are missing from the runtime.'
    $manifestNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($line in $originRows) { $fields = $line.Split([char]9); Require ($fields.Count -eq 3 -and $manifestNames.Add($fields[0]) -and $owned.ContainsKey($fields[0]) -and $owned[$fields[0]] -ceq $fields[1] -and $fields[2] -ne '') 'Expected origin manifest does not match measured classes.' }
    $audit = Json $runnerInputs.currentR70Report.path
    Require ($audit.completed -eq $true -and $audit.allPassed -eq $true -and $audit.cases.Count -eq 70 -and $audit.closedResolverAudit -ceq 'HASH_BOUND') 'Current R70 behavior and binding gate is missing.'
    foreach ($key in @('closedResolverAuditSha256', 'closedResolverSourceSha256', 'closedResolverAndroidClassesSha256', 'closedResolverHostClassesSha256', 'closedResolverDependenciesSha256')) { Require ($audit.$key -cmatch '^[0-9a-f]{64}$') 'Current R70 binding is malformed.' }
    Assert-TwoCreationProbes
    Assert-PairedFixture
}

function Assert-CreationContext($Spec, [string]$Path, [int]$ProcessId, [string]$Engine) {
    Require ((Hash $Path) -ceq $runnerInputs.creationSharedData.sha256) 'Actual creation fixture bytes differ from the shared data.'
    $context = Properties ($Path + '.properties')
    Require ($context.engine -ceq $Engine -and $context.recipe -ceq $Spec.sharedData.recipe -and [int]$context.processId -eq $ProcessId -and $context.commonDataSha256 -ceq $runnerInputs.creationSharedData.sha256 -and $context.roles -ceq '2') 'Actual creation fixture process/recipe/context differs.'
}
