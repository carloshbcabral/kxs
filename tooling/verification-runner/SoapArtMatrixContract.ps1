. (Join-Path $PSScriptRoot 'PublicProfileContract.ps1')

function Read-SoapArtOriginalMatrix([string]$ManifestPath) {
    if (![IO.Path]::IsPathFullyQualified($ManifestPath)) { throw 'An absolute private SOAP matrix manifest path is required.' }
    $file = Get-Item -LiteralPath $ManifestPath -Force -ErrorAction Stop
    if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $file.Name -cne 'result.json' -or $file.Length -le 0 -or $file.Length -gt 131072) {
        throw 'Unexpected private SOAP matrix manifest file identity.'
    }
    for ($parent = $file.Directory; $null -ne $parent; $parent = $parent.Parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point in private SOAP matrix manifest origin.' }
    }
    $content = [IO.File]::ReadAllBytes($file.FullName)
    $sha256 = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($content))
    if ($content.Length -ne $file.Length -or
        $sha256 -cne '42099201ae70e610485e623a1f3d3639760848982f48c2c7f0d53e28e767d3a3') {
        throw 'Unexpected private SOAP matrix manifest digest.'
    }
    $matrix = ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false, $true).GetString($content))
    if ($matrix.schema -cne 'kxs-soap-x509-android-cases-v1' -or $matrix.passed -ne $true -or
        $matrix.cases.Count -ne 65 -or $matrix.assets.Count -ne 18) { throw 'Unexpected private SOAP matrix manifest population.' }
    $assets = Join-Path $file.Directory.FullName 'assets'
    foreach ($asset in $matrix.assets) {
        if ($asset.path -cne (Join-Path $assets $asset.assetPath)) { throw 'Private SOAP matrix was relocated from its bound asset origin.' }
    }
    return @{
        record = [ordered]@{ path = $file.FullName; bytes = $content.Length; sha256 = $sha256 }
        matrix = $matrix
        assetRoot = $assets
    }
}

function Read-SoapArtContract($Spec,[string]$RepositoryRoot,$OriginalMatrix) {
    Require ($Spec.group -ceq 'soapArt65') 'Unexpected SOAP matrix workload.'
    $descriptor = @{
        profile = 'SOAP-ART'; sourceDir = 'soapart'; cases = 65; fixtures = 18; prefix = 'SOAP'
        argumentMode = 'EXACT_HASH_PINNED_PRIVATE_ART_SOAP_FILES'; protocol = 'SOAP_ART_ORDERED_NATIVE_ROWS'
        schema = 'public-soap-art-matrix-collector-contract-v1'
        entrypoint = 'kotlinxmlsigner.qualification.soap.combined.SoapArtCoverageProbe'
    }
    $contract = Read-PublicProfileContract $Spec $RepositoryRoot $descriptor
    Require (($contract.cases.artObservation -join '|') -ceq ($OriginalMatrix.cases -join '|')) 'Original SOAP assertion order changed.'
    for ($index = 0; $index -lt $descriptor.cases; $index++) {
        Require ($contract.cases[$index].nativeLabel -ceq $contract.cases[$index].id) 'Unexpected SOAP runner label.'
    }
    return $contract
}

function Read-SoapArtFixtures($Contract,$OriginalMatrix,[string]$PrivateRoot) {
    $root = Get-Item -LiteralPath $PrivateRoot -Force
    Require ($root -is [IO.DirectoryInfo] -and $Contract.fixtures.Count -eq 18 -and
        $OriginalMatrix.assets.Count -eq 18) 'Unexpected private SOAP asset inventory.'
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($index = 0; $index -lt $Contract.fixtures.Count; $index++) {
        $pin = $Contract.fixtures[$index]
        $original = $OriginalMatrix.assets[$index]
        $isKey = $pin.assetPath -ceq 'current.pk8'
        $class = if ($isKey) {'PRIVATE_SYNTHETIC_SIGNING_KEY'} else {'SYNTHETIC_MATRIX_INPUT'}
        Require ($pin.assetPath -cmatch '\A[a-z0-9][a-z0-9.-]*\z' -and $seen.Add($pin.assetPath) -and
            $pin.assetPath -ceq $original.assetPath -and $pin.bytes -gt 0 -and $pin.bytes -eq $original.bytes -and
            $pin.sha256 -cmatch '\A[0-9a-f]{64}\z' -and $pin.sha256 -ceq $original.sha256 -and
            $pin.fixtureClass -ceq $class -and (!$isKey -or
                $pin.sha256 -ceq 'c30a4e457ac3c6bf2538358e73de085b6855a8792dda12bcf7069421326c8a4e')) 'Unexpected private SOAP fixture identity.'
        $file = Get-Item -LiteralPath (Join-Path $root.FullName $pin.assetPath) -Force
        Require ($file -is [IO.FileInfo] -and !($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
            $file.FullName.StartsWith($root.FullName + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -and
            $file.FullName -ceq $original.path -and $file.Length -eq $pin.bytes -and
            (Hash $file.FullName) -ceq $pin.sha256) 'Bound private SOAP fixture bytes changed.'
        for ($parent = $file.Directory; $null -ne $parent; $parent = $parent.Parent) {
            Require (!($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Reparse point in private SOAP fixture origin.'
        }
        @{ path = $file.FullName; bytes = $file.Length; sha256 = $pin.sha256; fixtureClass = $class }
    }
}

function Read-SoapArtReport($Spec,$Contract,$Native,[string]$SocketDirectory) {
    Read-PublicProfileReport $Spec $Contract $Native $SocketDirectory 'SOAP-ART'
}
