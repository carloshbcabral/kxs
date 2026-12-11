# These functions use the collector's Require, Hash and Json helpers.
function Read-OpcCertificateContract($Spec, [string]$RepositoryRoot) {
    $relative = 'verification/src/opccertificate/contract.json'
    Require ($Spec.group -ceq 'opcCertificate25' -and
        $Spec.argumentMode -ceq 'HASH_PINNED_CERTIFICATE_FIXTURE_ROOT_AND_OWNED_OUTPUT_DIRECTORY' -and
        $Spec.collectionProtocol -ceq 'OPC_ORDERED_NATIVE_ROWS' -and
        $Spec.pool -ceq 'public' -and $Spec.callerRuntimeProfile -ceq 'legacy' -and
        $Spec.expectedNativeExit -eq 0 -and $Spec.expectedAllPassed -eq $true -and
        $Spec.matrixFile.path -ceq $relative -and
        $Spec.matrixSha256 -cmatch '\A[0-9a-f]{64}\z' -and
        $Spec.matrixSha256 -ceq $Spec.matrixFile.sha256 -and
        $Spec.matrixSha256 -ceq (Hash (Join-Path $RepositoryRoot $relative))) 'Unexpected OPC certificate group.'
    $contract = Json (Join-Path $RepositoryRoot $relative)
    Require ($contract.schema -ceq 'opc-public-certificate-contract-v1' -and
        $contract.matrix -ceq 'opc-embedded-certificate-v1' -and
        $Spec.matrix -ceq $contract.matrix -and
        $contract.entrypoint -ceq 'kotlinxmlsigner.verification.opc.certificate.OpcPublicCertificateProbe' -and
        $Spec.entrypoint -ceq $contract.entrypoint -and
        ($contract.arguments -join '|') -ceq 'HASH_PINNED_CERTIFICATE_FIXTURE_ROOT|FRESH_OWNED_OUTPUT_DIRECTORY' -and
        ($contract.engines -join '|') -ceq 'INTELLIJ|JACOCO' -and
        $Spec.populations.Count -eq 1 -and $Spec.populations[0].label -ceq 'cases' -and
        $Spec.populations[0].count -eq 25 -and $Spec.populations[0].ids.Count -eq 25 -and
        $contract.cases.Count -eq 25 -and $contract.generatedArchives.Count -eq 20 -and
        ($contract.fixtures.path -join '|') -ceq 'trusted.package|leaf.cer|unrelated.cer|signed.package|signer.cer') 'Unexpected OPC certificate contract.'
    $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($index = 0; $index -lt 25; $index++) {
        $case = $contract.cases[$index]
        Require ($case.id -is [string] -and $case.id -cmatch '\Aopc-embedded-certificate-[a-z0-9]+(?:-[a-z0-9]+)*\z' -and
            $ids.Add($case.id) -and $case.id -ceq $Spec.populations[0].ids[$index] -and
            $case.status -ceq 'PASS') 'Unexpected or out-of-order certificate case.'
    }
    return $contract
}

function Read-OpcCertificateFiles([string]$Directory, [object[]]$Expected, [switch]$PositiveFixtures) {
    $root = Get-Item -LiteralPath $Directory -Force
    Require ($root -is [IO.DirectoryInfo]) 'Invalid OPC certificate file root.'
    for ($ancestor = $root; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
        Require (!($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Reparse point in OPC certificate file root.'
    }
    $members = @(Get-ChildItem -LiteralPath $root.FullName -Force)
    Require ($members.Count -eq $Expected.Count) 'Unexpected OPC certificate file membership.'
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $extension = if ($PositiveFixtures) { 'cer|opc|p12' } else { 'cer|package' }
    foreach ($pin in $Expected) {
        Require ($pin.path -is [string] -and $pin.path -cmatch ("\A[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*\.(?:$extension)\z") -and
            $pin.path -notmatch '\A(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])\.' -and $names.Add($pin.path) -and
            $pin.bytes -gt 0 -and $pin.sha256 -cmatch '\A[0-9a-f]{64}\z') 'Invalid OPC certificate file identity.'
        $file = Get-Item -LiteralPath (Join-Path $root.FullName $pin.path) -Force
        Require ($file -is [IO.FileInfo] -and $file.Name -ceq $pin.path -and
            !($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $file.Length -eq $pin.bytes -and
            (Hash $file.FullName) -ceq $pin.sha256) 'OPC certificate file bytes changed.'
        @{ path = $file.FullName; bytes = $file.Length; sha256 = $pin.sha256 }
    }
}

function Get-OpcCertificateFixtureRoot($Contract, [string]$RepositoryRoot) {
    $root = Join-Path $RepositoryRoot 'verification/test-inputs/public-opc-certificate'
    $null = Read-OpcCertificateFiles $root $Contract.fixtures
    return $root
}
