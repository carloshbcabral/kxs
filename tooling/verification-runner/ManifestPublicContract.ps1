# These functions use the runner's Require, Hash and Json helpers.
function Read-ManifestPublicContract($Spec, [string]$RepositoryRoot) {
    $relative = 'verification/src/manifestpublic/contract.json'
    $path = Join-Path $RepositoryRoot $relative
    Require ($Spec.group -ceq 'publicManifest24' -and
        $Spec.argumentMode -ceq 'HASH_PINNED_MANIFEST_FIXTURE_ROOT_AND_OWNED_OUTPUT_DIRECTORY' -and
        $Spec.collectionProtocol -ceq 'MANIFEST_ORDERED_NATIVE_ROWS' -and
        $Spec.pool -ceq 'public' -and $Spec.callerRuntimeProfile -ceq 'legacy' -and
        $Spec.expectedNativeExit -eq 0 -and $Spec.expectedAllPassed -eq $true -and
        $Spec.matrixFile.path -ceq $relative -and
        $Spec.matrixSha256 -cmatch '\A[0-9a-f]{64}\z' -and
        $Spec.matrixSha256 -ceq $Spec.matrixFile.sha256 -and
        $Spec.matrixFile.bytes -eq (Get-Item -LiteralPath $path).Length -and
        $Spec.matrixSha256 -ceq (Hash $path)) 'Unexpected public Manifest group.'
    $contract = Json $path
    Require ($contract.matrix -ceq 'xml-same-document-manifest-v1' -and
        $contract.entrypoint -ceq 'kotlinxmlsigner.verification.manifest.PublicManifestProbe' -and
        $Spec.matrix -ceq $contract.matrix -and $Spec.entrypoint -ceq $contract.entrypoint -and
        $Spec.populations.Count -eq 1 -and $Spec.populations[0].label -ceq 'cases' -and
        $Spec.populations[0].count -eq 24 -and $Spec.populations[0].ids.Count -eq 24 -and
        $contract.cases.Count -eq 24 -and $contract.fixtures.Count -eq 7) 'Unexpected Manifest contract.'

    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($index = 0; $index -lt 24; $index++) {
        $id = 'MNF{0:D3}' -f ($index + 1)
        $case = $contract.cases[$index]
        Require ($case.id -ceq $id -and $Spec.populations[0].ids[$index] -ceq $id -and
            $case.name -is [string] -and $case.name -cmatch '\A[a-z0-9]+(?:-[a-z0-9]+)*\z' -and
            $names.Add($case.name)) 'Unexpected or duplicate Manifest case.'
    }
    return $contract
}

function Read-ManifestPublicFixtures($Contract, [string]$RepositoryRoot) {
    $root = Get-Item -LiteralPath (Join-Path $RepositoryRoot 'verification/test-inputs/public-manifest') -Force
    Require ($root -is [IO.DirectoryInfo]) 'Invalid Manifest fixture directory.'
    for ($ancestor = $root; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
        Require (!($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Reparse point in Manifest fixture directory.'
    }
    $expected = @('nested-leaf-changed.xml', 'nested.xml', 'signer.spki',
        'typed-leaf-changed.xml', 'typed.xml', 'untyped-leaf-changed.xml', 'untyped.xml')
    $paths = @($Contract.fixtures.path | Sort-Object -CaseSensitive)
    Require (($paths -join '|') -ceq ($expected -join '|') -and
        @(Get-ChildItem -LiteralPath $root.FullName -Force).Count -eq $expected.Count) 'Unexpected Manifest fixture membership.'
    foreach ($pin in $Contract.fixtures) {
        Require ($pin.bytes -gt 0 -and $pin.sha256 -cmatch '\A[0-9a-f]{64}\z') 'Invalid Manifest fixture identity.'
        $file = Get-Item -LiteralPath (Join-Path $root.FullName $pin.path) -Force
        Require ($file -is [IO.FileInfo] -and $file.Name -ceq $pin.path -and
            !($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
            $file.Length -eq $pin.bytes -and (Hash $file.FullName) -ceq $pin.sha256) 'Manifest fixture bytes changed.'
        @{path = $file.FullName; bytes = $file.Length; sha256 = $pin.sha256}
    }
}

function Read-ManifestPublicReport($Spec, $Native, [string]$SocketDirectory) {
    $launcher = 'Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=' + $SocketDirectory
    Require ($Native.nativeExit -eq 0 -and $Native.stderr -cin @('', ($launcher + [char]10),
        ($launcher + [char]13 + [char]10))) 'Unexpected Manifest native exit or diagnostic.'
    $lines = $Native.stdout -split '\r?\n'
    Require ($lines.Count -eq 25 -and $lines[-1] -ceq '') 'Expected 24 complete Manifest result rows.'
    $rows = for ($index = 0; $index -lt 24; $index++) {
        $id = 'MNF{0:D3}' -f ($index + 1)
        Require ($Spec.populations[0].ids[$index] -ceq $id -and
            $lines[$index] -ceq "PASS $id") 'Unexpected or out-of-order Manifest result.'
        [ordered]@{id = $id; status = 'PASS'}
    }
    return [ordered]@{
        matrix = $Spec.matrix; matrixSha256 = $Spec.matrixSha256
        completed = $true; allPassed = $true; cases = @($rows)
    }
}

function Assert-ManifestPublicOutput([string]$Directory) {
    $output = Get-Item -LiteralPath $Directory -Force
    Require ($output -is [IO.DirectoryInfo] -and
        !($output.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        @(Get-ChildItem -LiteralPath $Directory -Force).Count -eq 0) 'Manifest output directory must be empty and owned.'
}
