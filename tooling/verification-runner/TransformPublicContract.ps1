# These functions use the collector's Require, Hash and Json helpers.
function Test-TransformInputRelativePath([string]$Path) {
    return $Path -cmatch '\A[a-z0-9-]+/[a-z0-9-]+\.(?:xml|spki|bin)\z' -and
        $Path -notmatch '(?:\A|/)(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:[./]|\z)'
}

function Read-TransformPublicContract($Spec,[string]$RepositoryRoot) {
    $contractRelative = 'verification/src/transformpublic/contract.json'
    $contractPath = Join-Path $RepositoryRoot $contractRelative
    Require ($Spec.group -ceq 'publicTransforms18' -and
        $Spec.argumentMode -ceq 'HASH_PINNED_TRANSFORM_FIXTURE_ROOT' -and
        $Spec.collectionProtocol -ceq 'PUBLIC_TRANSFORM_ORDERED_ROWS' -and
        $Spec.pool -ceq 'public' -and $Spec.callerRuntimeProfile -ceq 'legacy' -and
        $Spec.expectedNativeExit -eq 0 -and $Spec.expectedAllPassed -eq $true -and
        $Spec.matrixFile.path -ceq $contractRelative -and
        $Spec.matrixSha256 -cmatch '\A[0-9a-f]{64}\z' -and
        $Spec.matrixSha256 -ceq $Spec.matrixFile.sha256 -and
        $Spec.matrixSha256 -ceq (Hash $contractPath)) 'Unexpected public transform group.'
    $contract = Json $contractPath
    Require ($contract.schema -ceq 'public-transform-contract-v1' -and
        $Spec.matrix -ceq $contract.matrix -and
        $Spec.entrypoint -ceq 'kotlinxmlsigner.verification.transforms.PublicTransformProbe' -and
        $Spec.entrypoint -ceq $contract.entrypoint -and
        $Spec.collectionProtocol -ceq $contract.collectionProtocol -and
        $contract.arguments.Count -eq 1 -and $contract.arguments[0] -ceq $Spec.argumentMode -and
        ($contract.engines -join '|') -ceq 'INTELLIJ|JACOCO' -and
        $Spec.populations.Count -eq 1 -and $Spec.populations[0].label -ceq 'cases' -and
        $contract.cases.Count -eq 18 -and $Spec.populations[0].ids.Count -eq 18 -and
        $Spec.populations[0].count -eq 18 -and $contract.fixtures.Count -eq 26) 'Unexpected contract populations.'
    for ($index = 0; $index -lt 18; $index++) {
        $row = $contract.cases[$index]
        Require ($row.id -ceq ('TRN{0:D3}' -f ($index + 1)) -and
            $row.id -ceq $Spec.populations[0].ids[$index] -and
            $row.status -ceq 'PASS' -and $row.observation -is [string] -and
            $row.observation.Length -gt 0 -and $row.observation -cnotmatch '[\r\n\t]') 'Unexpected transform case contract.'
    }
    $contract
}

function Get-TransformPublicFixtureRoot($Contract,[string]$RepositoryRoot) {
    $parent = Join-Path $RepositoryRoot 'verification/test-inputs/public-transforms'
    $root = Get-Item -LiteralPath $parent -Force
    Require ($root.PSIsContainer -and !($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Invalid transform fixture root.'
    $paths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($fixture in $Contract.fixtures) {
        Require ((Test-TransformInputRelativePath $fixture.path) -and $paths.Add($fixture.path) -and
            $fixture.bytes -gt 0 -and $fixture.sha256 -cmatch '\A[0-9a-f]{64}\z') 'Invalid transform fixture identity.'
        $actual = Get-Item -LiteralPath (Join-Path $root.FullName $fixture.path) -Force
        Require ($actual -is [IO.FileInfo] -and !($actual.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
            !($actual.Directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
            $fixture.bytes -eq $actual.Length -and $fixture.sha256 -ceq (Hash $actual.FullName)) 'Transform fixture bytes changed.'
    }
    $members = @(Get-ChildItem -LiteralPath $root.FullName -File -Recurse -Force)
    Require ($members.Count -eq $Contract.fixtures.Count) 'Unexpected transform fixture membership.'
    return $root.FullName
}

function Convert-TransformPublicCollectorOutput($Spec,$Contract,[string]$Stdout) {
    $lines = @($Stdout -split '\r?\n')
    Require ($lines.Count -eq 19 -and $lines[-1] -ceq '') 'Expected 18 complete transform rows.'
    $cases = @(for ($index = 0; $index -lt 18; $index++) {
        $expected = $Contract.cases[$index]
        Require ($lines[$index] -ceq ('PASS ' + $expected.id + [char]9 + $expected.observation)) 'Unexpected or out-of-order transform observation.'
        [ordered]@{id = $expected.id; status = 'PASS'; observation = $expected.observation}
    })
    return [ordered]@{matrix = $Spec.matrix; matrixSha256 = $Spec.matrixSha256; completed = $true; allPassed = $true; cases = $cases}
}
