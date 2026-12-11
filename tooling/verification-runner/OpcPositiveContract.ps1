. (Join-Path $PSScriptRoot 'OpcCertificateContract.ps1')

function Read-OpcPositiveContract($Spec, [string]$RepositoryRoot) {
    $relative = 'verification/src/opcpositive/contract.json'
    $path = Join-Path $RepositoryRoot $relative
    $ids = @('OPCP001', 'OPCP002', 'OPCP003', 'OPCP004')
    Require ($Spec.group -ceq 'opcPositive4' -and
        $Spec.argumentMode -ceq 'HASH_PINNED_OPC_POSITIVE_FIXTURES_AND_OWNED_OUTPUT_DIRECTORY' -and
        $Spec.arguments.Count -eq 0 -and
        $Spec.collectionProtocol -ceq 'OPC_ORDERED_NATIVE_ROWS' -and
        $Spec.pool -ceq 'public' -and $Spec.callerRuntimeProfile -ceq 'legacy' -and
        $Spec.expectedNativeExit -eq 0 -and $Spec.expectedAllPassed -eq $true -and
        $Spec.matrixFile.path -ceq $relative -and
        $Spec.matrixFile.bytes -eq (Get-Item -LiteralPath $path).Length -and
        $Spec.matrixSha256 -ceq $Spec.matrixFile.sha256 -and $Spec.matrixSha256 -ceq (Hash $path) -and
        $Spec.populations.Count -eq 1 -and $Spec.populations[0].label -ceq 'cases' -and
        $Spec.populations[0].count -eq $ids.Count -and
        ($Spec.populations[0].ids -join '|') -ceq ($ids -join '|')) 'Unexpected OPC interoperability group.'
    $contract = Json $path
    Require ($contract.matrix -ceq 'opc-public-positive-v1' -and $Spec.matrix -ceq $contract.matrix -and
        $contract.entrypoint -ceq 'kotlinxmlsigner.verification.opc.positive.OpcPositiveProbe' -and
        $Spec.entrypoint -ceq $contract.entrypoint -and ($contract.cases.id -join '|') -ceq ($ids -join '|') -and
        ($contract.fixtures.path -join '|') -ceq 'independent.opc|synthetic.p12|unsigned.opc|unrelated.cer') 'Unexpected OPC interoperability contract.'
    return $contract
}

function Read-OpcPositiveFixtures($Contract, [string]$RepositoryRoot) {
    $root = Join-Path $RepositoryRoot 'verification/test-inputs/public-opc-positive'
    Read-OpcCertificateFiles $root $Contract.fixtures -PositiveFixtures
}

function Read-OpcPositiveOutput([string]$Directory) {
    $members = @(Get-ChildItem -LiteralPath $Directory -Force)
    Require ($members.Count -eq 1 -and $members[0] -is [IO.DirectoryInfo] -and
        $members[0].Name -cmatch '\A\.kxs-opc-[0-9]{1,20}\z' -and
        !($members[0].Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Unexpected OPC interoperability output directory.'
    $output = $members[0].FullName
    $file = Get-Item -LiteralPath (Join-Path $output 'signed.package')
    $record = @{ path = 'signed.package'; bytes = $file.Length; sha256 = Hash $file.FullName }
    Read-OpcCertificateFiles $output @($record)
}
