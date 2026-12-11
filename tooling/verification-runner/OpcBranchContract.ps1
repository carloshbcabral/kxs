. (Join-Path $PSScriptRoot 'PublicProfileContract.ps1')

function Read-OpcBranchContract($Spec, [string]$RepositoryRoot) {
    Require ($Spec.group -ceq 'opcBranches28') 'Unexpected public OPC branch workload.'
    $shape = @{
        profile = 'OPC-BRANCHES'; sourceDir = 'opcbranches'; cases = 28; fixtures = 29; prefix = 'OPCB'
        argumentMode = 'HASH_PINNED_OPC_BRANCH_POSITIONAL_FIXTURES'; protocol = 'OPC_BRANCH_ORDERED_NATIVE_ROWS'
        schema = 'public-opc-branches-collector-contract-v1'
        entrypoint = 'kotlinxmlsigner.qualification.opc.branches.OpcBranchCoverageProbe'
    }
    $contract = Read-PublicProfileContract $Spec $RepositoryRoot $shape
    $names = @('corpus/signer.spki') + @($contract.cases | ForEach-Object {
        'corpus/' + $_.nativeLabel.ToLowerInvariant().Replace('_','-') + '.package'
    })
    Require (($contract.fixtures.path -join '|') -ceq ($names -join '|')) 'Unexpected positional OPC branch fixtures.'
    return $contract
}

function Read-OpcBranchFixtures($Contract, [string]$RepositoryRoot) {
    Read-PublicProfileFixtures $Contract $RepositoryRoot 'OPC-BRANCHES'
}

function Read-OpcBranchReport($Spec, $Contract, $Native, [string]$SocketDirectory) {
    Read-PublicProfileReport $Spec $Contract $Native $SocketDirectory 'OPC-BRANCHES'
}
