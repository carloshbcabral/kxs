. (Join-Path $PSScriptRoot 'PublicProfileContract.ps1')

function Read-SamlPublicContract($Spec, [string]$RepositoryRoot) {
    Require ($Spec.group -ceq 'samlFunctional11') 'Unexpected public SAML workload.'
    $workload = @{
        profile = 'SAML'; sourceDir = 'samlpublic'; cases = 11; fixtures = 6; prefix = 'SAML'
        argumentMode = 'HASH_PINNED_SAML_POSITIONAL_FIXTURES'; protocol = 'SAML_ORDERED_NATIVE_ROWS'
        schema = 'public-saml-collector-contract-v1'; entrypoint = 'kotlinxmlsigner.qualification.saml.SamlCoverageProbe'
    }
    Read-PublicProfileContract $Spec $RepositoryRoot $workload
}

function Read-SamlPublicFixtures($Contract, [string]$RepositoryRoot) {
    Read-PublicProfileFixtures $Contract $RepositoryRoot 'SAML'
}

function Read-SamlPublicReport($Spec, $Contract, $Native, [string]$SocketDirectory) {
    Read-PublicProfileReport $Spec $Contract $Native $SocketDirectory 'SAML'
}
