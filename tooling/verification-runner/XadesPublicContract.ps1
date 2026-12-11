. (Join-Path $PSScriptRoot 'PublicProfileContract.ps1')

# Uses the runner's Require, Hash, and Json helpers.
function Get-XadesPublicWorkload([string]$Group) {
    switch -CaseSensitive ($Group) {
        'xadesSigningCertificateDigest12' {
            return @{ cases = 12; fixtures = 13; prefix = 'XCD'; caller = 'SigningCertificateProbeKt' }
        }
        'xadesSigningCertificateReference8' {
            return @{ cases = 8; fixtures = 10; prefix = 'XCR'; caller = 'SigningCertificateReferenceProbeKt' }
        }
        'xadesTimestampValidationMaterial24' {
            return @{ cases = 24; fixtures = 8; prefix = 'XTM'; caller = 'DirectValidationValuesProbeKt' }
        }
        'xadesTimestampDiscovery6' {
            return @{ cases = 6; fixtures = 6; prefix = 'XTD'; caller = 'PublicTimestampDiscoveryProbeKt' }
        }
        default { throw 'Unexpected XAdES public workload.' }
    }
}

function Read-XadesPublicContract($Spec, [string]$RepositoryRoot) {
    $workload = Get-XadesPublicWorkload $Spec.group
    $workload.profile = 'XAdES'
    $workload.sourceDir = 'xadespublic'
    $workload.argumentMode = 'HASH_PINNED_XADES_POSITIONAL_FIXTURES'
    $workload.protocol = 'XADES_ORDERED_NATIVE_ROWS'
    $workload.schema = 'public-xades-collector-contract-v1'
    $workload.entrypoint = "kotlinxmlsigner.qualification.xades.$($workload.caller)"
    Read-PublicProfileContract $Spec $RepositoryRoot $workload
}

function Read-XadesPublicFixtures($Contract, [string]$RepositoryRoot) {
    Read-PublicProfileFixtures $Contract $RepositoryRoot 'XAdES'
}

function Read-XadesPublicReport($Spec, $Contract, $Native, [string]$SocketDirectory) {
    Read-PublicProfileReport $Spec $Contract $Native $SocketDirectory 'XAdES'
}
