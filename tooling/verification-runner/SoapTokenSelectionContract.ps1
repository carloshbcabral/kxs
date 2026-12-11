. (Join-Path $PSScriptRoot 'PublicProfileContract.ps1')

function Read-SoapTokenSelectionContract($Spec, [string]$RepositoryRoot) {
    Require ($Spec.group -ceq 'soapTokenSelection12' -and
        $Spec.matrixSha256 -ceq '887c8c672e29ffe1c9255ccb54bf3b14a2c5d4b562b2334a2513f4b5e7a64ff8') 'Unexpected SOAP X.509 token-selection workload.'
    $descriptor = @{
        profile = 'SOAP-TOKEN-SELECTION'; sourceDir = 'soaptokenselection'; cases = 12; fixtures = 12; prefix = 'ST'
        argumentMode = 'HASH_PINNED_SOAP_TOKEN_POSITIONAL_FIXTURES'; protocol = 'SOAP_TOKEN_ORDERED_NATIVE_ROWS'
        schema = 'public-soap-token-selection-contract-v1'
        entrypoint = 'kotlinxmlsigner.qualification.soap.SoapTokenSelectionProbe'
    }
    $contract = Read-PublicProfileContract $Spec $RepositoryRoot $descriptor
    $observations = @('str-wsu-id', 'str-x509-type', 'ref-omitted-type', 'str-different-type', 'ref-different-type',
        'ref-omitted-uri', 'str-no-reference', 'signature-no-keyinfo', 'token-different-encoding', 'ref-unavailable-token',
        'ref-uri-at-limit', 'ref-uri-over-configured-limit')
    Require (($contract.cases.observation -join '|') -ceq ($observations -join '|')) 'Qualified SOAP token assertion order changed.'
    foreach ($case in $contract.cases) {
        Require ($case.nativeLabel -ceq $case.id) 'Unexpected SOAP token result label.'
    }
    $paths = @('synthetic/current.der', 'synthetic/soap12-bound.xml') + @($observations[0..9] | ForEach-Object { "synthetic/$_.xml" })
    Require (($contract.fixtures.path -join '|') -ceq ($paths -join '|') -and
        $contract.fixtures[0].fixtureClass -ceq 'SYNTHETIC_PUBLIC_CERTIFICATE' -and
        @($contract.fixtures | Select-Object -Skip 1 | Where-Object fixtureClass -CNE 'SYNTHETIC_SOAP_XML').Count -eq 0) 'Unexpected SOAP public fixture order or type.'
    return $contract
}
