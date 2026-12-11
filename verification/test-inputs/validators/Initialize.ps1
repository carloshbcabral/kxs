param(
    [Parameter(Mandatory)][string]$ProjectRoot,
    [string]$PairedFixtureAssessment,
    [string]$ReferenceAuditReport
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$verificationInputRoot = Join-Path ([IO.Path]::GetFullPath($ProjectRoot)) 'verification/test-inputs'
. (Join-Path $PSScriptRoot 'Report-Functions.ps1')
. (Join-Path $PSScriptRoot 'Ecdsa-ReportFunctions.ps1')
. (Join-Path $PSScriptRoot 'Enveloping-ReportFunctions.ps1')
. (Join-Path $PSScriptRoot 'Enveloping-ProtocolControls.ps1')
. (Join-Path $PSScriptRoot 'Detached-ReportFunctions.ps1')
. (Join-Path $PSScriptRoot 'Detached-ProtocolControls.ps1')
. (Join-Path $PSScriptRoot 'MultiReference-WireFunctions.ps1')
. (Join-Path $PSScriptRoot 'MultiReference-ReportFunctions.ps1')
. (Join-Path $PSScriptRoot 'MultiReference-ProtocolControls.ps1')
. (Join-Path $PSScriptRoot 'Append-WireFunctions.ps1')
. (Join-Path $PSScriptRoot 'Append-ReportFunctions.ps1')
. (Join-Path $PSScriptRoot 'Append-ProtocolControls.ps1')
$verificationRegistry = Json (Join-Path $verificationInputRoot 'registry.json')
foreach ($specification in $verificationRegistry.groups) {
    if ($null -ne $specification.PSObject.Properties['matrixFile']) {
        $specification | Add-Member -NotePropertyName binding -NotePropertyValue ([pscustomobject]@{
            path = Join-Path $ProjectRoot $specification.matrixFile.path
            sha256 = $specification.matrixFile.sha256
        })
        Require ((Hash $specification.binding.path) -ceq $specification.binding.sha256) 'Curated matrix changed.'
    }
    if ($specification.group.StartsWith('creation-', [StringComparison]::Ordinal)) {
        $specification | Add-Member -NotePropertyName wireValidator -NotePropertyValue (Join-Path $PSScriptRoot 'Creation-WireChecks.ps1')
    }
}
$collectionInputs = [pscustomobject]@{
    legacyInputsRoot = Join-Path $verificationInputRoot 'signatures/inputs'
    multireferenceInputsRoot = Join-Path $verificationInputRoot 'multireference'
    multisignatureInputsRoot = Join-Path $verificationInputRoot 'multisignature'
    engineExpectedObservations = [pscustomobject]@{ path = Join-Path $verificationInputRoot 'matrices/ecdsa-engine167-expected.json' }
    engineMatrix = [pscustomobject]@{ path = Join-Path $verificationInputRoot 'matrices/ecdsa-engine167.json' }
    pairedFixture = [pscustomobject]@{ assessment = [pscustomobject]@{ path = $PairedFixtureAssessment } }
    currentR70Report = [pscustomobject]@{ path = $ReferenceAuditReport }
    creation = [pscustomobject]@{
        boundaryIds = @(1..25 | ForEach-Object { 'CB{0:D3}' -f $_ })
        keyExpected = @(
            [pscustomobject]@{ id = 'KP001'; expected = 'SIGNATURE.VALUE_LIMIT'; privateKeyAccesses = 0 },
            [pscustomobject]@{ id = 'KP002'; expected = 'SIGNATURE.VALUE_LIMIT'; privateKeyAccesses = 0 },
            [pscustomobject]@{ id = 'KP003'; expected = 'XML.OUTPUT_LIMIT'; privateKeyAccesses = 0 }
        )
    }
}
function Write-CollectionJson([string]$Path, $Value) {
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Path))
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 40) + "`n", [Text.UTF8Encoding]::new($false))
}
