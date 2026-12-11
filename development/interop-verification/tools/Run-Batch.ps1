param(
    [Parameter(Mandatory)][string]$BatchManifest,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedBatchManifestSha256,
    [Parameter(Mandatory)][string]$DestinationDirectory
)
. "$PSScriptRoot/Common.ps1"
$null = Assert-Package
Require ((Hash $BatchManifest) -ceq $ExpectedBatchManifestSha256) 'Batch manifest pin differs.'
$batch = Read-Json $BatchManifest
$base = Split-Path -Parent ([IO.Path]::GetFullPath($BatchManifest))
Require ($batch.schema -ceq 'kxs-independent-interop-batch-v1' -and $batch.datasets.Count -in 1..5) 'Invalid batch manifest.'
$runtime = Resolve-Bound $batch.runtime $base
$null = Assert-Runtime $runtime.path
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($dataset in $batch.datasets) {
    Require ($dataset.id -cmatch '^[a-z0-9][a-z0-9._-]{0,79}$' -and $seen.Add($dataset.id)) 'Invalid or duplicate batch dataset ID.'
    $null = Resolve-Bound $dataset $base
}
$out = New-Output $DestinationDirectory
$results = @(foreach ($dataset in $batch.datasets) {
    $bound = Resolve-Bound $dataset $base
    $data = Read-Json $bound.path
    Require ($data.id -ceq $dataset.id) 'Batch dataset ID differs.'
    $result = (& "$PSScriptRoot/Run-Dataset.ps1" -Dataset $bound.path -ExpectedDatasetSha256 $bound.sha256 -RuntimeManifest $runtime.path -ExpectedRuntimeManifestSha256 $runtime.sha256 -DestinationDirectory "$out/$($dataset.id)" | Out-String) | ConvertFrom-Json -AsHashtable
    Require $result.passed 'A batch dataset failed.'
    @{ id = $dataset.id; assessment = $result.assessment }
})
Save-New "$out/result.json" @{ schema = 'kxs-independent-interop-batch-assessment-v1'; passed = $true; manifest = Record $BatchManifest; datasets = $results; rowsPerDataset = 360; booleanChecksPerDataset = 1080; expectedNegativeDiagnosticsPerDataset = 840; oracleRuntime = 'HOST'; trust = 'NOT_ASSESSED'; coverage = 'NOT_ASSESSED'; releaseQualified = $false }
@{ passed = $true; result = Record "$out/result.json" } | ConvertTo-Json -Depth 5
