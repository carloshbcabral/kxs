param(
    [Parameter(Mandatory)][string]$CellResult,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCellResultSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9][a-z0-9._-]{0,79}$')][string]$DatasetId,
    [Parameter(Mandatory)][string]$DestinationDirectory
)
. "$PSScriptRoot/Capture-Guard.ps1"
$null = Assert-Package
Require ((Hash $CellResult) -ceq $ExpectedCellResultSha256) 'Unexpected cell result.'
$directory = Split-Path -Parent ([IO.Path]::GetFullPath($CellResult))
$value = Read-Json $CellResult
$files = @(for ($index=1; $index -le 120; $index++) {
    $id = 'EI' + $index.ToString('D3')
    foreach ($name in @('document.xml','public-key.x509')) {
        $file = Record "$directory/readback/generated/$id/$name"
        $file.name = "$id/$name"
        $file
    }
})
$capture = @{ schema = 'kxs-independent-interop-capture-index-v1'; id = $DatasetId; origin = 'ANDROID'; files = $files; provenance = @{ cell = $value.cell; cellResult = Record $CellResult; inputBindings = Record "$directory/input-bindings.json"; reports = Record "$directory/readback/reports.json"; zip = Record "$directory/readback/generated-public.zip" } }
$null = Assert-Capture $capture $directory
$out = New-Output $DestinationDirectory
Save-New "$out/capture-index.json" $capture
@{ index = Record "$out/capture-index.json"; artifacts = 240; oracleExecution = 'NEX'; oracleRuntime = 'HOST' } | ConvertTo-Json -Depth 5
