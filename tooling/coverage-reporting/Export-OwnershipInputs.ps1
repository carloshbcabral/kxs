param(
    [Parameter(Mandatory)][string]$CurrentSource,
    [Parameter(Mandatory)][string]$PatchApplication,
    [Parameter(Mandatory)][string]$OutputPath
)
. (Join-Path $PSScriptRoot 'Common.ps1')
$policyRecord = Record (Join-Path $PSScriptRoot 'ownership-policy.json')
$policy = Json $policyRecord.path
$source = Record $CurrentSource
$map = Record $PatchApplication
Require ($source.sha256 -ceq $policy.sourceSha256 -and $map.sha256 -ceq $policy.mapSha256) 'Source/map differs from the approved ownership policy.'
$content = Json $map.path
Require ($content.completed -eq $true -and $content.patchedSha256 -ceq $source.sha256 -and $content.addedLines.Count -eq $policy.sourceLineCount -and ($content.addedLines -join ',') -ceq $policy.csv) 'Generated patch ownership differs.'
$lineCount = [IO.File]::ReadAllLines($source.path).Count
$previous = 0
foreach ($line in $content.addedLines) { Require (($line -is [long] -or $line -is [int]) -and $line -gt $previous -and $line -le $lineCount) 'Generated ownership lines are invalid or reordered.'; $previous = $line }
Save-NewJson $OutputPath ([ordered]@{ schema = 'coverage-patch-ownership-inputs-v1'; source = $source; map = $map; policy = $policyRecord; csv = $policy.csv; sourceLineCount = $policy.sourceLineCount; executableRows = $policy.executableRows; status = 'OWNERSHIP_INPUT_BINDING_ONLY'; countersIncluded = $false; nativeExecution = $false })
Write-Output 'COVERAGE_OWNERSHIP_INPUTS_EXPORTED_BY_IO_NO_COUNTERS_OR_NATIVE_EXECUTION'
