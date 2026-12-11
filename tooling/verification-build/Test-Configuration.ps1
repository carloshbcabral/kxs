param([Parameter(Mandatory)][string]$OutputDirectory)
. "$PSScriptRoot/Common.ps1"
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Preserve previous configuration controls.' }
[void][IO.Directory]::CreateDirectory($output)
$originalProject = $script:VerificationProject
$cases = @('positive', 'changed-source', 'changed-derived', 'wrong-derived-binding', 'changed-rule-policy', 'duplicate-config', 'wrong-rule-map')
$results = @()
try {
    foreach ($id in $cases) {
        $fixture = "$output/$id"
        [void][IO.Directory]::CreateDirectory("$fixture/config/detekt")
        [void][IO.Directory]::CreateDirectory("$fixture/.tools/detekt-source-v2/config")
        Copy-Item -LiteralPath "$originalProject/config/detekt/harness.yml" -Destination "$fixture/config/detekt/harness.yml"
        Copy-Item -LiteralPath "$originalProject/.tools/detekt-source-v2/config/harness.yml" -Destination "$fixture/.tools/detekt-source-v2/config/harness.yml"
        $manifest = Get-Content -Raw -LiteralPath "$originalProject/.tools/detekt-source-v2/config/manifest.json" | ConvertFrom-Json -AsHashtable
        $row = @($manifest.files | Where-Object source -CEQ 'config/detekt/harness.yml')[0]
        $expected = 'Analysis rule configuration differs from its explicit policy and derived mapping.'
        switch ($id) {
            'changed-source' { [IO.File]::AppendAllText("$fixture/config/detekt/harness.yml", "`n") }
            'changed-derived' { [IO.File]::AppendAllText("$fixture/.tools/detekt-source-v2/config/harness.yml", "`n") }
            'wrong-derived-binding' { $row.derivedSha256 = '0' * 64 }
            'changed-rule-policy' { $row.logicalRuleValuesChanged = $true }
            'duplicate-config' { $manifest.files += $row; $expected = 'Current explicit analysis policy/configuration manifest required.' }
            'wrong-rule-map' { $manifest.mappingSha256 = '0' * 64; $expected = 'Canonical analysis rule mapping changed.' }
        }
        [IO.File]::WriteAllText("$fixture/.tools/detekt-source-v2/config/manifest.json", ($manifest | ConvertTo-Json -Depth 12) + "`n")
        $script:VerificationProject = $fixture
        $diagnostic = $null
        try { $null = Get-BuildAnalysisConfiguration } catch { $diagnostic = $_.Exception.Message }
        if ($id -ceq 'positive') { if ($null -ne $diagnostic) { throw $diagnostic } }
        elseif ($diagnostic -cne $expected) { throw "Unexpected configuration rejection: $id" }
        $results += @{ id = $id; passed = $true; rejected = ($null -ne $diagnostic); diagnostic = $diagnostic }
    }
} finally { $script:VerificationProject = $originalProject }
Write-BuildJson "$output/result.json" @{ schema = 'analysis-configuration-controls-v1'; passed = $true; cases = $results; actualConfigurationModified = $false; jvmExecuted = $false }
@{ passed = $true; controls = $results.Count; result = "$output/result.json" } | ConvertTo-Json
