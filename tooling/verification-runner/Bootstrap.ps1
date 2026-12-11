function Assert-BootstrapFiles {
    foreach ($binding in @(
        [pscustomobject]@{ record = $runnerInputs.runnerRecipe; root = $PSScriptRoot },
        [pscustomobject]@{ record = $runnerInputs.testInputs; root = $runnerInputs.repositoryRoot }
    )) {
        $record = $binding.record
        if ((Get-Item -LiteralPath $record.path).Length -ne $record.bytes -or (Get-FileHash -LiteralPath $record.path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $record.sha256) { throw 'Bootstrap manifest bytes changed.' }
        $manifest = Get-Content -LiteralPath $record.path -Raw | ConvertFrom-Json
        foreach ($file in $manifest.files) {
            if ($file.path -isnot [string] -or [string]::IsNullOrWhiteSpace($file.path) -or [IO.Path]::IsPathRooted($file.path) -or $file.path.Contains([char]92) -or $file.path.Contains(':') -or '..' -cin $file.path.Split('/') -or '.' -cin $file.path.Split('/') -or '' -cin $file.path.Split('/')) { throw 'Unsafe bootstrap file path.' }
            $path = Join-Path $binding.root $file.path
            if ((Get-Item -LiteralPath $path).Length -ne $file.bytes -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $file.sha256) { throw 'Bootstrap source/input bytes changed.' }
        }
    }
}
