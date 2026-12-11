function Require-ProfilePilot([bool]$Condition, [string]$Message) { if (!$Condition) { throw $Message } }

function Get-ProfilePilotFile([string]$Path) {
    Require-ProfilePilot ([IO.Path]::IsPathFullyQualified($Path)) 'Profile inputs require absolute local paths.'
    $file = Get-Item -LiteralPath $Path -Force
    Require-ProfilePilot ($file -is [IO.FileInfo] -and $file.Length -gt 0 -and
        !($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Unexpected profile input file identity.'
    for ($directory = $file.Directory; $null -ne $directory; $directory = $directory.Parent) {
        Require-ProfilePilot (!($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Reparse point in profile input origin.'
    }
    return $file
}

function Read-ProfilePilotInputs([string]$ManifestPath, [string]$ExpectedSha256, [string]$RepositoryRoot) {
    $file = Get-ProfilePilotFile $ManifestPath
    Require-ProfilePilot ($file.Length -le 65536 -and $ExpectedSha256 -cmatch '\A[0-9a-f]{64}\z') 'Invalid profile input contract pin.'
    $bytes = [IO.File]::ReadAllBytes($file.FullName)
    $digest = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($bytes))
    Require-ProfilePilot ($bytes.Length -eq $file.Length -and $digest -ceq $ExpectedSha256) 'Profile input contract digest differs.'
    $value = ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false, $true).GetString($bytes))
    Require-ProfilePilot ($value.schema -ceq 'private-public-profile-pilot-inputs-v1' -and
        ($value.groups.group -join '|') -ceq 'xpathBounded8|samlLayout12|xadesTimestampRepresentation10') 'Unexpected profile input contract population.'
    $descriptors = @{
        xpathBounded8 = @{prefix='XP';cases=8;args=9;files=9}
        samlLayout12 = @{prefix='SL';cases=12;args=2;files=3}
        xadesTimestampRepresentation10 = @{prefix='XD';cases=10;args=4;files=4}
    }
    $bound = [ordered]@{}
    foreach ($group in $value.groups) {
        $shape = $descriptors[$group.group]
        Require-ProfilePilot ($group.cases.Count -eq $shape.cases -and $group.arguments.Count -eq $shape.args -and
            $group.fixtures.Count -eq $shape.files -and $group.matrix -ceq "$($group.group)-v1" -and
            $group.entrypoint -cmatch '\Akotlinxmlsigner[.]qualification[.][A-Za-z0-9.]+\z') 'Unexpected profile workload shape.'
        for ($index = 0; $index -lt $shape.cases; $index++) {
            $id = $shape.prefix + ('{0:D3}' -f ($index + 1))
            $case = $group.cases[$index]
            $suffix = if ($group.group -ceq 'samlLayout12') {' (?:STRUCTURE|[0-9a-f]{64})'} else {''}
            Require-ProfilePilot ($case.id -ceq $id -and $case.nativeLabel -cmatch ('\A' + $id + $suffix + '\z')) 'Unexpected profile result identity.'
        }
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $fixtures = @(foreach ($pin in $group.fixtures) {
            $input = Get-ProfilePilotFile $pin.path
            Require-ProfilePilot ($input.FullName -ceq $pin.path -and $seen.Add($input.FullName) -and $pin.bytes -eq $input.Length -and
                $pin.sha256 -cmatch '\A[0-9a-f]{64}\z' -and (Get-FileHash -LiteralPath $input.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $pin.sha256) 'Pinned profile fixture bytes differ.'
            @{path=$input.FullName;bytes=$input.Length;sha256=$pin.sha256}
        })
        switch -CaseSensitive ($group.group) {
            'xpathBounded8' {
                $root = Split-Path -Parent $fixtures[0].path
                Require-ProfilePilot ($group.arguments[0] -ceq $root -and $fixtures[0].path -ceq (Join-Path $root 'signer.spki')) 'Unexpected XPath fixture root.'
                for ($index = 0; $index -lt $shape.cases; $index++) {
                    $id = $group.cases[$index].id
                    Require-ProfilePilot ($fixtures[$index + 1].path -ceq (Join-Path $root "$id.xml") -and
                        $group.arguments[$index + 1] -cmatch ('\A' + $id + '\|(?:direct|nested)\|(?:100000|20|19)\|(?:match|mismatch|selection-limit)\z')) 'Unexpected XPath fixture or case declaration.'
                }
            }
            'samlLayout12' {
                $root = Split-Path -Parent $fixtures[0].path
                Require-ProfilePilot ($fixtures[0].path -ceq (Join-Path $root 'current.pk8') -and
                    $fixtures[1].path -ceq (Join-Path $root 'signer.spki') -and
                    $fixtures[2].path -ceq (Join-Path (Split-Path -Parent $root) 'result.json') -and
                    $group.fixtures[0].fixtureClass -ceq 'PRIVATE_SYNTHETIC_SIGNING_KEY' -and
                    $fixtures[0].sha256 -ceq 'c30a4e457ac3c6bf2538358e73de085b6855a8792dda12bcf7069421326c8a4e' -and
                    $group.arguments[0] -ceq $fixtures[0].path -and $group.arguments[1] -ceq $fixtures[1].path) 'Unexpected SAML synthetic signer binding.'
            }
            'xadesTimestampRepresentation10' {
                $prefix = (Join-Path ([IO.Path]::GetFullPath($RepositoryRoot)) 'verification/test-inputs/public-xades') + [IO.Path]::DirectorySeparatorChar
                for ($index = 0; $index -lt $shape.args; $index++) {
                    Require-ProfilePilot ($fixtures[$index].path.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -and
                        $group.arguments[$index] -ceq $fixtures[$index].path) 'Unexpected XAdES fixture argument.'
                }
            }
        }
        $bound.Add($group.group, @{group=$group.group;matrix=$group.matrix;entrypoint=$group.entrypoint
            cases=@($group.cases);arguments=@($group.arguments);fixtures=$fixtures})
    }
    return @{record=@{path=$file.FullName;bytes=$file.Length;sha256=$digest};groups=$bound}
}

function Read-ProfilePilotContract($Spec, [string]$RepositoryRoot, $Binding) {
    $directories = @{
        xpathBounded8 = 'xpathbounded'
        samlLayout12 = 'samllayout'
        xadesTimestampRepresentation10 = 'xadestimestamprepresentation'
    }
    Require-ProfilePilot ($Spec.group -cin $directories.Keys -and $Spec.argumentMode -ceq 'EXACT_HASH_PINNED_PRIVATE_PROFILE_FILES' -and
        $Spec.collectionProtocol -ceq 'PRIVATE_PROFILE_ORDERED_NATIVE_ROWS' -and $Spec.arguments.Count -eq 0 -and
        $Spec.pool -ceq 'public' -and $Spec.callerRuntimeProfile -ceq 'legacy' -and
        $Spec.expectedNativeExit -eq 0 -and $Spec.expectedAllPassed -eq $true) 'Unexpected private profile collector declaration.'
    $group = $Binding.groups[$Spec.group]
    $relative = "verification/src/$($directories[$Spec.group])/contracts/$($Spec.group).json"
    $file = Get-ProfilePilotFile (Join-Path $RepositoryRoot $relative)
    Require-ProfilePilot ($Spec.matrixFile.path -ceq $relative -and $Spec.matrixFile.bytes -eq $file.Length -and
        $Spec.matrixSha256 -ceq $Spec.matrixFile.sha256 -and (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $Spec.matrixSha256) 'The portable profile contract differs.'
    $contract = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
    Require-ProfilePilot ($contract.schema -ceq 'public-profile-pilot-collector-contract-v1' -and
        $contract.group -ceq $Spec.group -and $contract.matrix -ceq $Spec.matrix -and $contract.matrix -ceq $group.matrix -and
        $contract.entrypoint -ceq $Spec.entrypoint -and $contract.entrypoint -ceq $group.entrypoint -and
        $Spec.populations.Count -eq 1 -and $Spec.populations[0].label -ceq 'cases' -and
        $Spec.populations[0].count -eq $group.cases.Count -and
        ($Spec.populations[0].ids -join '|') -ceq ($group.cases.id -join '|') -and
        ($contract.cases.id -join '|') -ceq ($group.cases.id -join '|') -and
        ($contract.cases.nativeLabel -join '|') -ceq ($group.cases.nativeLabel -join '|')) 'The portable profile contract and supplied fixtures select different cases.'
    return @{
        contract=$contract; contractRecord=@{path=$file.FullName;bytes=$file.Length;sha256=$Spec.matrixSha256}
        manifest=$Binding.record; fixtures=$group.fixtures; arguments=$group.arguments
    }
}
