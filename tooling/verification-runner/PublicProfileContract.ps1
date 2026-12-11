# Uses the runner's Require, Hash, and Json helpers.
function Read-PublicProfileContract($Spec, [string]$RepositoryRoot, $Workload) {
    $relative = "verification/src/$($Workload.sourceDir)/contracts/$($Spec.group).json"
    $path = Join-Path $RepositoryRoot $relative
    $file = Get-Item -LiteralPath $path -Force
    Require ($file -is [IO.FileInfo] -and
        !($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        $Spec.argumentMode -ceq $Workload.argumentMode -and
        $Spec.collectionProtocol -ceq $Workload.protocol -and
        $Spec.arguments.Count -eq 0 -and $Spec.pool -ceq 'public' -and
        $Spec.callerRuntimeProfile -ceq 'legacy' -and $Spec.expectedNativeExit -eq 0 -and
        $Spec.expectedAllPassed -eq $true -and $Spec.matrixFile.path -ceq $relative -and
        $Spec.matrixFile.bytes -eq $file.Length -and $Spec.matrixSha256 -cmatch '\A[0-9a-f]{64}\z' -and
        $Spec.matrixSha256 -ceq $Spec.matrixFile.sha256 -and $Spec.matrixSha256 -ceq (Hash $path)) "Unexpected public $($Workload.profile) collector declaration."
    $contract = Json $path
    $expectedMatrix = "$($Spec.group)-v1"
    $expectedCaller = $Workload.entrypoint
    Require ($contract.schema -ceq $Workload.schema -and
        $contract.matrix -ceq $expectedMatrix -and $Spec.matrix -ceq $expectedMatrix -and
        $contract.entrypoint -ceq $expectedCaller -and $Spec.entrypoint -ceq $expectedCaller -and
        $Spec.populations.Count -eq 1 -and $Spec.populations[0].label -ceq 'cases' -and
        $Spec.populations[0].count -eq $workload.cases -and
        $Spec.populations[0].ids.Count -eq $workload.cases -and
        $contract.cases.Count -eq $workload.cases -and
        $contract.fixtures.Count -eq $workload.fixtures) "Unexpected public $($Workload.profile) contract."
    $labels = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($index = 0; $index -lt $workload.cases; $index++) {
        $id = $workload.prefix + ('{0:D3}' -f ($index + 1))
        $case = $contract.cases[$index]
        Require ($case.id -ceq $id -and $Spec.populations[0].ids[$index] -ceq $id -and
            $case.nativeLabel -is [string] -and $case.nativeLabel -cmatch '\A[A-Z][A-Z0-9_]{0,159}\z' -and
            $labels.Add($case.nativeLabel)) "Unexpected or duplicate public $($Workload.profile) case."
    }
    return $contract
}

function Read-PublicProfileFixtures($Contract, [string]$RepositoryRoot, [string]$Profile) {
    $root = Get-Item -LiteralPath (Join-Path $RepositoryRoot "verification/test-inputs/public-$($Profile.ToLowerInvariant())") -Force
    Require ($root -is [IO.DirectoryInfo]) "Invalid public $Profile fixture root."
    foreach ($pin in $Contract.fixtures) {
        Require ($pin.path -is [string] -and $pin.path -cmatch '\A[a-z0-9_-]+(?:/[a-z0-9_-]+)*/[a-z0-9_][a-z0-9_.-]*\z' -and
            $pin.bytes -gt 0 -and $pin.sha256 -cmatch '\A[0-9a-f]{64}\z') "Invalid public $Profile fixture identity."
        $file = Get-Item -LiteralPath (Join-Path $root.FullName $pin.path) -Force
        Require ($file -is [IO.FileInfo] -and
            !($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
            $file.FullName.StartsWith($root.FullName + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -and
            $file.Length -eq $pin.bytes -and (Hash $file.FullName) -ceq $pin.sha256) "Public $Profile fixture bytes changed."
        for ($parent = $file.Directory; $null -ne $parent; $parent = $parent.Parent) {
            Require (!($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) "Reparse point in public $Profile fixture path."
        }
        @{ path = $file.FullName; bytes = $file.Length; sha256 = $pin.sha256 }
    }
}

function Read-PublicProfileReport($Spec, $Contract, $Native, [string]$SocketDirectory, [string]$Profile) {
    $launcher = 'Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=' + $SocketDirectory
    Require ($Native.nativeExit -eq 0 -and $Native.stderr -cin @('', ($launcher + [char]10),
        ($launcher + [char]13 + [char]10))) "Unexpected public $Profile native exit or diagnostic."
    $lines = $Native.stdout -split '\r?\n'
    Require ($lines.Count -eq ($Contract.cases.Count + 1) -and
        $lines[-1] -ceq '') "Expected complete public $Profile result rows."
    $rows = for ($index = 0; $index -lt $Contract.cases.Count; $index++) {
        $case = $Contract.cases[$index]
        Require ($lines[$index] -ceq $case.nativeLabel) "Unexpected or out-of-order public $Profile result."
        [ordered]@{ id = $case.id; status = 'PASS' }
    }
    return [ordered]@{
        matrix = $Spec.matrix; matrixSha256 = $Spec.matrixSha256
        completed = $true; allPassed = $true; cases = @($rows)
    }
}
