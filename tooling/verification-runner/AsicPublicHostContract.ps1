function Read-AsicPublicHostContract($Spec,[string]$RepositoryRoot) {
    $relative='verification/src/asicpublic/contract.json'
    $group='asicPublicHost13'
    $matrix='asic-public-host13-v1'
    $entry='kotlinxmlsigner.qualification.asic.ReplayFrozenAsicCasesKt'
    $mode='CURATED_ASIC_ASSET_ROOT_AND_FRESH_DIRECTORY'
    $protocol='ASIC_PUBLIC_ORDERED_NATIVE_ROWS'
    $assetRoot='verification/test-inputs/public-asic'
    $expectedHash='79966b4803c074dc494bc6251c41a0384233518f3f6c542e58baf8aa34bea95d'
    Require ($Spec.group -ceq $group -and $Spec.matrix -ceq $matrix -and $Spec.entrypoint -ceq $entry -and
        $Spec.pool -ceq 'public' -and $Spec.callerRuntimeProfile -ceq 'legacy' -and $Spec.arguments.Count -eq 0 -and
        $Spec.argumentMode -ceq $mode -and $Spec.collectionProtocol -ceq $protocol -and
        $Spec.expectedNativeExit -eq 0 -and $Spec.expectedAllPassed -is [bool] -and $Spec.expectedAllPassed -and
        $Spec.matrixFile.path -ceq $relative -and $Spec.matrixFile.sha256 -ceq $expectedHash -and
        $Spec.matrixSha256 -ceq $expectedHash -and $Spec.populations.Count -eq 1 -and
        $Spec.populations[0].label -ceq 'cases' -and $Spec.populations[0].count -eq 13) 'ASiC public host registry differs.'
    $contractRecord=[pscustomobject]@{path=Join-Path $RepositoryRoot $relative;bytes=$Spec.matrixFile.bytes;sha256=$expectedHash}
    Assert-FileRecord $contractRecord
    $contract=Json $contractRecord.path
    Require ($contract.schema -ceq 'asic-public-host-contract-v1' -and $contract.group -ceq $group -and
        $contract.matrix -ceq $matrix -and $contract.entrypoint -ceq $entry -and $contract.argumentMode -ceq $mode -and
        $contract.collectionProtocol -ceq $protocol -and $contract.fixtureRoot -ceq $assetRoot -and
        $contract.fixtures.Count -eq 10 -and $contract.callers.Count -eq 3 -and $contract.cases.Count -eq 13) 'ASiC public host contract differs.'
    SameIds @($contract.engines) @('INTELLIJ','JACOCO') $true
    SameIds @($Spec.populations[0].ids) @($contract.cases.id) $true
    $files=@($contractRecord)
    foreach ($source in @($contract.fixtures) + @($contract.callers)) {
        $record=[pscustomobject]@{path=Join-Path $RepositoryRoot $source.path;bytes=$source.bytes;sha256=$source.sha256}
        Assert-FileRecord $record
        $node=Get-Item -LiteralPath $record.path -Force
        while ($null -ne $node) {
            Require (!($node.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'ASiC public host input uses a reparse point.'
            $node=if($node -is [IO.FileInfo]){$node.Directory}else{$node.Parent}
        }
        $files+=$record
    }
    $root=Join-Path $RepositoryRoot $assetRoot
    Require (@(Get-ChildItem -LiteralPath $root -Force).Count -eq 10) 'ASiC fixture directory contains unexpected entries.'
    SameIds @((Get-ChildItem -LiteralPath $root -File -Force).Name) @($contract.fixtures | ForEach-Object { Split-Path -Leaf $_.path }) $false
    return @{contract=$contract;files=$files;fixtureRoot=$root}
}

function Read-AsicPublicHostReport($Spec,$Context,$Native,[string]$SocketDirectory) {
    $lf=[string][char]10
    $crlf=[string][char]13+$lf
    $launcher='Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir=' + $SocketDirectory
    Require ($Native.nativeExit -eq 0 -and $Native.stdout -is [string] -and
        $Native.stderr -cin @('',($launcher + $lf),($launcher + $crlf)) -and
        $Native.stdout.Replace($crlf,$lf) -ceq (($Context.contract.cases.stdout -join $lf)+$lf)) 'ASiC public host observations differ.'
    return [ordered]@{schema='asic-public-host-derived-report-v1';matrix=$Spec.matrix;matrixSha256=$Spec.matrixSha256;
        completed=$true;allPassed=$true
        cases=@($Context.contract.cases | ForEach-Object { [ordered]@{id=$_.id;status='PASS';observation=$_.stdout} })}
}
