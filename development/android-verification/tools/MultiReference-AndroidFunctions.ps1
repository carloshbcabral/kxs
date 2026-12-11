# Read-only profile admission; generic bounded JSON and byte helpers reuse the existing framework.
. "$PSScriptRoot/Detached-AndroidFunctions.ps1"
. "$PSScriptRoot/Assert-MultiReferenceQualificationRoot.ps1"

function Assert-MrHostNativeIdentity($Controller,$Launch) {
    Assert-Dd ((Test-DdTrue $Controller.passed) -and (Test-DdTrue $Controller.exited) -and (Test-DdFalse $Controller.timedOut) -and (Test-DdInteger $Controller.nativeExit) -and $Controller.nativeExit -eq 0 -and (Test-DdInteger $Controller.pid) -and $Controller.pid -gt 0 -and (Test-DdInteger $Launch.pid) -and $Launch.pid -eq $Controller.pid -and @($Controller.warnings).Count -eq 0) 'MR_HOST_NATIVE_IDENTITY'
}

function Get-MrContext([string]$PreparedInputs) {
    $build=Split-Path -Parent ([IO.Path]::GetFullPath($PreparedInputs))
    $null=Assert-MultiReferenceQualificationRoot $build
    $prepared=Read-DdJson $PreparedInputs
    $toolProjectRoot=[IO.Path]::GetFullPath('..',$PSScriptRoot)
    $repo=[IO.Path]::GetFullPath('../..',$toolProjectRoot)
    $selection=Read-DdJson (Join-Path $toolProjectRoot 'multireference-source-selection.json')
    Assert-Dd ($selection.schema -ceq 'kxs-android-source-selection-v1' -and $selection.profile -ceq 'MultiReference' -and (Test-DdInteger $selection.expectedCount) -and $selection.expectedCount -eq 34 -and $selection.sharedSourceManifestSha256 -ceq $prepared.sharedSourceManifest.sha256 -and (Test-DdTrue $selection.compileNoFriend)) 'MR_SOURCE_SELECTION'
    $selected=@($selection.sharedSources)+@($selection.consumerSources)
    Assert-Dd ($selected.Count -eq 34 -and @($selection.sharedSources).Count -eq 29 -and @($selection.consumerSources).Count -eq 5) 'MR_SOURCE_SELECTION'
    $expectedOrigins=@($selected|ForEach-Object{[IO.Path]::GetFullPath((Join-Path $repo $_))})
    $origins=@($prepared.sourceOriginMap|ForEach-Object{[IO.Path]::GetFullPath($_.origin.path)})
    Assert-Dd ((@($expectedOrigins|Sort-Object)-join '|') -ceq (@($origins|Sort-Object)-join '|')) 'MR_SOURCE_SELECTION'
    foreach($record in @($prepared.producerManifest,$prepared.sharedSourceManifest,$prepared.hostBinding.inputs,$prepared.hostBinding.controller,$prepared.hostBinding.launch,$prepared.hostBinding.argumentFile,$prepared.hostBinding.observations,$prepared.hostBinding.keyUsage,$prepared.hostBinding.publicDeclaration)){Assert-MultiReferenceBoundFile $record}
    $hostController=Read-DdJson $prepared.hostBinding.controller.path
    $hostLaunch=Read-DdJson $prepared.hostBinding.launch.path
    Assert-MrHostNativeIdentity $hostController $hostLaunch
    Assert-MultiReferenceBoundFile $hostLaunch.executable
    # The key root is obtained from the bound host argfile, never the output usage directory.
    $arguments=@(foreach($line in [IO.File]::ReadAllLines($prepared.hostBinding.argumentFile.path)){
        Assert-Dd ($line -cmatch '^"(?:[^"\\]|\\[\\"])*"$') 'MR_HOST_ARGUMENT_FILE'
        $line.Substring(1,$line.Length-2).Replace('\"','"').Replace('\\','\')
    })
    $reconstructed=& (Join-Path $toolProjectRoot 'Prepare-MultiReferenceInputs.ps1') -ArtifactManifest $prepared.producerManifest.path -RepoRoot $repo -PairedFixtureDirectory $arguments[-1] -ExpectedObservations $prepared.hostBinding.observations.path -HostInputsManifest $prepared.hostBinding.inputs.path -HostControllerReceipt $prepared.hostBinding.controller.path -SourceMappings $prepared.sourceOriginMap
    Assert-Dd ((@($prepared.assets.asset|Sort-Object -CaseSensitive)-join '|') -ceq (@($reconstructed.assets.asset|Sort-Object -CaseSensitive)-join '|')) 'MR_ASSET_MEMBERSHIP'
    foreach($asset in $prepared.assets){
        $expected=@($reconstructed.assets|Where-Object asset -CEQ $asset.asset)
        Assert-Dd ($expected.Count -eq 1 -and [IO.Path]::GetFullPath($asset.path) -ieq [IO.Path]::GetFullPath($expected[0].path) -and $asset.bytes -eq $expected[0].bytes -and $asset.sha256 -ceq $expected[0].sha256) 'MR_ASSET_ORIGIN'
    }
    Assert-DdMembers $prepared.hostBinding @($reconstructed.hostBinding.psbase.Keys) 'MR_HOST_BINDING'
    foreach($name in $reconstructed.hostBinding.psbase.Keys){
        $actual=$prepared.hostBinding[$name];$expected=$reconstructed.hostBinding[$name]
        Assert-Dd ([IO.Path]::GetFullPath($actual.path) -ieq [IO.Path]::GetFullPath($expected.path) -and $actual.bytes -eq $expected.bytes -and $actual.sha256 -ceq $expected.sha256) 'MR_HOST_BINDING'
    }
    $binding=Read-DdJson $prepared.runtimeBinding.path
    foreach($name in @('schema','profile','coordinate','aarSha256','classesJarSha256','hostObservationsSha256','sharedSourceManifestSha256','pairedKeyManifestSha256','publicDeclarationSha256','matrixSha256')){
        Assert-Dd ($binding[$name] -is [string] -and $binding[$name] -ceq $reconstructed.binding[$name]) 'MR_RUNTIME_BINDING'
    }
    Assert-DdMembers $binding.assetSha256 @($reconstructed.binding.assetSha256.psbase.Keys) 'MR_ASSET_MEMBERSHIP'
    foreach($name in $reconstructed.binding.assetSha256.psbase.Keys){Assert-Dd ($binding.assetSha256[$name] -ceq $reconstructed.binding.assetSha256[$name]) 'MR_ASSET_HASH'}
    $assets=@{};foreach($asset in $prepared.assets){$assets[$asset.asset]=$asset}
    $matrix=Read-DdJson $assets['matrix.json'].path
    Assert-Dd ($matrix.schema -ceq 'same-document-multireference-behavior-matrix-v1' -and $assets['matrix.json'].sha256 -ceq 'f69ea90c3f4dcbdc7bd675276d8418bed6416e3cb62f99dd89b8159f14802277') 'MR_MATRIX'
    $hostRows=@([IO.File]::ReadAllLines($prepared.hostBinding.observations.path)|ForEach-Object{,$_.Split([char]9)})
    $expected=@($matrix.cases)+@($matrix.supplements)
    Assert-Dd ($hostRows.Count -eq 89 -and $expected.Count -eq 89) 'MR_EXPECTED_ROWS'
    $context=@{prepared=$prepared;binding=$binding;build=$build;toolRoot=$PSScriptRoot;toolProjectRoot=$toolProjectRoot;repo=$repo;assets=$assets;matrix=$matrix;expected=$expected;host=$hostRows;usage=[IO.File]::ReadAllText($prepared.hostBinding.keyUsage.path).Replace("`r`n","`n")}
    $null=Assert-MrWire (([IO.File]::ReadAllText($prepared.hostBinding.observations.path)).Replace("`r`n","`n")) $context 'HOST'
    $context
}

function Assert-MrWire([string]$Text,$Context,[ValidateSet('HOST','ANDROID')][string]$Platform) {
    Assert-Dd ($Text.EndsWith("`n",[StringComparison]::Ordinal) -and !$Text.Contains("`r")) 'MR_WIRE_ENCODING'
    $lines=$Text.Substring(0,$Text.Length-1).Split([char]10)
    Assert-Dd ($lines.Count -eq 89) 'MR_ROW_COUNT'
    $rows=@(for($index=0;$index -lt 89;$index++){
        $parts=$lines[$index].Split([char]9);$plan=$Context.expected[$index]
        Assert-Dd ($parts.Count -eq 7 -and $parts[0] -ceq $plan.id) 'MR_ROW_ID'
        $isHostOpaque=$Platform -ceq 'HOST' -and $plan.id -ceq 'K01'
        Assert-Dd ($parts[1] -ceq $(if($isHostOpaque){'NOT_EXECUTED_PLATFORM_CAPABILITY'}else{'PASS'})) 'MR_ROW_STATUS'
        foreach($pair in @(@(2,'creationCalls'),@(3,'verificationCalls'),@(4,'constructorChecks'))){
            $expected=if($isHostOpaque){0}else{$plan[$pair[1]]}
            Assert-Dd ($parts[$pair[0]] -ceq [string]$expected) 'MR_ROW_COUNTS'
        }
        Assert-Dd ($parts[5] -ceq [string]([int]$parts[2]+[int]$parts[3])) 'MR_ATOMIC_ACCOUNTING'
        $details=@(if($parts[6].Length -gt 0){$parts[6].Split([char]124)})
        if($isHostOpaque){Assert-Dd ($details.Count -eq 0) 'MR_HOST_K01'}
        elseif($plan.id -ceq 'K01'){
            Assert-Dd ($parts[6] -ceq 'ANDROID_OPAQUE_KEY_CALLBACK=true|FIXTURE_ENCODING_UNAVAILABLE=true|PAYLOADS=MATCH,MATCH|KEY_ORIGIN_REQUIRES_ANDROID_ADAPTER_EVIDENCE') 'MR_OPAQUE_WITNESS'
        }elseif($plan.id -ceq 'F04'){
            Assert-Dd ($parts[6] -ceq 'ENTRY_MAIN=true|PRIVATE_METADATA_WORKER=true|RESUMED_MAIN=true|PRIVATE_READS=1|EXPORT_READS=0|SAME_CANCELLATION=true') 'MR_PRIVATE_WORKER'
        }elseif($plan.id -ceq 'F11'){
            $scope=if($Platform -ceq 'HOST'){'HOST_MAIN_SURROGATE'}else{'ANDROID_MAIN'}
            Assert-Dd ($parts[6] -cmatch ('^'+$scope+'[|]ENTRY_MAIN=true[|]RESUMED_MAIN=true[|]PUBLIC_READS=[1-9][0-9]*[|]PAYLOAD_READ_DISPATCHED=true$')) 'MR_MAIN_WORKER'
        }else{Assert-Dd ($parts[6] -ceq $Context.host[$index][6]) 'MR_ROW_DETAILS'}
        @{id=$parts[0];status=$parts[1];creationCalls=[int]$parts[2];verificationCalls=[int]$parts[3];constructorChecks=[int]$parts[4];operations=[int]$parts[5];details=$details}
    })
    ,$rows
}
