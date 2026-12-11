param(
    [Parameter(Mandatory)][string[]]$CellResults,[Parameter(Mandatory)][string[]]$ClosureResults,
    [Parameter(Mandatory)][string[]]$NativeControllerReceipts,[Parameter(Mandatory)][string[]]$ClosureControllerReceipts,
    [Parameter(Mandatory)][string[]]$SharedControlResults,[Parameter(Mandatory)][string]$DestinationDirectory,
    [Parameter(Mandatory)][string]$PreparedInputs
)
. "$PSScriptRoot/Detached-ClosureFunctions.ps1"
. "$PSScriptRoot/Detached-SharedControls.ps1"
$context=Get-DdContext $PreparedInputs;$out=Assert-NewOutput $DestinationDirectory $context.build
Assert-Dd ($CellResults.Count -eq 4 -and $NativeControllerReceipts.Count -eq 4 -and $ClosureResults.Count -eq 2 -and $ClosureControllerReceipts.Count -eq 2 -and $SharedControlResults.Count -eq 4) 'DD_FOUR_MEMBERSHIP'
$expected=@('api30-debug','api30-r8','api37-debug','api37-r8');$rows=@();$owners=@{};$apks=@{};$parentPids=[Collections.Generic.HashSet[int]]::new()
foreach($path in $CellResults){
    $cell=Read-DdJson $path;Assert-Dd ($cell.cell -cin $expected -and @($rows | Where-Object cell -CEQ $cell.cell).Count -eq 0) 'DD_FOUR_CELL'
    $directory=Split-Path -Parent ([IO.Path]::GetFullPath($path));$bindings=Read-DdJson (Join-Path $directory 'input-bindings.json')
    $controllers=@(foreach($candidate in $NativeControllerReceipts){$native=Read-DdJson $candidate;if($native.pid -eq $cell.nativeParentPid){$candidate}})
    Assert-Dd ($controllers.Count -eq 1 -and $parentPids.Add([int]$cell.nativeParentPid)) 'DD_FOUR_PARENT'
    $admitted=ConvertFrom-DdJson (& "$PSScriptRoot/Read-DetachedCell.ps1" -PreparedInputs $PreparedInputs -CellResult $path -NativeControllerReceipt $controllers[0] | Out-String)
    Assert-Dd ((Test-DdTrue $admitted.passed)) 'DD_FOUR_CELL'
    $common=@(foreach($candidate in $SharedControlResults){$value=Read-DdJson $candidate;if($value.source.platform -ceq 'ANDROID' -and $value.source.cell -ceq $cell.cell -and [IO.Path]::GetFullPath($value.source.directory) -ieq $directory){$candidate}})
    Assert-Dd ($common.Count -eq 1) 'DD_FOUR_SHARED_CONTROLS'
    $controls=Assert-DdSharedControlSet $PreparedInputs 'ANDROID' $directory $controllers[0] $cell.cell (Split-Path -Parent $common[0]) $true
    Assert-Dd ((Test-DdTrue $controls.allPassed) -and (Test-DdTrue $controls.positivePassed) -and $controls.controlCount -eq 24 -and $controls.negativeCount -eq 23 -and $controls.subprobeCount -eq 35) 'DD_FOUR_SHARED_CONTROLS'
    $owner=Read-DdJson $admitted.owner.path;$ownerKey=$admitted.owner.sha256
    if($owners.ContainsKey($ownerKey)){Assert-Dd ($owners[$ownerKey].api -eq $owner.api) 'DD_FOUR_OWNER'}else{$owners[$ownerKey]=@{api=$owner.api;record=$admitted.owner}}
    $variant=if($cell.cell.EndsWith('debug',[StringComparison]::Ordinal)){'debug'}else{'release'}
    if($apks.ContainsKey($variant)){Assert-Dd ($apks[$variant] -ceq $admitted.apk.sha256) 'DD_FOUR_APK'}else{$apks[$variant]=$admitted.apk.sha256}
    $admitted.sharedControls=Get-FileRecord $common[0];$rows+=$admitted
}
Assert-Dd ($owners.Count -eq 2 -and (@($owners.Values.api|Sort-Object)-join ',') -ceq '30,37') 'DD_FOUR_OWNERS'
$closures=@(foreach($path in $ClosureResults){
    $closed=Read-DdJson $path;Assert-Dd ($owners.ContainsKey($closed.owner.sha256)) 'DD_FOUR_CLOSURE'
    $directory=Split-Path -Parent ([IO.Path]::GetFullPath($path));$matches=@(foreach($candidate in $ClosureControllerReceipts){$launch=Read-DdJson (Join-Path (Split-Path -Parent $candidate) 'launch.json');if(@($launch.arguments | Where-Object { [IO.Path]::IsPathFullyQualified($_) -and [IO.Path]::GetFullPath($_) -ieq $directory }).Count -eq 1){$candidate}})
    Assert-Dd ($matches.Count -eq 1) 'DD_FOUR_CLOSURE_PARENT'
    $admitted=Read-DdClosure $path $matches[0] $context;[void]$owners.Remove($closed.owner.sha256);$admitted
})
Assert-Dd ($owners.Count -eq 0) 'DD_FOUR_CLOSURE'
$summary=@{schema='kxs-android-four-cells-v1';profile='Detached';passed=$true;cells=$rows;closures=$closures;apks=$apks;uniqueLogicalRowsPerCell=192;portableFilesPerCell=160;opaqueFilesPerCell=4;generatedPortableFiles=640;generatedOpaqueFiles=16;actualAndroidExecution=$true;sharedControlsPerCell=24;sharedSubprobesPerCell=35;transportNegativesPerCell=14;independentFullXmlVerification='REQUIRES_SEPARATE_ORACLE_OVER_EACH_PORTABLE_AND_OPAQUE_CAPTURE_SET';trust='NOT_ASSESSED';physicalArmHardwareBiometric='NOT_QUALIFIED';releaseQualified=$false}
Write-NewJson (Join-Path $out 'result.json') $summary
$summary | ConvertTo-Json -Depth 40
