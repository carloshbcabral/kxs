param(
    [Parameter(Mandatory)][string[]]$CellResults,[Parameter(Mandatory)][string[]]$ClosureResults,
    [Parameter(Mandatory)][string[]]$NativeControllerReceipts,[Parameter(Mandatory)][string[]]$ClosureControllerReceipts,
    [Parameter(Mandatory)][string]$DestinationDirectory,
    [Parameter(Mandatory)][string]$PreparedInputs
)
. "$PSScriptRoot/Append-ClosureFunctions.ps1"

$context=Get-AppendArtContext $PreparedInputs;$out=Assert-NewOutput $DestinationDirectory $context.build
ASdkRequire ($CellResults.Count -eq 4 -and $NativeControllerReceipts.Count -eq 4 -and $ClosureResults.Count -eq 2 -and $ClosureControllerReceipts.Count -eq 2) 'APPEND_FOUR_MEMBERSHIP'
$expected=@('api30-debug','api30-r8','api37-debug','api37-r8');$rows=@();$owners=@{};$apks=@{};$parentPids=[Collections.Generic.HashSet[int]]::new()
foreach($path in $CellResults){
    $cell=Read-AppendArtJson $path;ASdkRequire ($cell.cell -cin $expected -and @($rows | Where-Object cell -CEQ $cell.cell).Count -eq 0) 'APPEND_FOUR_CELL'
    $directory=Split-Path -Parent ([IO.Path]::GetFullPath($path));$bindings=Read-AppendArtJson (Join-Path $directory 'input-bindings.json')
    $controllers=@(foreach($candidate in $NativeControllerReceipts){$native=Read-AppendArtJson $candidate;if($native.pid -eq $cell.nativeParentPid){$candidate}})
    ASdkRequire ($controllers.Count -eq 1 -and $parentPids.Add([int]$cell.nativeParentPid)) 'APPEND_FOUR_PARENT'
    $admitted=Convert-AppendReportJson (& "$PSScriptRoot/Read-AppendCell.ps1" -PreparedInputs $PreparedInputs -CellResult $path -NativeControllerReceipt $controllers[0] | Out-String)
    ASdkRequire ((ASdkTrue $admitted.passed)) 'APPEND_FOUR_CELL'
    $owner=Read-AppendArtJson $admitted.owner.path;$ownerKey=$admitted.owner.sha256
    if($owners.ContainsKey($ownerKey)){ASdkRequire ($owners[$ownerKey].api -eq $owner.api) 'APPEND_FOUR_OWNER'}else{$owners[$ownerKey]=@{api=$owner.api;record=$admitted.owner}}
    $variant=if($cell.cell.EndsWith('debug',[StringComparison]::Ordinal)){'debug'}else{'release'}
    if($apks.ContainsKey($variant)){ASdkRequire ($apks[$variant] -ceq $admitted.apk.sha256) 'APPEND_FOUR_APK'}else{$apks[$variant]=$admitted.apk.sha256}
    $rows+=$admitted
}
ASdkRequire ($owners.Count -eq 2 -and (@($owners.Values.api|Sort-Object)-join ',') -ceq '30,37') 'APPEND_FOUR_OWNERS'
$closures=@(foreach($path in $ClosureResults){
    $closed=Read-AppendArtJson $path;ASdkRequire ($owners.ContainsKey($closed.owner.sha256)) 'APPEND_FOUR_CLOSURE'
    $directory=Split-Path -Parent ([IO.Path]::GetFullPath($path));$closureControllerMatches=@(foreach($candidate in $ClosureControllerReceipts){$launch=Read-AppendArtJson (Join-Path (Split-Path -Parent $candidate) 'launch.json');if(@($launch.arguments | Where-Object { [IO.Path]::IsPathFullyQualified($_) -and [IO.Path]::GetFullPath($_) -ieq $directory }).Count -eq 1){$candidate}})
    ASdkRequire ($closureControllerMatches.Count -eq 1) 'APPEND_FOUR_CLOSURE_PARENT'
    $admitted=Read-AppendClosure $path $closureControllerMatches[0] $context;[void]$owners.Remove($closed.owner.sha256);$admitted
})
ASdkRequire ($owners.Count -eq 0) 'APPEND_FOUR_CLOSURE'
$summary=@{schema='append-android-four-cells-v1';profile='Append';passed=$true;cells=$rows;closures=$closures;apks=$apks;uniqueLogicalRowsPerCell=43;sharedRowsPerCell=42;signatureCallsPerCell=88;constructorChecksPerCell=0;portableFilesPerCell=68;opaqueFilesPerCell=4;generatedPortableFiles=272;generatedOpaqueFiles=16;referencesPerCell=70;actualAndroidExecution=$true;transportNegativesPerCell=14;commonSharedEnvelopeControls='PENDING_NEW_APPEND_ENVELOPE';independentFullXmlVerification='REQUIRES_SEPARATE_ORACLE_OVER_EACH_PORTABLE_AND_OPAQUE_CAPTURE_SET';trust='NOT_ASSESSED';physicalArmHardwareBiometric='NOT_QUALIFIED';releaseQualified=$false;completeIncrementQualification=$false}
Write-NewJson (Join-Path $out 'result.json') $summary
$summary | ConvertTo-Json -Depth 40
