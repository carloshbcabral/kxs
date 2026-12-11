param([Parameter(Mandatory)][string]$DestinationDirectory)
$project = [IO.Path]::GetFullPath('../..',$PSScriptRoot)
. (Join-Path $project 'development/interop-verification/tools/Common.ps1')
. (Join-Path $PSScriptRoot 'Interop-CollectionAdmission.ps1')
. (Join-Path $PSScriptRoot 'Collection-Parent.ps1')
$recipes = @(
    @{ id = 'NORMAL_PARENT0'; expected = $null },
    @{ id = 'NORMAL_PARENT1_WITH_SUCCESS_MARKER'; expected = 'COLLECTION_PARENT_NOT_SUCCESSFUL' },
    @{ id = 'LEGACY_SCHEMA_AS_NORMAL'; expected = 'INTEROP_NORMAL_OWNED_PARENT_REQUIRED' },
    @{ id = 'NORMAL_WRONG_INVOCATION'; expected = 'COLLECTION_PARENT_ARGUMENT_MISMATCH' },
    @{ id = 'LEGACY_PARENT1_PRESERVED'; expected = $null }
)
$rows = @(foreach ($recipe in $recipes) {
    $inputHash = 'a' * 64
    $collection = Join-Path $project 'verification/build/SYNTHETIC_IO_ONLY/full/attempt-001'
    $arguments = @('-NoLogo','-NoProfile','-File',(Join-Path $project 'tooling/verification-runner/Run.ps1'),'-Inputs',(Join-Path $project 'verification/build/SYNTHETIC_IO_ONLY.json'),'-ExpectedInputSha256',$inputHash,'-Phase','Full','-Attempt','attempt-001','-InputControls',(Join-Path $project 'verification/build/SYNTHETIC_IO_CONTROLS.json'),'-ExpectedInputControlsSha256',('b'*64))
    $producer = @{ collectionMode = 'Normal'; originalControllerExit = 0 }
    $assessment = @{ schema = 'portable-verification-collection-owned-v1'; status = 'PARENT_ADMITTED'; completed = $true; collectionPassed = $true; freshTraces = 74; freshModuleReceipts = 148; originalControllerExitRewritten = $false; parentReceiptOrTimestampsInvented = $false; originalControllerExit = 0; parentOwnedProcessReceiptAvailable = $true }
    $invocation = [pscustomobject]@{ schema = 'owned-full-collection-invocation-v1'; phase = 'Full'; mode = 'Normal'; inputs = @{ sha256 = $inputHash }; collectionDirectory = $collection }
    $launch = [pscustomobject]@{ pid = 4242; arguments = @($arguments) }
    $native = [pscustomobject]@{ pid = 4242; passed = $true; nativeExit = 0; exited = $true; timedOut = $false; warnings = @(); stdout = 'VERIFICATION_FULL_COLLECTION_PASS_NATIVE_REPORTERS_AND_THRESHOLDS_SEPARATE' }
    switch ($recipe.id) {
        'NORMAL_PARENT1_WITH_SUCCESS_MARKER' { $native.nativeExit = 1 }
        'LEGACY_SCHEMA_AS_NORMAL' { $assessment.schema = 'portable-verification-collection-io-reconciled-v1'; $assessment.status = 'IO_RECONCILED' }
        'NORMAL_WRONG_INVOCATION' { $launch.arguments[9] = 'Pilot' }
        'LEGACY_PARENT1_PRESERVED' { $producer.collectionMode = 'IO'; $producer.originalControllerExit = 1; $assessment.schema = 'portable-verification-collection-io-reconciled-v1'; $assessment.status = 'IO_RECONCILED'; $assessment.originalControllerExit = 1; $assessment.parentOwnedProcessReceiptAvailable = $false }
    }
    $diagnostic = $null
    try {
        $mode = Assert-InteropCollectionModeValues $producer $assessment
        if ($mode -ceq 'Normal') { Assert-CollectionParentValues $invocation $launch $native $arguments $inputHash $collection }
        elseif ($assessment.originalControllerExit -ne 1) { throw 'LEGACY_EXIT_REWRITTEN' }
    } catch { $diagnostic = $_.Exception.Message }
    if ($diagnostic -cne $recipe.expected) { throw ('Synthetic parent preflight failed: '+$recipe.id+': '+$diagnostic) }
    @{ id = $recipe.id; passed = $true; diagnostic = $diagnostic; scope = 'SYNTHETIC_PARENT_AND_MODE_VALUES_ONLY_NOT_FULL_COLLECTION_OR_NATIVE_EVIDENCE' }
})
$out = New-Output $DestinationDirectory
Save-New "$out/result.json" @{ schema = 'interop-normal-parent-io-preflight-v1'; allExpectedIoControlsPassed = $true; count = $rows.Count; cases = $rows; nativeProcessesStarted = 0; actualNormalFull = 'NEX'; endToEndNormalCaptureAdmission = 'NEX'; actualNormalFullQualified = $false; legacyControllerExitPromotedToZero = $false; parentReader = Record (Join-Path $PSScriptRoot 'Collection-Parent.ps1'); collectionModeGuard = Record (Join-Path $PSScriptRoot 'Interop-CollectionAdmission.ps1') }
Record "$out/result.json" | ConvertTo-Json
