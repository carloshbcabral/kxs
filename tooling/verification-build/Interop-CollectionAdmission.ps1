# Collection admission is IO-only. Normal and historical reconciled results remain distinct.
function Get-InteropNormalCollectionScope([string]$InputPath, [string]$InputHash) {
    if (![IO.Path]::IsPathFullyQualified($InputPath) -or $InputHash -cnotmatch '^[a-f0-9]{64}$' -or
        (Get-FileHash -LiteralPath $InputPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $InputHash) {
        throw 'INTEROP_COLLECTION_INPUT_PIN_CHANGED'
    }
    $inputs = Get-Content -LiteralPath $InputPath -Raw | ConvertFrom-Json -DateKind String
    if ($inputs.schema -cne 'verification-runner-inputs-v1') { throw 'INTEROP_COLLECTION_INPUT_SCHEMA_CHANGED' }
    if ($null -eq $inputs.PSObject.Properties['coverageScope']) {
        return @{ name = 'FULL37'; as4Odf = $false; as4Pools = $false; groups = 37; processes = 74; receipts = 148; productClasses = 346 }
    }
    . (Join-Path $inputs.repositoryRoot 'verification/test-inputs/validators/Report-Functions.ps1')
    $runnerRoot = Join-Path $inputs.repositoryRoot 'tooling/verification-runner'
    $recipePath = Join-Path $runnerRoot 'recipe-manifest.json'
    Require ([string]::Equals([IO.Path]::GetFullPath($inputs.runnerRecipe.path), $recipePath, [StringComparison]::OrdinalIgnoreCase) -and
        (Get-Item -LiteralPath $recipePath).Length -eq $inputs.runnerRecipe.bytes -and
        (Hash $recipePath) -ceq $inputs.runnerRecipe.sha256) 'INTEROP_COLLECTION_RECIPE_CHANGED'
    $recipe = Json $recipePath
    $checks = @($recipe.files | Where-Object path -CEQ 'Checks.ps1')
    $checksPath = Join-Path $runnerRoot 'Checks.ps1'
    Require ($recipe.schema -ceq 'verification-runner-recipe-v1' -and $checks.Count -eq 1 -and
        (Get-Item -LiteralPath $checksPath).Length -eq $checks[0].bytes -and
        (Hash $checksPath) -ceq $checks[0].sha256) 'INTEROP_COLLECTION_SCOPE_CHECKER_CHANGED'
    . $checksPath
    $scope = Get-RunnerCoverageScope $inputs
    $baseline = Json (Join-Path $inputs.repositoryRoot 'verification/test-inputs/registry.json')
    Initialize-RunnerCoverageRegistry $inputs $baseline
    return @{ name = "FULL$($scope.groups)"; as4Odf = $scope.as4Odf; as4Pools = $scope.as4Pools; groups = $scope.groups; processes = 2 * $scope.groups; receipts = 4 * $scope.groups; productClasses = $scope.productShape.productClasses }
}

function Assert-InteropCollectionModeValues($Producer, $Assessment) {
    $mode = if ($Producer.ContainsKey('collectionMode')) { $Producer.collectionMode } else { 'IO' }
    if ($mode -cnotin @('IO','Normal')) { throw 'INTEROP_COLLECTION_MODE_INVALID' }
    $scope = @{ processes = 74; receipts = 148 }
    if ($mode -ceq 'Normal' -and $Producer.ContainsKey('runnerInputs')) {
        if (!$Assessment.ContainsKey('inputs') -or
            ![string]::Equals([IO.Path]::GetFullPath($Producer.runnerInputs.path), [IO.Path]::GetFullPath($Assessment.inputs.path), [StringComparison]::OrdinalIgnoreCase) -or
            $Producer.runnerInputs.sha256 -cne $Assessment.inputs.sha256) {
            throw 'INTEROP_COLLECTION_INPUT_PIN_CHANGED'
        }
        $scope = Get-InteropNormalCollectionScope $Assessment.inputs.path $Assessment.inputs.sha256
    }
    if (!$Assessment.completed -or !$Assessment.collectionPassed -or $Assessment.freshTraces -ne $scope.processes -or $Assessment.freshModuleReceipts -ne $scope.receipts -or $Assessment.originalControllerExitRewritten -or $Assessment.parentReceiptOrTimestampsInvented -or $Assessment.originalControllerExit -ne $Producer.originalControllerExit) { throw 'INTEROP_COLLECTION_ADMISSION_CHANGED' }
    if ($mode -ceq 'Normal') {
        if ($Assessment.schema -cne 'portable-verification-collection-owned-v1' -or $Assessment.status -cne 'PARENT_ADMITTED' -or $Assessment.originalControllerExit -ne 0 -or !$Assessment.parentOwnedProcessReceiptAvailable -or $Producer.ContainsKey('supersedes')) { throw 'INTEROP_NORMAL_OWNED_PARENT_REQUIRED' }
    } else {
        if ($Assessment.schema -cne 'portable-verification-collection-io-reconciled-v1' -or $Assessment.status -cne 'IO_RECONCILED' -or $Assessment.originalControllerExit -ne 1 -or $Assessment.parentOwnedProcessReceiptAvailable) { throw 'INTEROP_LEGACY_RECONCILIATION_REQUIRED' }
    }
    return $mode
}

function Get-InteropOwnedCollectionRecords([string]$AssessmentPath, [string]$InputPath) {
    # Reuse the existing full collection and real parent readers in a separate local scope.
    & {
        param($OwnedAssessmentPath, $OwnedInputPath)
        $runnerInputPath = [IO.Path]::GetFullPath($OwnedInputPath)
        $runnerInputs = Get-Content -LiteralPath $runnerInputPath -Raw | ConvertFrom-Json -DateKind String
        $expectedRunnerInputHash = (Get-FileHash -LiteralPath $runnerInputPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $runnerRoot = Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner'
        . (Join-Path $PSScriptRoot 'Collection-SourceArchive.ps1')
        Initialize-CollectionSourceArchive '' ''
        . (Join-Path $runnerRoot 'Bootstrap.ps1')
        . (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $runnerInputs.repositoryRoot -ReferenceAuditReport $runnerInputs.currentR70Report.path -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
        . (Join-Path $runnerRoot 'Checks.ps1')
        Initialize-RunnerCoverageRegistry $runnerInputs $verificationRegistry
        $coverageScope = Get-RunnerCoverageScope $runnerInputs
        . (Join-Path $runnerRoot 'Primary.ps1')
        . (Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')
        . (Join-Path $PSScriptRoot 'Collection-Parent.ps1')
        . (Join-Path $PSScriptRoot 'Report-CoverageInputs.ps1')
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/detekt-source/Warning-Policy.ps1')
        $assessmentRecord = Report-Record $OwnedAssessmentPath
        $collectionAssessment = Read-ReportJson $OwnedAssessmentPath
        $collectionRoot = Split-Path -Parent ([IO.Path]::GetFullPath($OwnedAssessmentPath))
        $CollectionMode = 'Normal'
        $reportingBoundFiles = @()
        Assert-ReportCollection
        $parent = Read-CollectionParent $collectionAssessment.parentDirectory $collectionRoot
        $records = @($collectionAssessment.files) + @($assessmentRecord)
        foreach ($name in @('invocation','launch','result','stdout','stderr')) { $records += Report-Record $parent[$name] }
        foreach ($name in @('Collection-Parent.ps1','Report-CoverageInputs.ps1','Read-CollectionIdentity.ps1','Collection-SourceArchive.ps1')) { $records += Report-Record (Join-Path $PSScriptRoot $name) }
        foreach ($name in @('Bootstrap.ps1','Checks.ps1','Primary.ps1')) { $records += Report-Record (Join-Path $runnerRoot $name) }
        @{ records = $records; parentNativeExit = $parent.nativeExit; parentPid = $parent.pid; fullCollectionRevalidated = $true; archivedSourcesUsed = $false; nativeProcessesStarted = 0; scope = "FULL$($coverageScope.groups)" }
    } $AssessmentPath $InputPath
}
