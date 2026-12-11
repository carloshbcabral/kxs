function Require([bool]$Condition,[string]$Message) { if (-not $Condition) { throw $Message } }

function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

function Json([string]$Path) { Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json }

function Properties([string]$Path) {
    $taskMap=[ordered]@{}
    foreach($taskLine in [IO.File]::ReadAllLines($Path)){$taskAt=$taskLine.IndexOf('=');Require ($taskAt -gt 0 -and $taskAt -lt $taskLine.Length-1) 'Malformed native receipt.';$taskKey=$taskLine.Substring(0,$taskAt);Require (-not $taskMap.Contains($taskKey)) 'Duplicate native receipt key.';$taskMap[$taskKey]=$taskLine.Substring($taskAt+1)}
    $taskMap
}

function Field($Value,[string]$Name) { $taskProperty=$Value.PSObject.Properties[$Name]; if ($null -ne $taskProperty) { $taskProperty.Value } }

function SameIds($Actual,$Expected,[bool]$Ordered) {
    $taskActual=[string[]]@($Actual); $taskExpected=[string[]]@($Expected)
    Require ($taskActual.Count -eq $taskExpected.Count -and @($taskActual|Sort-Object -Unique -CaseSensitive).Count -eq $taskActual.Count) 'Missing, extra or duplicate IDs.'
    if (-not $Ordered) { [Array]::Sort($taskActual,[StringComparer]::Ordinal);[Array]::Sort($taskExpected,[StringComparer]::Ordinal) }
    Require (($taskActual -join "`n") -ceq ($taskExpected -join "`n")) 'Case IDs differ from the registry.'
}

function ValidateReport($taskSpec,$taskResult,[int]$Exit,[string]$ErrorText) {
    Require ($Exit -eq $taskSpec.expectedNativeExit) 'Unexpected native exit.'
    Require ($ErrorText -notmatch '(?im)(?:^|\s)(?:warn(?:ing)?)(?::|\s)|deprecated') 'Blocking runtime diagnostic.'
    $taskDiagnostics=@($ErrorText -split "`r?`n"|Where-Object {$_ -ne '' -and $_ -notmatch '^Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir='})
    if($taskSpec.group -ceq 'raw150') {
        Require ($Exit -eq 1 -and $taskDiagnostics.Count -eq 2 -and $taskDiagnostics[0] -ceq 'Exception in thread "main" java.lang.IllegalStateException: The raw parser matrix retains required failing cases.' -and $taskDiagnostics[1] -cmatch '^\s*at kotlinxmlsigner\.verification\.coverage\.raw\.RawParserObservations\.main\(RawParserObservations\.kt:54\)$') 'Raw150 native1 diagnostic is not exactly the frozen required-failures terminal check.'
    } else {Require ($taskDiagnostics.Count -eq 0) 'Unexpected stderr; preserve for review.'}
    if($taskSpec.group.StartsWith('creation-',[StringComparison]::Ordinal)) {
        ValidateCreationReport $taskSpec $taskResult
        return
    }
    if($taskSpec.group -cin @('ecdsa-codec165','ecdsa-engine167')){Validate-EcdsaReport $taskSpec $taskResult;return}
    if($taskSpec.group -ceq 'enveloping92'){Validate-EnvelopingReport $taskSpec $taskResult;return}
    if($taskSpec.group -ceq 'detached192'){Validate-DetachedReport $taskSpec $taskResult;return}
    if($taskSpec.group -ceq 'multireference88'){Validate-MultiReferenceReport $taskSpec $taskResult;return}
    if($taskSpec.group -ceq 'append42'){Validate-AppendReport $taskSpec $taskResult;return}
    $taskIdentityField=Field $taskSpec 'identityField'; if ($null -eq $taskIdentityField) {$taskIdentityField='matrix'}
    Require ((Field $taskResult $taskIdentityField) -ceq $taskSpec.matrix -and $taskResult.completed -eq $true -and $taskResult.allPassed -eq $taskSpec.expectedAllPassed) 'Report state/matrix differs.'
    $taskMatrixHash=Field $taskSpec 'matrixSha256'; if ($null -ne $taskMatrixHash) { Require ($taskResult.matrixSha256 -ceq $taskMatrixHash) 'Report matrix hash differs.' }
    foreach ($taskPopulation in $taskSpec.populations) {
        $taskRows=@(Field $taskResult $taskPopulation.label)
        if ($taskSpec.group -ceq 'outputView30') { $taskRows=@($taskRows | Where-Object status -CEQ 'PASS') }
        SameIds @($taskRows|ForEach-Object id) $taskPopulation.ids ($null -ne $taskMatrixHash)
        if ($taskSpec.group -ceq 'raw150') {
            $taskExpected=Json (Join-Path $verificationInputRoot 'matrices/raw150-expected.json')
            foreach ($taskRow in $taskRows) { $taskFrozen=@($taskExpected.cases|Where-Object id -CEQ $taskRow.id); Require ($taskFrozen.Count -eq 1 -and $taskRow.status -ceq $taskFrozen[0].status -and ($taskRow|ConvertTo-Json -Depth 30 -Compress) -ceq ($taskFrozen[0]|ConvertTo-Json -Depth 30 -Compress)) 'Raw observation changed.' }
            Require ($taskResult.observationSha256 -ceq $taskSpec.observationSha256 -and @($taskRows|Where-Object status -CEQ 'FAIL').Count -eq 14) 'Raw failures were omitted or reclassified.'
        } else { Require (@($taskRows|Where-Object status -CNE 'PASS').Count -eq 0) 'Executable row did not pass.' }
    }
    if ($taskSpec.group -ceq 'outputView30') { SameIds @($taskResult.cases|Where-Object status -CEQ 'NOT_EXECUTED'|ForEach-Object id) $taskSpec.pendingOriginalIds $false; Require ($taskResult.executionComplete -eq $false -and $taskResult.executableGroupPassed -eq $true -and @($taskResult.cases).Count -eq 42) 'Pending OV states changed.' }
    if($taskSpec.group -ceq 'public-gap12'){Validate-PublicGapReport $taskSpec $taskResult}
    if ($taskSpec.group -ceq 'projection13') { Require ($taskResult.pairedOperations -eq 23 -and $taskResult.observerOffCalls -eq 23 -and $taskResult.observerOnCalls -eq 23 -and $taskResult.completedWrites -eq 39 -and $taskResult.expectedAbortedWrites -eq 7) 'Writer operation counts differ.' }
    if ($taskSpec.group -ceq 'security92') {
        Require ($taskResult.executionComplete -eq $true -and $taskResult.count -eq 92) 'Supplement execution is incomplete.'
        for($taskIndex=0;$taskIndex -lt 92;$taskIndex++) {
            $taskSubject=if($taskIndex -lt 88){'INTERNAL_CONTRACT'}else{'PUBLIC_FACADE'}
            Require ($taskResult.cases[$taskIndex].subject -ceq $taskSubject -and $taskResult.cases[$taskIndex].observation.code -ceq 'MATCH') 'Supplement subject or typed observation differs.'
        }
    }
    if ($taskSpec.group -ceq 'preflight9') {
        Require ($taskResult.executionComplete -eq $true -and $taskResult.count -eq 9) 'Focused execution is incomplete.'
        foreach($taskRow in $taskResult.cases) {Require ($taskRow.subject -ceq 'PUBLIC_FACADE' -and $taskRow.observation.code -ceq 'MATCH') 'Focused subject or typed observation differs.'}
    }
    if ($taskSpec.matrix -ceq 'reference-engine-contract-v1') {
        $expectedR70=Json $collectionInputs.currentR70Report.path
        foreach($key in @('closedResolverAudit','closedResolverAuditSha256','closedResolverSourceSha256','closedResolverAndroidClassesSha256','closedResolverHostClassesSha256','closedResolverDependenciesSha256')){Require ((Field $taskResult $key) -ceq (Field $expectedR70 $key)) 'R70 current fingerprint mismatch.'}
    }
}

# These five adapters retain the original public wire validators and raw native output.
# The JSON is an explicitly derived index of successfully validated wire rows, never an oracle.
function ValidateCreationReport($Spec,$Value) {
    Require ($Value.schema -ceq 'dev9-creation-validated-wire-index-v1' -and $Value.completed -eq $true -and $Value.allPassed -eq $true -and $Value.matrix -ceq $Spec.matrix) 'Creation wire index state differs.'
    foreach($r in $Value.wireFiles){Require ((Hash $r.path) -ceq $r.sha256) 'Creation original wire changed.'}
    Require ((Hash $Value.process.path) -ceq $Value.process.sha256) 'Creation native process record changed.'
    $actualProcess=Json $Value.process.path
    . $Spec.wireValidator
    function Get-HostHash([string]$Path){Hash $Path}
    $wire=if($Spec.group -clike 'creation-preservation-*'){Check-PreservationWire $actualProcess $Value.wirePath}
        elseif($Spec.group -ceq 'creation-boundary25'){Check-BoundaryWire $actualProcess $collectionInputs.creation.boundaryIds}
        elseif($Spec.group -ceq 'creation-key-preflight3'){Check-KeyWire $actualProcess $Value.wirePath $collectionInputs.creation.keyExpected}
        elseif($Spec.group -ceq 'creation-cumulative4'){Check-CumulativeWire $actualProcess $Value.wirePath}
        else{throw 'Unknown creation wire adapter.'}
    Require ($wire.passed -eq $true) 'Actual public creation wire contract failed.'
    SameIds @($Value.identifiedCases|ForEach-Object id) $Spec.populations[0].ids $true
    Require (@($Value.identifiedCases|Where-Object status -CNE 'PASS').Count -eq 0) 'Creation wire index contains failure.'
    if($Spec.group -clike 'creation-preservation-*'){Require ($Value.nestedMutationAssertions -eq 144 -and $wire.mutationRows -eq 144 -and $wire.wrongPairRows -eq 1) 'Creation mutation or wrong-pair count differs.'}
}

