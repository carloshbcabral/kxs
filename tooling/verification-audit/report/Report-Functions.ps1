function Require([bool]$Condition,[string]$Message) { if (-not $Condition) { throw $Message } }

function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

function Json([string]$Path) { Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json }

function Write-CollectionJson([string]$Path,$Value) { Require (!(Test-Path -LiteralPath $Path)) 'Preserve prior collection output.';[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Path)))|Out-Null;[IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 40)+"`n",[Text.UTF8Encoding]::new($false)) }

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
    $taskIdentityField=Field $taskSpec 'identityField'; if ($null -eq $taskIdentityField) {$taskIdentityField='matrix'}
    Require ((Field $taskResult $taskIdentityField) -ceq $taskSpec.matrix -and $taskResult.completed -eq $true -and $taskResult.allPassed -eq $taskSpec.expectedAllPassed) 'Report state/matrix differs.'
    $taskMatrixHash=Field $taskSpec 'matrixSha256'; if ($null -ne $taskMatrixHash) { Require ($taskResult.matrixSha256 -ceq $taskMatrixHash) 'Report matrix hash differs.' }
    foreach ($taskPopulation in $taskSpec.populations) {
        $taskRows=@(Field $taskResult $taskPopulation.label)
        if ($taskSpec.group -ceq 'outputView30') { $taskRows=@($taskRows | Where-Object status -CEQ 'PASS') }
        SameIds @($taskRows|ForEach-Object id) $taskPopulation.ids ($null -ne $taskMatrixHash)
        if ($taskSpec.group -ceq 'raw150') {
            Require ((Get-RawObservationFingerprint $taskRows) -ceq $taskSpec.observationSha256) 'Exact ordered raw semantic observations changed.'
            SameIds @($taskRows|Where-Object status -CEQ 'FAIL'|ForEach-Object id) $taskPopulation.knownFailIds $true
            Require ($taskResult.observationSha256 -ceq $taskSpec.observationSha256 -and @($taskRows|Where-Object status -CEQ 'FAIL').Count -eq 14) 'Raw failures were omitted or reclassified.'
        } else { Require (@($taskRows|Where-Object status -CNE 'PASS').Count -eq 0) 'Executable row did not pass.' }
    }
    if ($taskSpec.group -ceq 'outputView30') { SameIds @($taskResult.cases|Where-Object status -CEQ 'NOT_EXECUTED'|ForEach-Object id) $taskSpec.pendingOriginalIds $false; Require ($taskResult.executionComplete -eq $false -and $taskResult.executableGroupPassed -eq $true -and @($taskResult.cases).Count -eq 42) 'Pending OV states changed.' }
    if($taskSpec.group -ceq 'public-gap12'){Validate-PublicGapReport $taskSpec $taskResult}
    if ($taskSpec.group -ceq 'projection13') { Require ($taskResult.pairedOperations -eq 23 -and $taskResult.observerOffCalls -eq 23 -and $taskResult.observerOnCalls -eq 23 -and $taskResult.completedWrites -eq 39 -and $taskResult.expectedAbortedWrites -eq 7) 'Writer operation counts differ.' }
    if ($taskSpec.group -ceq 'security52') {
        Require ($taskResult.executionComplete -eq $true -and $taskResult.count -eq 52) 'Supplement execution is incomplete.'
        for($taskIndex=0;$taskIndex -lt 52;$taskIndex++) {
            $taskSubject=if($taskIndex -lt 48){'INTERNAL_CONTRACT'}else{'PUBLIC_FACADE'}
            Require ($taskResult.cases[$taskIndex].subject -ceq $taskSubject -and $taskResult.cases[$taskIndex].observation.code -ceq 'MATCH') 'Supplement subject or typed observation differs.'
        }
    }
    if ($taskSpec.group -ceq 'preflight9') {
        Require ($taskResult.executionComplete -eq $true -and $taskResult.count -eq 9) 'Focused execution is incomplete.'
        foreach($taskRow in $taskResult.cases) {Require ($taskRow.subject -ceq 'PUBLIC_FACADE' -and $taskRow.observation.code -ceq 'MATCH') 'Focused subject or typed observation differs.'}
    }
    if ($taskSpec.matrix -ceq 'reference-engine-contract-v1') {
        Require ((Hash $collectionInputs.r70Proof.path) -ceq $collectionInputs.r70Proof.sha256) 'Local R70 proof bytes differ.'
        $null=Assert-LiveR70Proof $collectionInputs.r70Proof.path $collectionInputs.r70Proof.sha256 ''
        $proof=Json $collectionInputs.r70Proof.path
        Require ($proof.status -ceq 'STATIC_SCOPE_PASS' -and $proof.schema -ceq 'local-post-snapshot-resolver-capability-proof-v1') 'Current locally generated R70 proof required.'
        Require ($taskResult.closedResolverAudit -ceq 'HASH_BOUND' -and $taskResult.closedResolverAuditSha256 -ceq $collectionInputs.r70Proof.sha256) 'R70 proof binding differs.'
        foreach($part in @('Source','AndroidClasses','HostClasses','Dependencies')){Require ((Field $taskResult ('closedResolver'+$part+'Sha256')) -ceq (Field $proof.fingerprints $part)) 'R70 current fingerprint mismatch.'}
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

function NativeSummary([string]$XmlPath,[string]$Kind) {
    $taskSettings=[Xml.XmlReaderSettings]::new(); $taskSettings.DtdProcessing=[Xml.DtdProcessing]::Ignore; $taskSettings.XmlResolver=$null
    $taskReader=[Xml.XmlReader]::Create($XmlPath,$taskSettings);$taskDocument=[Xml.XmlDocument]::new();$taskDocument.XmlResolver=$null
    try {$taskDocument.Load($taskReader)} finally {$taskReader.Dispose()}
    $taskTotals=[ordered]@{}
    if ($Kind -ceq 'vendor') {
        $taskFields=[ordered]@{}; foreach($taskLine in [IO.File]::ReadAllLines((Join-Path $taskRoot 'inputs/vendor.identity'))) {$taskAt=$taskLine.IndexOf('=');$taskFields[$taskLine.Substring(0,$taskAt)]=$taskLine.Substring($taskAt+1)}
        $taskLines=@($taskFields.addedLines.Split(',')|ForEach-Object {[int]$_})
        $taskRows=@($taskDocument.SelectNodes('/report/package/sourcefile[@name="KtXmlReader.kt"]/line')|Where-Object {[int]$_.nr -in $taskLines})
        Require ($taskRows.Count -eq 51 -and @($taskRows|ForEach-Object nr|Sort-Object -Unique).Count -eq 51) 'Native patch ownership is not51 unique executable lines.'
        $taskTotals.lineCovered=[long]@($taskRows|Where-Object {[long]$_.ci -gt 0}).Count;$taskTotals.lineTotal=[long]51
        $taskTotals.branchCovered=[long]($taskRows|Measure-Object cb -Sum).Sum;$taskTotals.branchTotal=$taskTotals.branchCovered+[long]($taskRows|Measure-Object mb -Sum).Sum
    } else {
        foreach($taskType in @('LINE','BRANCH')) {$taskCounters=@($taskDocument.SelectNodes('/report/counter[@type="'+$taskType+'"]'));Require ($taskCounters.Count -eq 1) 'Missing/duplicate native root counter.';$taskCovered=[long]$taskCounters[0].covered;$taskMissed=[long]$taskCounters[0].missed;Require ($taskCovered -ge 0 -and $taskMissed -ge 0 -and $taskCovered+$taskMissed -gt 0) 'Empty/invalid native counter.';$taskPrefix=$taskType.ToLowerInvariant();$taskTotals[($taskPrefix+'Covered')]=$taskCovered;$taskTotals[($taskPrefix+'Total')]=$taskCovered+$taskMissed}
    }
    $taskTotals.linePass=([bigint]$taskTotals.lineCovered*100 -ge [bigint]$taskTotals.lineTotal*95)
    $taskTotals.branchPass=([bigint]$taskTotals.branchCovered*100 -ge [bigint]$taskTotals.branchTotal*90)
    [ordered]@{schema='native-coverage-summary-v1';engine=$Engine;kind=$Kind;xmlSha256=(Hash $XmlPath);lineCovered=$taskTotals.lineCovered;lineTotal=$taskTotals.lineTotal;branchCovered=$taskTotals.branchCovered;branchTotal=$taskTotals.branchTotal;linePass=$taskTotals.linePass;branchPass=$taskTotals.branchPass;normalization=$false;executionState='ACTUAL_NATIVE_REPORT'}
}
