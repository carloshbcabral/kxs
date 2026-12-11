# Read-only admission of the matched packaged-evidence collection.
. (Join-Path $PSScriptRoot 'Evidence-Common.ps1')
function Read-EvidenceProperties([string]$Path) {
    $fields=[ordered]@{}
    foreach($line in [IO.File]::ReadAllLines($Path)) {
        $at=$line.IndexOf('=')
        if($at -le 0 -or $at -eq $line.Length-1 -or $fields.Contains($line.Substring(0,$at))){throw 'Malformed or duplicate evidence property.'}
        $fields[$line.Substring(0,$at)]=$line.Substring($at+1)
    }
    return $fields
}
function Get-EvidenceTextHash([string]$Text) {
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant()
}
function Get-EvidenceTreeHash($Rows,[string]$Root,[string]$PathKey='path') {
    $tree=[Collections.Generic.SortedDictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach($row in $Rows){$relative=[IO.Path]::GetRelativePath($Root,$row[$PathKey]).Replace([char]92,[char]47);$tree.Add($relative,$row.sha256)}
    $lines=@($tree.GetEnumerator()|ForEach-Object {$_.Key+'='+$_.Value})
    return Get-EvidenceTextHash (($lines -join "`n")+"`n")
}
function Get-EvidenceIdentityTreeHash($Fields,[string]$Prefix) {
    $tree=[Collections.Generic.SortedDictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach($key in $Fields.Keys){if($key.StartsWith($Prefix,[StringComparison]::Ordinal)){$tree.Add($key.Substring($Prefix.Length),$Fields[$key])}}
    return Get-EvidenceTextHash ((@($tree.GetEnumerator()|ForEach-Object {$_.Key+'='+$_.Value}) -join "`n")+"`n")
}
function Assert-EvidenceNativeController([string]$Directory,[bool]$AdmitFinalizationFailure=$false) {
    $native=Get-Content -LiteralPath "$Directory/result.json" -Raw|ConvertFrom-Json -AsHashtable
    $launch=Get-Content -LiteralPath "$Directory/launch.json" -Raw|ConvertFrom-Json -AsHashtable
    $stdout=[IO.File]::ReadAllText("$Directory/stdout.log");$stderr=[IO.File]::ReadAllText("$Directory/stderr.log")
    $expectedExit=if($AdmitFinalizationFailure){1}else{0}
    if((!$AdmitFinalizationFailure -and !$native.passed) -or !$native.exited -or $native.timedOut -or $native.nativeExit -ne $expectedExit -or $native.warnings.Count -ne 0 -or $native.pid -ne $launch.pid -or $native.stdout -cne $stdout -or $native.stderr -cne $stderr -or @(Get-EnabledToolWarnings ($stdout+"`n"+$stderr)).Count -ne 0){throw 'Actual evidence collection controller/log/warning binding failed.'}
    if($AdmitFinalizationFailure -and ($stderr -cnotmatch '> Receipt is bound to changed evidence inputs[.]' -or $stdout -cnotmatch '> Task :evidence-verification:collectPackagedEvidence FAILED')){throw 'Reconciled controller must preserve its exact receipt-finalization failure.'}
    Assert-EvidenceRecord $launch.executable
    return $native
}
function Get-EvidenceCollectionState($manifest,$value,$identity) {
    $state=[ordered]@{
        identity=$value.identity.sha256
        classTreeSha256=(Get-EvidenceIdentityTreeHash $identity 'class.')
        sourceTreeSha256=(Get-EvidenceIdentityTreeHash $identity 'source.')
        harnessTreeSha256=(Get-EvidenceTreeHash $manifest.sourceInputs $script:VerificationProject)
        classCount=[string]$manifest.artifact.measuredClasses.Count
        sourceCount=[string]$manifest.artifact.sourceInputs.Count
        buildScriptSha256=(Get-BuildRecord "$script:VerificationProject/evidence-verification/build.gradle.kts").sha256
        artifactManifestSha256=$value.artifact.sha256;callerManifestSha256=$value.callerManifest.sha256
        compileReceiptSha256=$value.compileReceipt.sha256;primaryReceiptSha256=$value.primaryReceipt.sha256;originBindingSha256=$value.originBinding.sha256
        callerClassTreeSha256=(Get-EvidenceTreeHash @($manifest.resources|Where-Object resource -CLike '*.class') $manifest.callerClasses)
    }
    $state.executionClassTreeSha256=$state.classTreeSha256
    return $state
}
function Assert-EvidenceExpectedRows($Actual,$Expected,[string]$Scope) {
    if ($Actual -isnot [array] -or $Expected -isnot [array] -or $Actual.Count -ne $Expected.Count) {
        throw "Evidence $Scope row count differs."
    }
    for ($index=0; $index -lt $Expected.Count; $index++) {
        $actualRow=$Actual[$index]
        $expectedRow=$Expected[$index]
        if ($actualRow -isnot [Collections.IDictionary] -or $expectedRow -isnot [Collections.IDictionary] -or $actualRow.Count -ne $expectedRow.Count) {
            throw "Evidence $Scope row field scope differs."
        }
        foreach ($key in $expectedRow.Keys) {
            if ($key -cnotin $actualRow.Keys -or $actualRow[$key] -isnot [string] -or $actualRow[$key] -cne $expectedRow[$key]) {
                throw "Exact evidence $Scope observation differs."
            }
        }
    }
}
function Get-EvidenceCorpusTasks($Registry) {
    $historicTasks=@{
        request='runRequestContracts'
        'request-native'='runNativeFailureContracts'
        'request-integration'='runIntegrationContracts'
        response='runResponseContracts'
        'response-native'='runResponseNativeFailureContracts'
        'response-boundaries'='runResponseBoundaryContracts'
        'response-algorithms'='runResponseAlgorithmContracts'
        'response-schema'='runResponseSchemaContracts'
    }
    foreach ($group in $Registry.groups) {
        $task=if ($group.ContainsKey('task')) { $group.task } else { $historicTasks[[string]$group.id] }
        if ($task -cnotmatch '^run[A-Z][A-Za-z0-9]*Contracts$') { throw 'Evidence registry collector task differs.' }
        $task
        $task + 'IntelliJ'
    }
}
function Assert-EvidenceCorpusReport($Report,$Group,$Contract) {
    if ($Report.completed -isnot [bool] -or !$Report.completed -or $Contract.expectedRows.Count -ne $Group.count -or
        ($Contract.expectedRows.id -join ',') -cne ($Group.ids -join ',')) {
        throw 'Evidence corpus completion or ordered case contract differs.'
    }
    $format=$Group['reportFormat']
    if ($format -cin @('PKIX_EXISTING_DER_JSON','PKIX_SIGNED_JSON','PKIX_HARDENING_JSON','PKIX_ALGORITHM_JSON','PKIX_ORDERED_JSON')) {
        if ($Report.allExecutedPassed -isnot [bool] -or !$Report.allExecutedPassed -or $Report.ContainsKey('matrix') -or
            $Report.matrixComplete -isnot [bool] -or $Report.matrixComplete -ne $Contract.expectedMatrixComplete -or
            $Contract.expectedMatrixComplete -cne $false -or $Contract.expectedExecutedSubcases -ne $Group.count -or
            $Report.executedSubcases -ne $Contract.expectedExecutedSubcases -or $null -ne $Group.reportedMatrixSha256) {
            throw 'Evidence PKIX corpus completion/matrix/subcase scope differs.'
        }
        if ($format -ceq 'PKIX_ORDERED_JSON') {
            if ($Report.ContainsKey('parents') -or $Contract.ContainsKey('expectedParents')) {
                throw 'Ordered PKIX cases require no parent states.'
            }
        } else {
            Assert-EvidenceExpectedRows $Report.parents $Contract.expectedParents 'parent'
        }
    } elseif ($format -cin @('OCSP_REQUEST_JSON','OCSP_RESPONSE_JSON','CRL_DIRECT_JSON','CRL_EMBEDDED_JSON','EMBEDDED_REVOCATION_JSON','TIMESTAMP_SIGNATURE_KEYS_JSON','OCSP_ISSUER_PROFILES_JSON')) {
        $expectedMatrix = switch -CaseSensitive ($format) {
            'OCSP_REQUEST_JSON' { 'ocsp-request-sha256' }
            'OCSP_RESPONSE_JSON' { 'ocsp-response-offline' }
            'CRL_DIRECT_JSON' { 'crl-direct-offline' }
            'CRL_EMBEDDED_JSON' { 'crl-embedded-chronology' }
            'EMBEDDED_REVOCATION_JSON' { 'embedded-revocation-offline' }
            'TIMESTAMP_SIGNATURE_KEYS_JSON' { 'timestamp-signature-key-profiles-v1' }
            'OCSP_ISSUER_PROFILES_JSON' { 'ocsp-issuer-profiles-v1' }
        }
        if ($Report.Count -ne 4 -or $Report.allPassed -isnot [bool] -or !$Report.allPassed -or
            $Report.matrix -isnot [string] -or $Report.matrix -cne $expectedMatrix -or
            $Group.matrix -cne $expectedMatrix -or $null -ne $Group.reportedMatrixSha256) {
            throw 'Evidence offline status completion or matrix differs.'
        }
    } elseif ($null -eq $format) {
        if ($Report.allPassed -isnot [bool] -or !$Report.allPassed -or $Report.matrix -cne $Group.matrix -or
            ($Group.reportedMatrixSha256 -and $Report.matrixSha256 -cne $Group.reportedMatrixSha256)) {
            throw 'Evidence corpus completion/matrix differs.'
        }
    } else {
        throw 'Unknown evidence corpus report format.'
    }
    Assert-EvidenceExpectedRows $Report.cases $Contract.expectedRows 'case'
}
function Get-EvidenceCollection([string]$Collection,[string]$ControllerDirectory) {
    $value=Get-Content -LiteralPath $Collection -Raw|ConvertFrom-Json -AsHashtable
    if($value.schema -cne 'packaged-evidence-matched-collection-v1' -or !$value.passed -or $value.originResourcesPerProcess -ne $value.classes -or !$value.originPositiveAndWrongHashControlsPassed -or $value.reportersExecuted -or $value.thresholdsEvaluated -or $value.androidExecution -cne 'NEX' -or $value.privateCoverageResultsTransferred -or $value.releaseQualified){throw 'Matched evidence collection scope/outcome differs.'}
    foreach($record in @($value.artifact,$value.callerManifest,$value.identity,$value.compileReceipt,$value.primaryReceipt,$value.originBinding)){Assert-EvidenceRecord $record}
    $manifest=Get-EvidenceInputs $value.callerManifest.path
    if($manifest.productArtifact.sha256 -cne $value.artifact.sha256 -or $manifest.identity.sha256 -cne $value.identity.sha256 -or $value.classes -ne $manifest.artifact.measuredClasses.Count -or $value.sourceFiles -ne $manifest.artifact.sourceInputs.Count -or $value.callerSources -ne $manifest.sourceInputs.Count){throw 'Collection producer/caller/identity bindings differ.'}
    $compile=Get-Content -LiteralPath $value.compileReceipt.path -Raw|ConvertFrom-Json -AsHashtable
    $primary=Get-Content -LiteralPath $value.primaryReceipt.path -Raw|ConvertFrom-Json -AsHashtable
    $origin=Get-Content -LiteralPath $value.originBinding.path -Raw|ConvertFrom-Json -AsHashtable
    if(!$compile.passed -or $compile.nativeExit -ne 0 -or !$compile.exited -or $compile.timedOut -or $compile.warnings.Count -ne 0 -or !$primary.passed -or $primary.nativeExit -ne 0 -or $primary.ownFindings -ne 0 -or $primary.resolutionDiagnostics -ne 0 -or $primary.warnings.Count -ne 0 -or $primary.compileReceipt.sha256 -cne $value.compileReceipt.sha256 -or $compile.callerManifest.sha256 -cne $value.callerManifest.sha256 -or $primary.callerManifest.sha256 -cne $value.callerManifest.sha256 -or $compile.productJar.sha256 -cne $manifest.artifact.classesJar.sha256 -or $primary.productJar.sha256 -cne $manifest.artifact.classesJar.sha256){throw 'Collection compiler/primary admissions differ.'}
    foreach($record in @($compile.controllerReceipt,$compile.controllerLog,$primary.nativeProcess,$origin.agent,$origin.resourceManifest,$origin.guardNative,$origin.packaging,$origin.compiler)){Assert-EvidenceRecord $record}
    $originSchemaAccepted = $origin.schema -ceq 'evidence-origin-binding-v2' -or
        ($origin.schema -ceq 'evidence-origin123-binding-v1' -and $origin.resources -eq 123)
    if(!$originSchemaAccepted -or !$origin.passed -or $origin.resources -ne $value.classes -or $origin.artifact.sha256 -cne $value.artifact.sha256 -or !$origin.positiveAndWrongHashControlsPassed -or $origin.productMethodsExecuted -or $origin.productJar.sha256 -cne $manifest.artifact.classesJar.sha256){throw 'Packaged evidence origin admission differs.'}
    $registry=Get-Content -LiteralPath $manifest.registry.path -Raw|ConvertFrom-Json -AsHashtable
    $groupCount=$registry.groups.Count
    $caseCount=($registry.groups|Measure-Object count -Sum).Sum
    $expectedTasks=@(Get-EvidenceCorpusTasks $registry)
    $taskCount=$expectedTasks.Count
    if ($registry.schema -cnotin @('evidence412-public-registry-v1','evidence-public-registry-v2') -or
        $groupCount -le 0 -or $caseCount -le 0 -or $caseCount -ne $registry.caseCountPerEngine -or
        $value.groupsPerEngine -ne $groupCount -or $value.casesPerEngine -ne $caseCount -or
        $taskCount -ne 2*$groupCount -or @($expectedTasks|Sort-Object -Unique -CaseSensitive).Count -ne $taskCount -or
        $value.nativeCollectorExecutions -ne $taskCount) {
        throw 'Matched evidence collection registry scope differs.'
    }
    $identity=Read-EvidenceProperties $value.identity.path
    $classFields=@($identity.Keys|Where-Object {$_.StartsWith('class.',[StringComparison]::Ordinal)})
    $sourceFields=@($identity.Keys|Where-Object {$_.StartsWith('source.',[StringComparison]::Ordinal)})
    if($identity.schema -cne 'coverage-identity-v1' -or $identity.kind -cne 'evidence' -or $classFields.Count -ne $value.classes -or $sourceFields.Count -ne $value.sourceFiles){throw 'Evidence measurement identity scope differs.'}
    foreach($pair in @(@('class.','classRoot','runtimeRoot'),@('source.','sourceRoot','runtimeSourceRoot'))){
        $extension=if($pair[0] -ceq 'class.'){'*.class'}else{'*.kt'}
        $keys=@($identity.Keys|Where-Object {$_.StartsWith($pair[0],[StringComparison]::Ordinal)})
        foreach($rootKey in @($pair[1],$pair[2])){
            if(@(Get-ChildItem -LiteralPath $identity[$rootKey] -Recurse -File -Filter $extension).Count -ne $keys.Count){throw 'Measured/runtime evidence tree membership changed.'}
            foreach($key in $keys){if((Get-BuildRecord (Join-Path $identity[$rootKey] $key.Substring($pair[0].Length))).sha256 -cne $identity[$key]){throw 'Measured/runtime evidence tree bytes changed.'}}
        }
    }
    $state=Get-EvidenceCollectionState $manifest $value $identity
    $reuse=$null
    if($value.ContainsKey('reusedCollectorAdmission') -and $null -ne $value.reusedCollectorAdmission){
        if ($registry.schema -cne 'evidence412-public-registry-v1') { throw 'Reused collector requires the original registry.' }
        Assert-EvidenceRecord $value.reusedCollectorAdmission
        $reuse=Get-Content -LiteralPath $value.reusedCollectorAdmission.path -Raw|ConvertFrom-Json -AsHashtable
        if($reuse.schema -cne 'evidence-collector-origin-lines-io-admission-v1' -or !$reuse.passed -or $reuse.originalControllerExit -ne 1 -or $reuse.originalTaskReceiptExisted -or $reuse.newNativeProcesses -ne 0 -or !$reuse.orderedOrdinalTuplesEqual -or $reuse.trimsApplied -or $reuse.uriNormalizationApplied -or $reuse.task -cne 'runIntegrationContracts' -or $reuse.engine -cne 'jacoco' -or $reuse.cases -ne 27 -or $reuse.resources -ne 92){throw 'Reused collector IO admission scope differs.'}
        foreach($key in @('originalController','originalLaunch','originalStdout','originalStderr','originalRecipe','expectedOrigin','observedOrigin','trace','report','log','derivedReceipt')){Assert-EvidenceRecord $reuse[$key]}
        $old=Get-Content -LiteralPath $reuse.originalController.path -Raw|ConvertFrom-Json -AsHashtable
        if($old.nativeExit -ne 1 -or !$old.exited -or $old.timedOut -or $old.warnings.Count -ne 0){throw 'Preserved original failed controller differs.'}
    }
    $currentTaskCount=if ($null -eq $reuse) { $taskCount } else { $taskCount-1 }
    if ($value.collectorExecutionsInCurrentController -ne $currentTaskCount) { throw 'Evidence collection current workload count differs.' }
    $tracePaths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $files=[Collections.Generic.List[object]]::new()
    foreach($engine in @('intellij','jacoco')){
        $rows=@($value[$engine]);if($rows.Count -ne $groupCount){throw 'Missing or extra evidence corpus receipt.'}
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach($row in $rows){
            if(!$seen.Add($row.matrix) -or !$tracePaths.Add($row.trace.path)){throw 'Duplicate evidence corpus/trace.'}
            foreach($record in @($row.receipt,$row.trace,$row.report,$row.origin)){Assert-EvidenceRecord $record;$files.Add($record)}
            $contractRows=@($registry.groups|Where-Object matrix -CEQ $row.matrix)
            if($contractRows.Count -ne 1){throw 'Unknown evidence corpus.'};$group=$contractRows[0]
            $contractPath=Join-Path $script:VerificationProject $group.contract.path
            $contract=Get-Content -LiteralPath $contractPath -Raw|ConvertFrom-Json -AsHashtable
            if((Get-BuildRecord $contractPath).sha256 -cne $group.contract.sha256){throw 'Shared evidence contract changed.'}
            $report=Get-Content -LiteralPath $row.report.path -Raw|ConvertFrom-Json -AsHashtable
            if ($row.cases -ne $group.count) { throw 'Evidence collection case count differs.' }
            Assert-EvidenceCorpusReport $report $group $contract
            $receipt=Read-EvidenceProperties $row.receipt.path
            $base=@('schema','corpus','identity','data','dataSha256','log','logSha256','report','reportSha256','engine','nativeExit','corpusIds','caseCount','expectedIdsSha256','observedIdsSha256','runtimeResource','runtimeResourceSha256')
            if($group.reportedMatrixSha256){$base+='matrixSha256'}
            if($receipt.Count -ne $base.Count+2*$state.Count -or @($receipt.Keys|Where-Object {$_ -cnotin $base -and !$_.StartsWith('before.',[StringComparison]::Ordinal) -and !$_.StartsWith('after.',[StringComparison]::Ordinal)}).Count -ne 0){throw 'Evidence receipt field scope differs.'}
            if($receipt.schema -cne 'coverage-receipt-v1' -or $receipt.engine -cne $engine -or $receipt.corpus -cne $group.matrix -or $receipt.nativeExit -cne '0' -or $receipt.caseCount -cne [string]$group.count -or $receipt.identity -cne $value.identity.sha256){throw 'Evidence native task outcome/receipt binding differs.'}
            if ($group.reportedMatrixSha256 -and $receipt['matrixSha256'] -cne $group.reportedMatrixSha256) { throw 'Evidence receipt matrix hash differs.' }
            $isReused=$null -ne $reuse -and $row.receipt.sha256 -ceq $reuse.derivedReceipt.sha256 -and $engine -ceq 'jacoco' -and $row.matrix -ceq 'timestamp-request-integration-v1'
            foreach($key in $state.Keys){$expectedState=if($isReused -and $key -ceq 'buildScriptSha256'){$reuse.originalRecipe.sha256}else{$state[$key]};foreach($prefix in @('before.','after.')){if($receipt[$prefix+$key] -cne $expectedState){throw ('Evidence collection state changed: '+$key)}}}
            foreach($key in @('data','log','report','runtimeResource')){
                $record=Get-BuildRecord $receipt[$key]
                if($record.sha256 -cne $receipt[$key+'Sha256']){throw 'Evidence receipt artifact hash differs.'}
                $files.Add($record)
            }
            if($receipt.data -cne $row.trace.path.Replace([char]92,[char]47) -or $receipt.report -cne $row.report.path.Replace([char]92,[char]47) -or $receipt.runtimeResource -cne $row.origin.path){throw 'Collection/receipt artifact paths differ.'}
            $expectedOrigin=[IO.File]::ReadAllLines($origin.resourceManifest.path);$actualOrigin=[IO.File]::ReadAllLines($receipt.runtimeResource)
            if($actualOrigin.Count -ne $value.classes -or $expectedOrigin.Count -ne $value.classes){throw 'Packaged evidence AAR loaded-resource origin scope differs.'}
            for($originIndex=0;$originIndex -lt $value.classes;$originIndex++){if($actualOrigin[$originIndex] -cne $expectedOrigin[$originIndex]){throw 'Packaged evidence AAR ordered loaded-resource tuple differs.'}}
            $ids=[string[]]@($group.ids);[Array]::Sort($ids,[StringComparer]::Ordinal);$joined=$ids -join ',';$idsHash=Get-EvidenceTextHash $joined
            if($receipt.corpusIds -cne $joined -or $receipt.expectedIdsSha256 -cne $idsHash -or $receipt.observedIdsSha256 -cne $idsHash){throw 'Evidence exact identifier parity differs.'}
            $log=[IO.File]::ReadAllText($receipt.log)
            if(!$log.StartsWith("nativeExit=0`n",[StringComparison]::Ordinal) -or @(Get-EnabledToolWarnings $log).Count -ne 0){throw 'Evidence native task log/warnings differ.'}
        }
        if(($rows|Measure-Object cases -Sum).Sum -ne $caseCount){throw 'Matched evidence case total differs.'}
    }
    $reconciled=$value.ContainsKey('status') -and $value.status -ceq 'IO_RECONCILED'
    if($reconciled){
        if ($registry.schema -cne 'evidence412-public-registry-v1') { throw 'Collection reconciliation requires the original registry.' }
        Assert-EvidenceRecord $value.reconciliation
        $reconciliation=Get-Content -LiteralPath $value.reconciliation.path -Raw|ConvertFrom-Json -AsHashtable
        if(!$reconciliation.passed -or $reconciliation.originalControllerExit -ne 1 -or $reconciliation.originalControllerExitRewritten -or $reconciliation.newNativeProcesses -ne 0 -or $reconciliation.newWorkloads -ne 0 -or $reconciliation.correction -cne 'DERIVED_FIRST_RECEIPT_HARNESS_ALLSOURCE68_VERSUS_COMPILER63_ONLY'){throw 'Explicit IO reconciliation provenance is required.'}
    }
    $native=Assert-EvidenceNativeController $ControllerDirectory $reconciled
    $taskLines=@($native.stdout -split '\r?\n'|Where-Object {$_ -cmatch '^> Task :evidence-verification:run[A-Z].*Contracts(?:IntelliJ)?(?: |$)'})
    $expectedTaskLines=@(foreach ($task in $expectedTasks) {
        $suffix=if ($null -ne $reuse -and $task -ceq 'runIntegrationContracts') { ' SKIPPED' } else { '' }
        "> Task :evidence-verification:${task}${suffix}"
    })
    if ($taskLines.Count -ne $taskCount -or
        (($taskLines|Sort-Object -CaseSensitive) -join "`n") -cne (($expectedTaskLines|Sort-Object -CaseSensitive) -join "`n")) {
        throw 'Actual collector task outcomes differ from admitted replay-free execution.'
    }
    $processScope="ONE_OWNED_GRADLE_CONTROLLER_WITH_${taskCount}_ACTUAL_JAVAEXEC_TASK_OUTCOMES"
    # Individual JavaExec exit values are recorded by their real task, not invented OS receipts.
    return @{value=$value;manifest=$manifest;identity=$identity;files=$files.ToArray();controller=(Get-BuildRecord "$ControllerDirectory/result.json");state=$state;native=$native;processScope=$processScope}
}
