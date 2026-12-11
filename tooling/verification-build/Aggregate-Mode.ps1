# These are mode boundaries, not substitutes for the existing owned-parent guards.
function Assert-AggregateModeInputs([string]$Mode, [string]$ArchivePath, [string]$ArchiveSha256) {
    if ($Mode -ceq 'Normal') {
        if (![string]::IsNullOrEmpty($ArchivePath) -or ![string]::IsNullOrEmpty($ArchiveSha256)) { throw 'AGGREGATE_NORMAL_ARCHIVE_FORBIDDEN' }
    } elseif ($Mode -ceq 'IO') {
        if ([string]::IsNullOrEmpty($ArchivePath) -or $ArchiveSha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'AGGREGATE_IO_EXPLICIT_ARCHIVE_REQUIRED' }
    } else { throw 'AGGREGATE_COLLECTION_MODE_INVALID' }
}
function Assert-AggregateCoreMode([string]$Mode, $Report, $Freeze) {
    $expectedExit = if ($Mode -ceq 'Normal') { 0 } else { 1 }
    if ($Report.originalCollectionControllerExit -ne $expectedExit -or $Freeze.collectionControllerExit -ne $expectedExit -or $Report.originalCollectionControllerExitRewritten -ne $false -or $Freeze.collectionControllerExitRewritten -ne $false) { throw 'AGGREGATE_CORE_CONTROLLER_MODE_MISMATCH' }
    if ($Mode -ceq 'Normal' -and ($Freeze.collectionMode -cne 'Normal' -or $null -ne $Freeze.sourceArchive)) { throw 'AGGREGATE_NORMAL_FREEZE_ARCHIVE_FORBIDDEN' }
}
function Assert-AggregateEvidenceMode([string]$Mode, $Admission, $Preparation) {
    if ($Mode -cne 'Normal') { return }
    if ($Admission.native.nativeExit -ne 0 -or $Admission.native.passed -ne $true -or $Admission.native.exited -ne $true -or $Admission.native.timedOut -ne $false -or $Admission.native.warnings.Count -ne 0) { throw 'AGGREGATE_NORMAL_EVIDENCE_PARENT_REQUIRED' }
    foreach ($name in @('reconciliation', 'reusedCollectorAdmission')) {
        if ($Admission.value.ContainsKey($name) -and $null -ne $Admission.value[$name]) { throw 'AGGREGATE_NORMAL_EVIDENCE_RECONCILIATION_FORBIDDEN' }
    }
    if (($Admission.value.ContainsKey('status') -and $Admission.value.status -ceq 'IO_RECONCILED') -or ($Preparation.ContainsKey('reusedNativePrefix') -and $null -ne $Preparation.reusedNativePrefix)) { throw 'AGGREGATE_NORMAL_EVIDENCE_RECONCILIATION_FORBIDDEN' }
}
