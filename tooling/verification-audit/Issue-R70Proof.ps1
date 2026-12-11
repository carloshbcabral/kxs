#requires -Version 7.6
param([Parameter(Mandatory)][string]$AuditResult,[Parameter(Mandatory)][string]$ControlsResult,[Parameter(Mandatory)][string]$OutputDirectory)
. (Join-Path $PSScriptRoot 'Common.ps1')
$package=Assert-AuditPackage;$audit=Read-AuditJson $AuditResult;$controls=Read-AuditJson $ControlsResult
Require-Audit ($audit.schema -ceq 'local-resolver-static-audit-result-v1' -and $audit.passed -and $audit.packageSha256 -ceq $package -and $audit.runs.Count -eq 4) 'Actual local paired closure/compiled review required.'
Require-Audit ($controls.schema -ceq 'local-resolver-auditor-controls-v1' -and $controls.completed -and $controls.allPassed -and $controls.packageSha256 -ceq $package -and $controls.cases.Count -eq 21 -and $controls.auditResult.sha256 -ceq (Get-ToolHash $AuditResult)) 'Fresh same-auditor21 controls required.'
Assert-AuditRecord $audit.inputFreeze;Assert-AuditRecord $audit.inputs
$freeze=Read-AuditJson $audit.inputFreeze.path;foreach($file in $freeze.files){Assert-AuditRecord $file}
$files=@($freeze.files)+@($audit.auditorClasses)+@($audit.auditorSource,$audit.jdkRelease,$audit.inputFreeze,$audit.inputs,$audit.checkpointReview.stdout,$audit.checkpointReview.terminal,$controls.auditResult)
foreach($run in @($audit.runs)+@($controls.cases)){
    Assert-AuditRecord $run.terminal;Assert-AuditRecord $run.report
    $terminal=Read-AuditJson $run.terminal.path
    Require-Audit ($terminal.passed -and $terminal.exited -and !$terminal.timedOut -and !$terminal.warnings.Count) 'A local native audit/control step failed.'
    $files+=@($run.terminal,$run.report)
}
Require-Audit (($audit.checkpointReview.instructions -join ',') -ceq 'aload_0,invokestatic,getstatic,areturn' -and $audit.checkpointReview.forwarding -ceq 'EXACT_OWNED_CONTEXT_TO_ENSURE_ACTIVE') 'Controlled checkpoint review differs.'
Require-Audit ($audit.checkpointReview.objectInitializationReviewed -and ($audit.checkpointReview.constructorInstructions -join ',') -ceq 'aload_0,invokespecial,return' -and ($audit.checkpointReview.initializerInstructions -join ',') -ceq 'new,dup,invokespecial,putstatic,return') 'Singleton compiled-body review differs.'
foreach($closure in $audit.closures){Require-Audit ($closure.checkpoints.Count -eq 7 -and [int]$closure.counts[2] -eq 0 -and $closure.methods.Count -gt 0) 'Actual closure missing or failed.'}
$proof=@{schema='local-post-snapshot-resolver-capability-proof-v1';status='STATIC_SCOPE_PASS';packageSha256=$package;fingerprints=$audit.fingerprints;seedCount=5;finiteLeaves=94;checkpointSites=7;closures=$audit.closures;checkpointReview=$audit.checkpointReview;freshScannerControls=21;auditResult=(Get-AuditRecord $AuditResult);controlsResult=(Get-AuditRecord $ControlsResult);files=$files;scope=$audit.scope;excluded=@('XML creation','ECDSA/ASN.1 codec','JCA/provider operations','Arbitrary external checkpoints','Dispatcher/Job internals','OS/VM zero-I/O or dynamic measurement');R70='PENDING_NATIVE70';coverage='NOT_ASSESSED';releaseQualified=$false;machineReceiptTransferred=$false}
foreach($record in $files){Assert-AuditRecord $record}
$destination=[IO.Path]::GetFullPath($OutputDirectory);Require-Audit ($destination.StartsWith([IO.Path]::GetFullPath((Join-Path $script:AuditProject 'build/')),[StringComparison]::OrdinalIgnoreCase) -and !(Test-Path -LiteralPath $destination)) 'Use a fresh local build/ proof directory.'
[IO.Directory]::CreateDirectory($destination)|Out-Null
Save-AuditJson "$destination/proof.json" $proof
@{proof="$destination/proof.json";sha256=(Get-ToolHash "$destination/proof.json");status='STATIC_SCOPE_PASS';R70='PENDING_NATIVE70'}|ConvertTo-Json
