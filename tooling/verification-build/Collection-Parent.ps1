function Assert-CollectionParentValues($Invocation, $Launch, $Native, [string[]]$ExpectedArguments, [string]$ExpectedInputHash, [string]$ExpectedCollection) {
    if ($Invocation.schema -cne 'owned-full-collection-invocation-v1' -or $Invocation.phase -cne 'Full' -or $Invocation.mode -cne 'Normal' -or $Invocation.inputs.sha256 -cne $ExpectedInputHash -or [IO.Path]::GetFullPath($Invocation.collectionDirectory) -ine [IO.Path]::GetFullPath($ExpectedCollection)) { throw 'COLLECTION_PARENT_INVOCATION_MISMATCH' }
    if ($Native.passed -isnot [bool] -or $Native.passed -ne $true -or $Native.nativeExit -ne 0 -or $Native.exited -isnot [bool] -or $Native.exited -ne $true -or $Native.timedOut -isnot [bool] -or $Native.timedOut -ne $false -or $Native.warnings.Count -ne 0 -or $Native.pid -le 0 -or $Native.pid -ne $Launch.pid) { throw 'COLLECTION_PARENT_NOT_SUCCESSFUL' }
    if ($Launch.arguments.Count -ne $ExpectedArguments.Count) { throw 'COLLECTION_PARENT_ARGUMENT_MISMATCH' }
    for ($index = 0; $index -lt $ExpectedArguments.Count; $index++) { if ($Launch.arguments[$index] -cne $ExpectedArguments[$index]) { throw 'COLLECTION_PARENT_ARGUMENT_MISMATCH' } }
}
function Read-CollectionParent([string]$ParentDirectory, [string]$CollectionDirectory) {
    $parentRoot = [IO.Path]::GetFullPath($ParentDirectory)
    $invocationPath = Join-Path $parentRoot 'invocation.json'
    $launchPath = Join-Path $parentRoot 'controller/launch.json'
    $resultPath = Join-Path $parentRoot 'controller/result.json'
    $invocation = Get-Content -LiteralPath $invocationPath -Raw | ConvertFrom-Json
    $launch = Get-Content -LiteralPath $launchPath -Raw | ConvertFrom-Json
    $native = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json
    $attemptName = Split-Path -Leaf $CollectionDirectory
    $runPath = Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/Run.ps1'
    $arguments = @('-NoLogo', '-NoProfile', '-File', $runPath, '-Inputs', $runnerInputPath, '-ExpectedInputSha256', $expectedRunnerInputHash, '-Phase', 'Full', '-Attempt', $attemptName, '-InputControls', $invocation.inputControls.path, '-ExpectedInputControlsSha256', $invocation.inputControls.sha256, '-AppendInputControls', $invocation.appendInputControls.path, '-ExpectedAppendInputControlsSha256', $invocation.appendInputControls.sha256)
    Assert-CollectionParentValues $invocation $launch $native $arguments $expectedRunnerInputHash $CollectionDirectory
    foreach ($record in @($invocation.inputs, $invocation.runScript, $invocation.identityHelper, $launch.executable, $invocation.inputControls, $invocation.inputControlPolicy, $invocation.appendInputControls)) { Assert-FileRecord $record }
    Require (Same-PrimaryPath $invocation.inputs.path $runnerInputPath) 'Parent input path differs.'
    Require (Same-PrimaryPath $invocation.runScript.path $runPath) 'Parent collector script differs.'
    Require ($invocation.attempt -ceq $attemptName -and $invocation.identityHelper.sha256 -ceq $runnerInputs.processIdentityHelper.sha256 -and (Same-PrimaryPath $invocation.identityHelper.path $runnerInputs.processIdentityHelper.path)) 'Parent attempt/helper binding differs.'
    . (Join-Path $PSScriptRoot 'Read-InputControls.ps1')
    $controls = Read-VerificationInputControls $invocation.inputControls.path $invocation.inputControls.sha256 $runnerInputPath $expectedRunnerInputHash
    Require ($controls.policy.sha256 -ceq $invocation.inputControlPolicy.sha256) 'Parent input-control policy differs.'
    . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/Append-Inputs.ps1')
    $appendControls = Read-AppendInputControls $invocation.appendInputControls.path $invocation.appendInputControls.sha256 $runnerInputPath $expectedRunnerInputHash
    $pwshName = if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' }
    Require (Same-PrimaryPath $launch.executable.path (Join-Path $PSHOME $pwshName)) 'Parent executable differs.'
    $stdoutPath = Join-Path $parentRoot 'controller/stdout.log'
    $stderrPath = Join-Path $parentRoot 'controller/stderr.log'
    Require ([IO.File]::ReadAllText($stdoutPath) -ceq $native.stdout -and [IO.File]::ReadAllText($stderrPath) -ceq $native.stderr) 'Parent native logs differ.'
    Require ($native.stdout -cmatch '(?m)^VERIFICATION_FULL_COLLECTION_PASS_NATIVE_REPORTERS_AND_THRESHOLDS_SEPARATE\r?$' -and @(Get-EnabledToolWarnings ($native.stdout + "`n" + $native.stderr)).Count -eq 0) 'Parent completion marker or diagnostics differ.'
    return @{ directory = $parentRoot; invocation = $invocationPath; launch = $launchPath; result = $resultPath; stdout = $stdoutPath; stderr = $stderrPath; nativeExit = 0; pid = $native.pid; inputControls = $controls.record; inputControlPolicy = $controls.policy; appendInputControls = $appendControls.record }
}
