param([switch]$WriteLocks, [switch]$AllowNetwork, [string]$QualificationRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (!$env:JAVA_HOME -or !$env:ANDROID_HOME) { throw 'Explicit JAVA_HOME and ANDROID_HOME prerequisites are required.' }
$root = [IO.Path]::GetFullPath('../../..',$PSScriptRoot)
$wrapper = if ($IsWindows) { "$root/gradlew.bat" } else { "$root/gradlew" }
$arguments = @('-p',"$root/development/android-verification",'--no-daemon','--max-workers=1','--console=plain','--warning-mode=fail','--dependency-verification=strict',':app:assembleDebug',':app:assembleRelease',':app:lintDebug',':app:lintRelease',':bridge:lintDebug',':bridge:lintRelease',':bridge:exportTypedInputs',':app:exportRuntimeInputs')
if (![string]::IsNullOrEmpty($QualificationRoot)) {
    if (![IO.Path]::IsPathFullyQualified($QualificationRoot) -or $WriteLocks) { throw 'A prepared absolute profile root without lock updating is required.' }
    $QualificationRoot=[IO.Path]::GetFullPath($QualificationRoot)
    $arguments += @(('-PqualificationRoot='+$QualificationRoot),'--project-cache-dir',"$QualificationRoot/.gradle",'--no-build-cache')
    $prepared=Get-Content -LiteralPath "$QualificationRoot/consumer-inputs.json" -Raw|ConvertFrom-Json -AsHashtable
    if ($prepared.profile -cin @('Enveloping','Detached','MultiReference')) { $arguments += '-Pkotlin.incremental=false' }
}
if ($WriteLocks) { $arguments += '--write-locks' }
if (!$AllowNetwork) { $arguments += '--offline' }
$pins = @("$root/development/android-verification/gradle/verification-metadata.xml","$root/development/android-verification/app/gradle.lockfile","$root/development/android-verification/bridge/gradle.lockfile")
if (![string]::IsNullOrEmpty($QualificationRoot)) {
    $pins += @("$QualificationRoot/gradle/verification-metadata.xml","$QualificationRoot/locks/app.lockfile","$QualificationRoot/locks/bridge.lockfile","$QualificationRoot/consumer-inputs.json","$QualificationRoot/runtime-binding.json")
}
$before = @{}
foreach ($path in $pins) { if (Test-Path -LiteralPath $path) { $before[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash } }
& $wrapper @arguments
$nativeExit = $LASTEXITCODE
if ($nativeExit -ne 0) { exit $nativeExit }
if (!$WriteLocks) {
    foreach ($path in $pins) { if (!$before.ContainsKey($path) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $before[$path]) { throw 'Strict repetition changed dependency metadata or locks.' } }
    Write-Output 'KXS_ANDROID_BUILD_STRICT_PASS'
} else { Write-Output 'KXS_ANDROID_BUILD_LOCK_UPDATE_PASS_NOT_ADMITTED' }
exit 0
