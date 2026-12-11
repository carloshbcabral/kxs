param([Parameter(Mandatory)][string]$Project,[Parameter(Mandatory)][ValidateSet('Build','Lint')][string]$Stage)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
$arguments=if($Stage -ceq 'Build'){@(':app:exportRuntimeInputs',':bridge:exportTypedInputs')}else{@(':app:lintDebug',':app:lintRelease',':bridge:lintDebug',':bridge:lintRelease')}
$arguments+=@('--offline','--no-daemon','--no-build-cache','--max-workers=1','--console=plain','--warning-mode=fail','--dependency-verification=strict','-Pkotlin.incremental=false')
Push-Location -LiteralPath $Project
try{& "$Project/gradlew.bat" @arguments;$code=$LASTEXITCODE}finally{Pop-Location}
exit $code