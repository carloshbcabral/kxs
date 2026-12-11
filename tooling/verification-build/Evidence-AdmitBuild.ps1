param([Parameter(Mandatory)][string]$ControllerDirectory,[Parameter(Mandatory)][string]$OutputDirectory,[string]$CallerManifest)
. (Join-Path $PSScriptRoot 'Evidence-Common.ps1')
if(!$CallerManifest){$CallerManifest="$script:VerificationProject/evidence-verification/build/reports/packaged-evidence-inputs.json"}
$manifest=Get-EvidenceInputs $CallerManifest
$controller=Get-Content -LiteralPath "$ControllerDirectory/result.json" -Raw|ConvertFrom-Json -AsHashtable
if(!$controller.passed -or $controller.nativeExit -ne 0 -or !$controller.exited -or $controller.timedOut -or $controller.warnings.Count -ne 0){throw 'Actual strict evidence Gradle controller did not pass.'}
$stdout=[IO.File]::ReadAllText("$ControllerDirectory/stdout.log");$stderr=[IO.File]::ReadAllText("$ControllerDirectory/stderr.log")
if($stdout -cne $controller.stdout -or $stderr -cne $controller.stderr -or @(Get-EnabledToolWarnings ($stdout+"`n"+$stderr)).Count -ne 0){throw 'Evidence compiler controller/log/warning binding differs.'}
$lines=@($stdout -split '\r?\n'|Where-Object {$_ -cmatch '^> Task :evidence-verification:compileKotlin(?: |$)'})
if($lines.Count -ne 1 -or $lines[0] -cmatch '\b(?:FAILED|SKIPPED|NO-SOURCE|FROM-CACHE)\b'){throw 'Exact actual evidence Kotlin compiler task outcome is required.'}
$outcome=if($lines[0].EndsWith(' UP-TO-DATE',[StringComparison]::Ordinal)){'UP_TO_DATE'}else{'EXECUTED'}
$output=[IO.Path]::GetFullPath($OutputDirectory)
$receipt=@{schema='packaged-evidence-compile-receipt-v1';scope='GRADLE_KGP_POOL';passed=$true;nativeExit=$controller.nativeExit;exited=$controller.exited;timedOut=$controller.timedOut;warnings=$controller.warnings;taskPath=':evidence-verification:compileKotlin';taskOutcome=$outcome;compilerIsSeparateProcess=$false;sourceInputs=$manifest.sourceInputs;outputs=$manifest.resources;friend=$true;productJar=$manifest.artifact.classesJar;artifact=$manifest.productArtifact;callerManifest=(Get-BuildRecord $CallerManifest);controllerReceipt=(Get-BuildRecord "$ControllerDirectory/result.json");controllerLog=(Get-BuildRecord "$ControllerDirectory/stdout.log");behaviorExecuted=$false;androidExecution='NEX'}
Write-BuildJson "$output/compile.json" $receipt
@{passed=$true;receipt=(Get-BuildRecord "$output/compile.json");sources=$manifest.sourceInputs.Count;productClasses=$manifest.artifact.measuredClasses.Count;callerClasses=@($manifest.resources|Where-Object resource -CLike '*.class').Count;behaviorExecuted=$false}|ConvertTo-Json -Depth 8
