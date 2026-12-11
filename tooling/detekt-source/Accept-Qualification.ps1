param([Parameter(Mandatory)][ValidatePattern('^attempt-[0-9]{3}$')][string]$MatrixAttempt,[Parameter(Mandatory)][ValidatePattern('^attempt-[0-9]{3}$')][string]$ResourceAttempt)
. (Join-Path $PSScriptRoot 'Common.ps1')
& (Join-Path $PSScriptRoot 'Verify.ps1') -AllowUnqualified
$package=Assert-ToolPackage
$matrixPath=Join-Path $script:DetektHome ('requalification/'+$MatrixAttempt+'/results.json')
$resourcePath=Join-Path $script:DetektHome ('resource-audit/'+$ResourceAttempt+'/proof.json')
$matrix=Read-ToolJson $matrixPath;$resources=Read-ToolJson $resourcePath
$recordPath=Join-Path $script:DetektHome 'install/record.json';$recordHash=Get-ToolHash $recordPath
if(!$matrix.completed -or !$matrix.selectedAllPassed -or !$matrix.stockNativeAndFindingContractsPassed -or $matrix.cases.Count -ne 60 -or $matrix.caseCountPerCandidate -ne 30){throw 'Matched matrix is incomplete or failed'}
if(!$resources.completed -or !$resources.passed -or $resources.standardProviders -ne 10 -or $resources.librariesProviders -ne 1 -or !$resources.actualMrPayloadQualified -or !$resources.negativeNative1Qualified){throw 'Actual resource/provider proof incomplete'}
foreach($proof in @($matrix,$resources)){if($proof.installRecordSha256 -cne $recordHash -or $proof.packageManifestSha256 -cne $package -or $proof.sourceManifestSha256 -cne (Get-ToolHash (Join-Path $PSScriptRoot 'source-manifest.json'))){throw 'Qualification proof is stale'}}
$fixed=Read-ToolJson (Join-Path $PSScriptRoot 'qualification-matrix.json')
foreach($profile in @('selected-alpha6-baseline','private-pr9738-official-aa-mr')){$ids=@($matrix.cases|Where-Object candidate -CEQ $profile|ForEach-Object id);if($ids.Count -ne 30 -or @($ids|Sort-Object -Unique -CaseSensitive).Count -ne 30 -or ($ids -join ',') -cne (@($fixed.cases|ForEach-Object id) -join ',')){throw 'Qualified matrix IDs differ'}}
$output=Join-Path $script:DetektHome 'qualification.json'
if(Test-Path -LiteralPath $output){throw 'Preserve existing qualification before an update'}
Write-ToolJson $output @{schema='maintained-detekt-integration-qualification-v1';selectedAllPassed=$true;actualResourcesPassed=$true;packageManifestSha256=$package;installRecordSha256=$recordHash;sourceManifestSha256=(Get-ToolHash (Join-Path $PSScriptRoot 'source-manifest.json'));matrixPath=$matrixPath;matrixSha256=(Get-ToolHash $matrixPath);resourcePath=$resourcePath;resourceSha256=(Get-ToolHash $resourcePath);stockAllStrictPassed=$matrix.stockAllStrictPassed;stockWarningsRemainComparativeFailures=$true;performanceComparison=$false;runtimeAndroidQualification='NOT_TRANSFERRED'}
Write-Output 'Maintained development analyzer qualified against its actual source/runtime package; stock comparison remains explicit.'