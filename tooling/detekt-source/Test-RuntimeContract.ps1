param([Parameter(Mandatory)][ValidatePattern('^attempt-[0-9]{3}$')][string]$Attempt)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Contract.ps1')
$package=Assert-ToolPackage
$reference=Read-ToolJson (Join-Path $PSScriptRoot 'runtime-lock.json')
$profile=Read-ToolJson (Join-Path $PSScriptRoot 'manifest.json')
$manifest=Read-ToolJson (Join-Path $PSScriptRoot 'source-manifest.json')
$distribution=Join-Path $script:DetektHome ('source/'+$manifest.archiveRoot+'/detekt-cli/build/install/detekt-cli')
$installedRecord=Read-ToolJson (Join-Path $script:DetektHome 'install/record.json')
$reference=Get-ConstructedReference $reference (Read-ToolJson $installedRecord.constructionArtifacts)
$paths=@($reference.runtime|ForEach-Object {Join-Path $distribution $_.file})
$output=Join-Path $script:DetektHome ('runtime-contract-controls/'+$Attempt)
if(Test-Path -LiteralPath $output){throw 'Preserve previous runtime contract controls'}
[IO.Directory]::CreateDirectory($output)|Out-Null
$results=[Collections.Generic.List[object]]::new()
function Check([string]$Id,[bool]$ExpectedAccepted,[scriptblock]$Action){$accepted=$false;$message=$null;try{& $Action;$accepted=$true}catch{$message=$_.Exception.Message};$expectedMessages=@{RC003_MISSING='Constructed runtime set/count/unique differs';RC004_EXTRA='Constructed runtime set/count/unique differs';RC005_DUPLICATE='Constructed runtime set/count/unique differs';RC006_RAW_HASH_CHANGED='Constructed runtime raw hash differs:';RC007_RUNTIME_LOCK_ORDER_FORGED='Qualified runtime lock order differs';RC008_INSTALLED_RUNTIME_ORDER_FORGED='Installed runtime canonical order/count/unique differs';RC009_PLUGIN_HASH_CHANGED='Installed libraries plugin raw identity differs';RC011_EXTERNAL_SNAPSHOT_FORGED='External runtime raw pin differs';RC012_OWN_SNAPSHOT_HASH_FORGED='Constructed runtime raw hash differs:';RC013_SNAPSHOT_ORDER_FORGED='Constructed snapshot canonical set/order differs'}
$reasonMatches=$ExpectedAccepted -or ($null -ne $message -and $expectedMessages.ContainsKey($Id) -and $message.StartsWith($expectedMessages[$Id],[StringComparison]::Ordinal))
$results.Add(@{id=$Id;expectedAccepted=$ExpectedAccepted;accepted=$accepted;message=$message;reasonMatches=$reasonMatches;passed=($accepted -eq $ExpectedAccepted -and $reasonMatches)})}
Check 'RC001_EXACT_SET_CANONICAL_ORDER' $true {Assert-ReferenceRuntime $reference $profile.qualifiedRuntimeOrderSha256;$rows=@(Select-ConstructedRuntime $paths $reference);if((Get-CanonicalRuntimeOrderHash $rows) -cne $profile.qualifiedRuntimeOrderSha256){throw 'Canonical output differs'}}
Check 'RC002_REORDERED_LAUNCHER_CANONICAL_OUTPUT_ONLY' $true {$reordered=@($paths);[array]::Reverse($reordered);$rows=@(Select-ConstructedRuntime $reordered $reference);if((Get-CanonicalRuntimeOrderHash $rows) -cne $profile.qualifiedRuntimeOrderSha256 -or $rows[0].generatedLauncherPosition -ne 67){throw 'Reordered input did not produce the qualified canonical classpath'}}
Check 'RC003_MISSING' $false {$null=@(Select-ConstructedRuntime $paths[0..66] $reference)}
Check 'RC004_EXTRA' $false {$null=@(Select-ConstructedRuntime (@($paths)+@((Join-Path $output 'extra.jar'))) $reference)}
Check 'RC005_DUPLICATE' $false {$changed=@($paths);$changed[67]=$changed[0];$null=@(Select-ConstructedRuntime $changed $reference)}
Check 'RC006_RAW_HASH_CHANGED' $false {$changed=@($paths);$target=Join-Path $output ([IO.Path]::GetFileName($changed[0]));$bytes=[IO.File]::ReadAllBytes($changed[0]);$bytes[0]=$bytes[0] -bxor 1;[IO.File]::WriteAllBytes($target,$bytes);$changed[0]=$target;$null=@(Select-ConstructedRuntime $changed $reference)}
Check 'RC007_RUNTIME_LOCK_ORDER_FORGED' $false {$changed=([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'runtime-lock.json'))|ConvertFrom-Json);$first=$changed.runtime[0];$changed.runtime[0]=$changed.runtime[1];$changed.runtime[1]=$first;Assert-ReferenceRuntime $changed $profile.qualifiedRuntimeOrderSha256}
$record=@{runtime=@($reference.runtime);librariesPlugin=$reference.librariesPlugin}
Check 'RC008_INSTALLED_RUNTIME_ORDER_FORGED' $false {$changed=@($record.runtime);[array]::Reverse($changed);Assert-InstalledRuntime @{runtime=$changed;librariesPlugin=$record.librariesPlugin} $reference (Join-Path $script:DetektHome 'install')}
Check 'RC009_PLUGIN_HASH_CHANGED' $false {Assert-InstalledRuntime @{runtime=$record.runtime;librariesPlugin=@{file=$reference.librariesPlugin.file;sha256=('0'*64)}} $reference (Join-Path $script:DetektHome 'install')}
Check 'RC010_INSTALLED_POSITIVE' $true {Assert-InstalledRuntime $record $reference (Join-Path $script:DetektHome 'install')}
$staticLock=Read-ToolJson (Join-Path $PSScriptRoot 'runtime-lock.json')
Check 'RC011_EXTERNAL_SNAPSHOT_FORGED' $false {$changed=([IO.File]::ReadAllText($installedRecord.constructionArtifacts)|ConvertFrom-Json);$target=@($changed.runtime|Where-Object sourceProjectArtifact -EQ $false)[0];$target.sha256='0'*64;$null=Get-ConstructedReference $staticLock $changed}
Check 'RC012_OWN_SNAPSHOT_HASH_FORGED' $false {$changed=([IO.File]::ReadAllText($installedRecord.constructionArtifacts)|ConvertFrom-Json);$changed.runtime[0].sha256='0'*64;$effective=Get-ConstructedReference $staticLock $changed;$null=@(Select-ConstructedRuntime $paths $effective)}
Check 'RC013_SNAPSHOT_ORDER_FORGED' $false {$changed=([IO.File]::ReadAllText($installedRecord.constructionArtifacts)|ConvertFrom-Json);$first=$changed.runtime[0];$changed.runtime[0]=$changed.runtime[1];$changed.runtime[1]=$first;$null=Get-ConstructedReference $staticLock $changed}
$passed=$results.Count -eq 13 -and @($results|Where-Object passed -NE $true).Count -eq 0
Write-ToolJson (Join-Path $output 'results.json') @{schema='detekt-canonical-runtime-contract-controls-v1';completed=$true;allPassed=$passed;count=13;cases=$results;packageManifestSha256=$package;canonicalRuntimeOrderSha256=$profile.qualifiedRuntimeOrderSha256;JVMExecuted=$false;runtimeArtifactInputsModified=$false}
if(!$passed){throw 'Canonical runtime contract controls failed'}
Write-Output 'Canonical runtime contract13/13 controls passed without JVM execution.'
