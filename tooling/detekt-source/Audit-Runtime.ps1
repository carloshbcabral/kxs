param([Parameter(Mandatory)][ValidatePattern('^attempt-[0-9]{3}$')][string]$Attempt)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Warning-Policy.ps1')
& (Join-Path $PSScriptRoot 'Verify.ps1') -AllowUnqualified
$recordPath=Join-Path $script:DetektHome 'install/record.json';$record=Read-ToolJson $recordPath
$sourceManifest=Read-ToolJson (Join-Path $PSScriptRoot 'source-manifest.json')
$sourceRoot=Join-Path $script:DetektHome ('source/'+$sourceManifest.archiveRoot)
$output=Join-Path $script:DetektHome ('resource-audit/'+$Attempt)
if(Test-Path -LiteralPath $output){throw 'Preserve prior runtime resource audit'}
[IO.Directory]::CreateDirectory((Join-Path $output 'classes'))|Out-Null
$java=Join-Path $env:JAVA_HOME 'bin/java.exe';$javac=Join-Path $env:JAVA_HOME 'bin/javac.exe'
$runtime=@($record.runtime|ForEach-Object {Join-Path $script:DetektHome ('install/'+$_.file)})
$plugin=Join-Path $script:DetektHome ('install/'+$record.librariesPlugin.file)
$compiler=Invoke-DetektProcess 'javac' $javac @('-J-Xmx128m','--release','17','-Xlint:all','-Werror','-d',(Join-Path $output 'classes'),(Join-Path $PSScriptRoot 'qa/InstalledRuntimeIdentity.java')) (Join-Path $output 'javac')
if(!$compiler.passed){throw 'Resource audit helper failed strict compilation'}
$version=Invoke-DetektProcess 'cli-version' $java @('-Xmx256m','-cp',($runtime -join [IO.Path]::PathSeparator),'dev.detekt.cli.Main','--version') (Join-Path $output 'version')
if(!$version.passed -or $version.stdout.Trim() -cne '2.0.0-alpha.6-local-aa25-mr.2'){throw 'Actual CLI version differs'}
$generated=Join-Path $output 'generated-default-config.yml'
$default=Invoke-DetektProcess 'default-config' $java @('-Xmx256m','-cp',($runtime -join [IO.Path]::PathSeparator),'dev.detekt.cli.Main','--generate-config',$generated,'--plugins',$plugin) (Join-Path $output 'default')
if(!$default.passed -or !(Test-Path -LiteralPath $generated)){throw 'Actual default configuration generation failed'}
$modules=@('complexity','coroutines','comments','empty-blocks','potential-bugs','exceptions','naming','performance','standard-library','style')
$expected=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach($module in @($modules)+@('libraries')){foreach($line in [IO.File]::ReadAllLines((Join-Path $sourceRoot ('detekt-rules-'+$module+'/src/main/resources/META-INF/services/dev.detekt.api.RuleSetProvider')))){$value=($line -split '#')[0].Trim();if($value){$null=$expected.Add($value)}}}
if($expected.Count -ne 11){throw 'Expected exactly ten standard providers plus libraries'}
foreach($module in $modules){if([IO.File]::ReadAllText($generated) -cnotmatch ('(?m)^'+[regex]::Escape($module)+':\s*$')){throw 'Standard rule group absent from actual configuration'}}
$auditClasspath=@((Join-Path $output 'classes'))+$runtime+@($plugin)
$negative=Invoke-DetektProcess 'wrong-compiler-version' $java @('-Xmx256m','-cp',($auditClasspath -join [IO.Path]::PathSeparator),'InstalledRuntimeIdentity','deliberately-wrong-compiler-version','2.0.0-alpha.6-local-aa25-mr.2') (Join-Path $output 'negative') 1
if(!$negative.passed -or !$negative.stderr.Contains('Actual compiler/generated/private version identity mismatch')){throw 'Compiler identity negative failed for unrelated cause'}
$actual=Invoke-DetektProcess 'identity-and-providers' $java @('-Xmx256m','-cp',($auditClasspath -join [IO.Path]::PathSeparator),'InstalledRuntimeIdentity','2.5.0-uranus-26','2.0.0-alpha.6-local-aa25-mr.2') (Join-Path $output 'actual')
if(!$actual.passed){throw 'Actual compiler/MR/provider resource audit failed'}
$rows=@(foreach($line in $actual.stdout -split '\r?\n'){if($line){$parts=$line -split "`t",2;if($parts.Count -ne 2){throw 'Malformed resource audit record'};[pscustomobject]@{key=$parts[0];value=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($parts[1]))}}})
$providers=@($rows|Where-Object key -CEQ 'provider'|ForEach-Object value)
if($providers.Count -ne 11 -or @($providers|Sort-Object -Unique -CaseSensitive).Count -ne 11 -or @($providers|Where-Object {!$expected.Contains($_)}).Count -ne 0){throw 'Actual rule providers differ'}
$allowed=@($runtime)+@($plugin)
foreach($row in @($rows|Where-Object key -CEQ 'origin')){$parts=$row.value -split "`t",2;$path=[IO.Path]::GetFullPath(([uri]$parts[1]).LocalPath);if(@($allowed|Where-Object {[IO.Path]::GetFullPath($_) -ieq $path}).Count -ne 1){throw 'Actual class came from an unbound artifact'}}
$wrapperOrigins=@($rows|Where-Object {$_.key -ceq 'origin' -and $_.value.StartsWith("com.intellij.concurrency.VarHandleWrapperImpl`t",[StringComparison]::Ordinal)})
if($wrapperOrigins.Count -ne 1){throw 'MR class origin missing/ambiguous'}
$wrapperPath=([uri](($wrapperOrigins[0].value -split "`t",2)[1])).LocalPath
if((Get-ToolHash $wrapperPath) -cne 'addf30cf9ae37827e760c6503a1b696530dddcd47a7a0a35bc50366a6e1a7a53'){throw 'MR class came from the wrong artifact'}
$wrapper=@($rows|Where-Object {$_.key -ceq 'classSha256' -and $_.value -ceq "com.intellij.concurrency.VarHandleWrapperImpl`t0300de0cef8d4f390282cdf058e3a73e724c9d9733ff45072ed4526c3f2a9f05"})
if($wrapper.Count -ne 1 -or @($rows|Where-Object {$_.key -ceq 'completed' -and $_.value -ceq 'true'}).Count -ne 1){throw 'Actual MR class payload/completion differs'}
Write-ToolJson (Join-Path $output 'proof.json') @{schema='integrated-detekt-resource-proof-v1';packageManifestSha256=(Assert-ToolPackage);completed=$true;passed=$true;installRecordSha256=(Get-ToolHash $recordPath);sourceManifestSha256=(Get-ToolHash (Join-Path $PSScriptRoot 'source-manifest.json'));providers=$providers;standardProviders=10;librariesProviders=1;actualCompiler='2.5.0-uranus-26';negativeNative1Qualified=$true;actualMrPayloadQualified=$true;records=$rows;matrixQualification='NOT_EXECUTED'}
Write-Output 'Actual integrated compiler, generated version, MR class and all eleven providers passed; paired analysis matrix remains separate.'