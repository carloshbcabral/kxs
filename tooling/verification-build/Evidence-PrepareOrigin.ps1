param([Parameter(Mandatory)][string]$CallerManifest,[Parameter(Mandatory)][string]$OutputDirectory,[switch]$Execute)
. (Join-Path $PSScriptRoot 'Evidence-Common.ps1')
$manifest=Get-EvidenceInputs $CallerManifest
$resourceCount=$manifest.artifact.measuredClasses.Count
$resourceCountText=$resourceCount.ToString([Globalization.CultureInfo]::InvariantCulture)
$isLegacyScope=$resourceCount -eq 123
$agentName=if($isLegacyScope){'origin123-agent.jar'}else{'origin-agent.jar'}
$resourceName=if($isLegacyScope){'expected123.tsv'}else{'expected-resources.tsv'}
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(Test-Path -LiteralPath $output){throw 'Preserve the previous origin preparation.'}
[void][IO.Directory]::CreateDirectory($output)
$sources=@(foreach($name in @('kxscoverageguard/RuntimeGuard.java','kxscoverageqa/RuntimeResourceManifest.java')){
    $original=Join-Path "$script:VerificationProject/tooling/verification-audit/origin/src" $name
    $text=[IO.File]::ReadAllText($original)
    $count=if($name.StartsWith('kxscoverageguard/')){2}else{1}
    if([regex]::Matches($text,'(?<![0-9])350(?![0-9])').Count -ne $count -or [regex]::Matches($text,[regex]::Escape('342+8')).Count -ne 1 -or $text -cmatch ('(?<![0-9])'+$resourceCountText+'(?![0-9])')){throw 'Original shared origin-tool scope changed; review the declared resource adapter.'}
    $derived=$text.Replace('350',$resourceCountText).Replace('342+8',$resourceCountText)
    $roundTrip=$derived.Replace("Expected exact$resourceCountText resource scope.",'Expected exact342+8 resource scope.').Replace($resourceCountText,'350')
    if($roundTrip -cne $text){throw 'Origin adaptation changed more than the exact resource count and scope diagnostic.'}
    $target=Join-Path "$output/source" $name
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $target));[IO.File]::WriteAllText($target,$derived,[Text.UTF8Encoding]::new($false))
    @{original=(Get-BuildRecord $original);derived=(Get-BuildRecord $target);resourceCountOnlyAdapter=$true}
})
[IO.File]::Copy("$script:VerificationProject/LICENSE","$output/LICENSE")
$input="$output/resource-input.tsv"
$lines=@($manifest.artifact.measuredClasses|Sort-Object relativePath|ForEach-Object {$_.relativePath+"`t"+$_.sha256+"`t"+$manifest.artifact.classesJar.path})
if($lines.Count -ne $resourceCount){throw 'The declared number of actual evidence class payloads is required.'}
[IO.File]::WriteAllLines($input,$lines,[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText("$output/agent-MANIFEST.MF","Manifest-Version: 1.0`nPremain-Class: kxscoverageguard.RuntimeGuard`nCan-Redefine-Classes: false`nCan-Retransform-Classes: false`n`n",[Text.UTF8Encoding]::new($false))
$preparation=@{schema=$(if($isLegacyScope){'evidence-origin123-preparation-v1'}else{'evidence-origin-preparation-v2'});callerManifest=(Get-BuildRecord $CallerManifest);productJar=$manifest.artifact.classesJar;sources=$sources;input=(Get-BuildRecord $input);manifest=(Get-BuildRecord "$output/agent-MANIFEST.MF");license=(Get-BuildRecord "$output/LICENSE");resourceCount=$resourceCount;algorithmChanged=$false;productMethodsExecuted=$false;nativeExecuted=$false}
Write-BuildJson "$output/preparation.json" $preparation
if(!$Execute){@{prepared=$true;JVM='NEX';preparation=(Get-BuildRecord "$output/preparation.json")}|ConvertTo-Json -Depth 8;return}
$compiler=Invoke-VerificationChild "$env:JAVA_HOME/bin/javac.exe" (@('-Xlint:all','-Werror','--release','27','-d',"$output/classes")+@($sources|ForEach-Object {$_.derived.path})) "$output/compiler" 120
if(!$compiler.passed){throw 'Evidence origin compiler failed or warned.'}
$classes=@(Get-ChildItem "$output/classes" -Recurse -File -Filter '*.class')
if($classes.Count -ne 2){throw 'Exactly two shared origin tool classes are required.'}
$jar=Invoke-VerificationChild "$env:JAVA_HOME/bin/jar.exe" @('--create','--file',"$output/$agentName",'--manifest',"$output/agent-MANIFEST.MF",'--date=2000-01-01T00:00:00Z','-C',"$output/classes",'kxscoverageguard') "$output/jar" 120
if(!$jar.passed){throw 'Evidence origin normal JAR packaging failed or warned.'}
$nativeManifest=Invoke-VerificationChild "$env:JAVA_HOME/bin/java.exe" @('-Xmx256m','-cp',"$output/classes",'kxscoverageqa.RuntimeResourceManifest',$input,"$output/$resourceName") "$output/resource-manifest" 120
if(!$nativeManifest.passed -or [IO.File]::ReadAllLines("$output/$resourceName").Count -ne $resourceCount){throw 'Native Java URL manifest did not pass.'}
$guard=Invoke-VerificationChild "$env:JAVA_HOME/bin/java.exe" @('-Xmx256m','-cp',("$output/$agentName"+[IO.Path]::PathSeparator+$manifest.artifact.classesJar.path),'kxscoverageguard.RuntimeGuard',"$output/$resourceName","$output/guard-controls") "$output/guard-native" 120
if(!$guard.passed){throw 'Native evidence origin positive/wrong-hash controls failed or warned.'}
$value=$guard.stdout|ConvertFrom-Json -AsHashtable
if(!$value.completed -or !$value.allPassed -or $value.resources -ne $resourceCount){throw 'Evidence native guard control scope differs.'}
$null=Get-EvidenceInputs $CallerManifest
$binding=@{schema=$(if($isLegacyScope){'evidence-origin123-binding-v1'}else{'evidence-origin-binding-v2'});passed=$true;resources=$resourceCount;artifact=$manifest.productArtifact;productJar=$manifest.artifact.classesJar;agent=(Get-BuildRecord "$output/$agentName");resourceManifest=(Get-BuildRecord "$output/$resourceName");preparation=(Get-BuildRecord "$output/preparation.json");sourceAdaptation=("EXACT_350_TO_"+$resourceCountText+"_SCOPE_CONSTANTS_ONLY");algorithmChanged=$false;classOutputs=@($classes|ForEach-Object {Get-BuildRecord $_.FullName});compiler=(Get-BuildRecord "$output/compiler/result.json");packaging=(Get-BuildRecord "$output/jar/result.json");manifestNative=(Get-BuildRecord "$output/resource-manifest/result.json");guardNative=(Get-BuildRecord "$output/guard-native/result.json");positiveAndWrongHashControlsPassed=$true;productMethodsExecuted=$false;coverageCredit=0;androidExecution='NEX'}
Write-BuildJson "$output/binding.json" $binding
@{passed=$true;binding=(Get-BuildRecord "$output/binding.json");resources=$resourceCount;productMethodsExecuted=$false}|ConvertTo-Json -Depth 8
