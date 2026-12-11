param([Parameter(Mandatory)][string]$TypedInputs,[Parameter(Mandatory)][string]$PreparedInputs,[Parameter(Mandatory)][string]$OutputDirectory)
. "$PSScriptRoot/Common.ps1"
$repo=[IO.Path]::GetFullPath('../../..',$PSScriptRoot)
. "$repo/tooling/verification-build/Common.ps1"
. "$repo/tooling/verification-runner/ArgumentFile.ps1"
$script:VerificationProject=$repo
& "$repo/tooling/detekt-source/Verify.ps1" | Write-Host
$prepared=Read-AppendJson $PreparedInputs;$typed=Read-AppendJson $TypedInputs
if($prepared.schema -cne 'append-android-consumer-inputs-v1' -or $prepared.profile -cne 'Append' -or $prepared.friendCoreAllowed -isnot [bool] -or $prepared.friendCoreAllowed -or $typed.schema -cne 'append-actual-aar-agp-compiler-inputs-v1' -or $typed.compileNoFriend -isnot [bool] -or !$typed.compileNoFriend -or $typed.incrementalCompilation -isnot [bool] -or $typed.incrementalCompilation -or @($typed.sources).Count -ne 25 -or @($typed.exactSourceOriginMap).Count -ne 25 -or (($typed.sources|Sort-Object)-join '|') -cne (($prepared.sources.path|Sort-Object)-join '|')){throw 'APPEND_PRIMARY_CURRENT_NO_FRIEND_SOURCES'}
foreach($mapping in $typed.exactSourceOriginMap){$null=Assert-AppendRecord $mapping.origin;$null=Assert-AppendRecord $mapping.staged;if($mapping.origin.sha256 -cne $mapping.staged.sha256){throw 'APPEND_PRIMARY_STAGE_BYTES'}}
if((Get-AppendRecord $typed.friendClassesJar).sha256 -cne $prepared.friendClassesJarSha256){throw 'APPEND_PRIMARY_ACTUAL_AAR'}
$exceptionMatches=@($typed.sources|Where-Object {[IO.Path]::GetFileName($_) -ceq 'AndroidKeystoreCases.kt' -or [IO.File]::ReadAllText($_).Contains('SuspendFunInFinally',[StringComparison]::Ordinal)})
if($exceptionMatches.Count){throw 'APPEND_PRIMARY_UNQUALIFIED_ANALYZER_EXCEPTION'}
$out=Assert-AppendFreshRoot $OutputDirectory
$configuration=Get-BuildAnalysisConfiguration
$installRecord=Get-BuildRecord "$repo/.tools/detekt-source-v2/install/record.json";$installation=Read-AppendJson $installRecord.path
$runtime=@($installation.runtime|ForEach-Object {Join-Path "$repo/.tools/detekt-source-v2/install" $_.file})
if($runtime.Count -ne 68){throw 'APPEND_PRIMARY_MAINTAINED_ANALYZER_CLOSURE'}
$receipts=@(foreach($variant in @('debug','release')){
 $compiler=$typed.variants[$variant]
 if($compiler.warningsAsErrors -isnot [bool] -or !$compiler.warningsAsErrors -or $compiler.jvmTarget -cne '17' -or (($compiler.freeCompilerArgs|Sort-Object)-join '|') -cne '-Xexplicit-api=strict|-Xjsr305=strict'){throw 'APPEND_PRIMARY_EXACT_COMPILER_FLAGS'}
 $libraries=@($compiler.libraries|ForEach-Object {Get-BuildRecord $_})
 if(@($libraries|Where-Object sha256 -CEQ $prepared.friendClassesJarSha256).Count -ne 1){throw 'APPEND_PRIMARY_PRODUCT_CLASSPATH'}
 $report="$out/$variant.xml"
 $arguments=@('-Xmx512m','-XX:ActiveProcessorCount=1','-cp',($runtime -join [IO.Path]::PathSeparator),'dev.detekt.cli.Main','--input',($typed.sources -join [IO.Path]::PathSeparator),'--config',"$repo/.tools/detekt-source-v2/config/harness.yml",'--base-path',$prepared.qualificationRoot,'--analysis-mode','full','--language-version','2.4','--api-version','2.4','--jvm-target','17','--classpath',($compiler.libraries -join [IO.Path]::PathSeparator),'--jdk-home',$prepared.jdk.home,'--fail-on-severity','Info','--report',"checkstyle:$report",'--','-Xexplicit-api=strict')
 [void][IO.Directory]::CreateDirectory($out)
 $transport=Write-JdkArgumentFile $arguments "$out/$variant.args"
 $native=Invoke-VerificationChild $prepared.jdk.java.path @('@'+"$out/$variant.args") "$out/$variant-native" 180
 $findings=-1
 if(Test-Path -LiteralPath $report){$settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$reader=[Xml.XmlReader]::Create($report,$settings);try{$doc=[Xml.XmlDocument]::new();$doc.Load($reader)}finally{$reader.Dispose()};if($doc.DocumentElement.LocalName -cne 'checkstyle'){throw 'APPEND_PRIMARY_REPORT_SCHEMA'};$findings=$doc.GetElementsByTagName('error').Count}
 $resolution=($native.stdout+$native.stderr).Contains('compiler errors found during analysis',[StringComparison]::Ordinal)
 $null=Get-BuildAnalysisConfiguration
 $passed=$native.passed -and $findings -eq 0 -and !$resolution
 Write-BuildJson "$out/$variant.json" @{schema='maintained-append-android-analysis-v1';variant=$variant;passed=$passed;ownFindings=$findings;resolutionDiagnostics=$(if($resolution){1}else{0});warnings=$native.warnings;nativeExit=$native.nativeExit;sourceInputs=$typed.exactSourceOriginMap;compilerLibraries=$libraries;typedInputs=Get-BuildRecord $TypedInputs;argumentTransport=$transport;nativeProcess=Get-BuildRecord "$out/$variant-native/result.json";configuration=$configuration;analyzerInstallation=$installRecord}
 if(!$passed){throw "Append Android primary analysis failed: $variant. Preserve its report."}
 Get-BuildRecord "$out/$variant.json"
})
Write-BuildJson "$out/summary.json" @{schema='maintained-append-android-analysis-summary-v1';passed=$true;variants=2;sources=25;receipts=$receipts;behaviorExecuted=$false;localAnalyzerExceptionStillRequired=($exceptionMatches.Count -gt 0);exceptionEvidence='Exact source selection contains no AndroidKeystoreCases.kt or SuspendFunInFinally suppression; both analyses require zero findings.'}
Get-BuildRecord "$out/summary.json"|ConvertTo-Json -Compress