param([Parameter(Mandatory)][string]$CallerManifest,[Parameter(Mandatory)][string]$CompileReceipt,[Parameter(Mandatory)][string]$OutputDirectory)
. (Join-Path $PSScriptRoot 'Evidence-Common.ps1')
. (Join-Path $PSScriptRoot '../verification-runner/ArgumentFile.ps1')
& "$PSScriptRoot/../detekt-source/Verify.ps1"|Write-Host
$manifest=Get-EvidenceInputs $CallerManifest
$compile=Get-Content -LiteralPath $CompileReceipt -Raw|ConvertFrom-Json -AsHashtable
if($compile.schema -cne 'packaged-evidence-compile-receipt-v1' -or !$compile.passed -or $compile.nativeExit -ne 0 -or $compile.callerManifest.sha256 -cne (Get-BuildRecord $CallerManifest).sha256 -or $compile.productJar.sha256 -cne $manifest.artifact.classesJar.sha256){throw 'Current packaged evidence compiler receipt required.'}
Assert-EvidenceRecord $compile.callerManifest;Assert-EvidenceRecord $compile.controllerReceipt;Assert-EvidenceRecord $compile.controllerLog
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(Test-Path -LiteralPath $output){throw 'Preserve the previous evidence primary attempt.'}
[void][IO.Directory]::CreateDirectory($output)
$configuration=Get-BuildAnalysisConfiguration
$installationPath="$script:VerificationProject/.tools/detekt-source-v2/install/record.json"
$installation=Get-Content -LiteralPath $installationPath -Raw|ConvertFrom-Json -AsHashtable
$runtime=@($installation.runtime|ForEach-Object {Join-Path "$script:VerificationProject/.tools/detekt-source-v2/install" $_.file})
if($runtime.Count -ne 68){throw 'Maintained analyzer runtime count differs.'}
$report="$output/evidence.xml"
$arguments=@('-Xmx512m','-XX:ActiveProcessorCount=1','-cp',($runtime -join [IO.Path]::PathSeparator),'dev.detekt.cli.Main','--input',($manifest.sourceInputs.path -join [IO.Path]::PathSeparator),'--config',$configuration.derived.path,'--analysis-mode','full','--language-version','2.4','--api-version','2.4','--jvm-target','17','--classpath',($manifest.analysisClasspath.path -join [IO.Path]::PathSeparator),'--jdk-home',$env:JAVA_HOME,'--fail-on-severity','Info','--report',"checkstyle:$report",'--','-Xexplicit-api=strict',('-Xfriend-paths='+$manifest.artifact.classesJar.path))
$transport=Write-JdkArgumentFile $arguments "$output/evidence.args"
$native=Invoke-VerificationChild "$env:JAVA_HOME/bin/java.exe" @('@'+$transport.path) "$output/native" 180
$findings=-1
if(Test-Path -LiteralPath $report){$settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$reader=[Xml.XmlReader]::Create($report,$settings);try{$document=[Xml.XmlDocument]::new();$document.XmlResolver=$null;$document.Load($reader)}finally{$reader.Dispose()};if($document.DocumentElement.LocalName -cne 'checkstyle'){throw 'Unexpected evidence primary report root.'};$findings=$document.GetElementsByTagName('error').Count}
$resolution=($native.stdout+$native.stderr).Contains('compiler errors found during analysis',[StringComparison]::Ordinal)
$null=Get-BuildAnalysisConfiguration;$null=Get-EvidenceInputs $CallerManifest
$passed=$native.passed -and $findings -eq 0 -and !$resolution
$receipt=@{schema='packaged-evidence-primary-receipt-v1';passed=$passed;nativeExit=$native.nativeExit;pipelineExit=$(if($passed){0}else{1});ownFindings=$findings;resolutionDiagnostics=$(if($resolution){1}else{0});warnings=$native.warnings;sourceInputs=$manifest.sourceInputs;productJar=$manifest.artifact.classesJar;artifact=$manifest.productArtifact;friend=$true;explicitApiStrict=$true;configuration=$configuration;argumentTransport=$transport;nativeProcess=(Get-BuildRecord "$output/native/result.json");callerManifest=(Get-BuildRecord $CallerManifest);compileReceipt=(Get-BuildRecord $CompileReceipt);analyzerInstallation=(Get-BuildRecord $installationPath);behaviorExecuted=$false;androidExecution='NEX'}
if(Test-Path -LiteralPath $report){$receipt.report=Get-BuildRecord $report}
Write-BuildJson "$output/primary.json" $receipt
if(!$passed){throw 'Evidence primary analysis failed; preserve its native report.'}
@{passed=$true;receipt=(Get-BuildRecord "$output/primary.json");sourceCount=$manifest.sourceInputs.Count;behaviorExecuted=$false}|ConvertTo-Json -Depth 8
