param(
    [Parameter(Mandatory)][string]$Preparation,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPreparationSha256,
    [Parameter(Mandatory)][ValidateSet('Build','Lint','Primary')][string]$Stage,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$SocketDirectory,
    [string]$CompileReceipt,
    [string]$ExpectedCompileSha256
)
. "$PSScriptRoot/tools/Common.ps1"
$repo=[IO.Path]::GetFullPath('../..',$PSScriptRoot)
$preparationRecord=Get-AppendRecord $Preparation
if($preparationRecord.sha256 -cne $ExpectedPreparationSha256){throw 'APPEND_EXPLICIT_PREPARATION_PIN'}
$preparationValue=Read-AppendJson $Preparation
if($preparationValue.schema -cne 'append-android-consumer-preparation-v1' -or $preparationValue.nativeExecuted -isnot [bool] -or $preparationValue.nativeExecuted){throw 'APPEND_SOURCE_PREPARATION_SCHEMA'}
$inputRecord=Assert-AppendRecord $preparationValue.inputs;$prepared=Read-AppendJson $inputRecord.path
$out=Assert-AppendFreshRoot $OutputDirectory
if(!(Test-AppendSamePath (Split-Path -Parent $out) $prepared.qualificationRoot)){throw 'APPEND_STAGE_INSIDE_OWNED_QUALIFICATION_ROOT'}
function Assert-AppendFrozen {
 foreach($row in @($preparationValue.staticFiles)+@($prepared.producerSources)){$null=Assert-AppendRecord $row}
 foreach($mapping in $prepared.sourceOriginMap){$null=Assert-AppendRecord $mapping.origin;$null=Assert-AppendRecord $mapping.staged;if($mapping.origin.sha256 -cne $mapping.staged.sha256){throw 'APPEND_STAGED_SOURCE_BYTES'}}
 foreach($row in @($prepared.assets)+@($prepared.runtimeBinding,$prepared.sharedSourceManifest,$prepared.producerManifest,$prepared.jdk.java,$prepared.jdk.release,$prepared.androidSdk.compilePlatform)){$null=Assert-AppendRecord $row}
 foreach($publication in $prepared.publications){$null=Assert-AppendRecord $publication.origin;$null=Assert-AppendRecord $publication.staged}
 $actual=@(Get-ChildItem -LiteralPath $prepared.sourceStageRoot -Recurse -File|Where-Object Extension -CIn @('.kt','.java')|ForEach-Object FullName)
 if($actual.Count -ne 25 -or (($actual|Sort-Object)-join '|') -cne (($prepared.sources.path|Sort-Object)-join '|')){throw 'APPEND_EXACT_SOURCE_STAGE'}
}
Assert-AppendFrozen
if($Stage -cne 'Build'){
 if(!$CompileReceipt -or $ExpectedCompileSha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'APPEND_BUILD_RECEIPT_REQUIRED'}
 $compileRecord=Get-AppendRecord $CompileReceipt;$compile=Read-AppendJson $CompileReceipt
 if($compileRecord.sha256 -cne $ExpectedCompileSha256 -or $compile.schema -cne 'append-android-build-result-v1' -or $compile.passed -isnot [bool] -or !$compile.passed -or $compile.preparation.sha256 -cne $preparationRecord.sha256){throw 'APPEND_CURRENT_SUCCESSFUL_BUILD_REQUIRED'}
 $null=Assert-AppendRecord $compile.typedInputs
}
if(@(Get-Process|Where-Object {$_.ProcessName -ceq 'emulator' -or $_.ProcessName.StartsWith('qemu-system',[StringComparison]::OrdinalIgnoreCase)}).Count){throw 'APPEND_NO_JVM_WHILE_AVD'}
$socket=[IO.Path]::GetFullPath($SocketDirectory)
if(!(Test-Path -LiteralPath $socket -PathType Container) -or $socket -match '\s'){throw 'APPEND_EXPLICIT_EXISTING_SOCKET_DIRECTORY'}
$env:JAVA_HOME=$prepared.jdk.home;$env:ANDROID_HOME=$prepared.androidSdk.home;$env:JAVA_TOOL_OPTIONS='-Djdk.net.unixdomain.tmpdir='+$socket
foreach($name in @('JDK_JAVA_OPTIONS','_JAVA_OPTIONS','JAVA_OPTS','GRADLE_OPTS')){[Environment]::SetEnvironmentVariable($name,$null,[EnvironmentVariableTarget]::Process)}
. "$repo/tooling/verification-build/Common.ps1"
$script:VerificationProject=$prepared.projectRoot
Write-AppendJson "$out/preexecution.json" @{schema='append-android-preexecution-v1';preparation=$preparationRecord;stage=$Stage;wrapper=Get-AppendRecord $PSCommandPath;sourceCount=25;actualAarConsumed=$true;androidExecuted=$false}
if($Stage -ceq 'Primary'){
 & "$PSScriptRoot/tools/Analyze.ps1" -TypedInputs $compile.typedInputs.path -PreparedInputs $inputRecord.path -OutputDirectory "$out/analysis"
 $summary=Read-AppendJson "$out/analysis/summary.json"
 if($summary.passed -isnot [bool] -or !$summary.passed){throw 'APPEND_PRIMARY_FAILED'}
 $result=@{schema='append-android-primary-result-v1';passed=$true;preparation=$preparationRecord;compile=$compileRecord;summary=Get-AppendRecord "$out/analysis/summary.json";sourceCount=25;variants=2;androidExecuted=$false;releaseQualified=$false}
}else{
 $pwsh=(Get-Process -Id $PID).Path
 $arguments=@('-NoLogo','-NoProfile','-File',"$PSScriptRoot/tools/Build-Child.ps1",'-Project',$prepared.projectRoot,'-Stage',$Stage)
 $native=Invoke-VerificationChild -Executable $pwsh -Arguments $arguments -Directory "$out/native" -DeadlineSeconds 1200
 Assert-AppendFrozen
 if(!$native.passed){Write-AppendJson "$out/failed-native.json" @{passed=$false;stage=$Stage;native=Get-AppendRecord "$out/native/result.json"};throw 'APPEND_NATIVE_STAGE_FAILED_PRESERVE'}
 $result=@{schema=('append-android-'+$Stage.ToLowerInvariant()+'-result-v1');passed=$true;preparation=$preparationRecord;native=Get-AppendRecord "$out/native/result.json";sourceCount=25;warnings=$native.warnings;androidExecuted=$false;releaseQualified=$false}
 if($Stage -ceq 'Build'){
  $typedRecord=Get-AppendRecord "$($prepared.buildRoot)/bridge/reports/typed-inputs.json";$typed=Read-AppendJson $typedRecord.path
  if($typed.schema -cne 'append-actual-aar-agp-compiler-inputs-v1' -or $typed.compileNoFriend -isnot [bool] -or !$typed.compileNoFriend -or $typed.incrementalCompilation -isnot [bool] -or $typed.incrementalCompilation -or @($typed.sources).Count -ne 25 -or (($typed.sources|Sort-Object)-join '|') -cne (($prepared.sources.path|Sort-Object)-join '|')){throw 'APPEND_TYPED_EXACT_SOURCES'}
  foreach($variant in @('debug','release')){$v=$typed.variants[$variant];if($v.warningsAsErrors -isnot [bool] -or !$v.warningsAsErrors -or $v.jvmTarget -cne '17' -or (($v.freeCompilerArgs|Sort-Object)-join '|') -cne '-Xexplicit-api=strict|-Xjsr305=strict'){throw 'APPEND_TYPED_COMPILER_FLAGS'};$libs=@($v.libraries|ForEach-Object {Get-AppendRecord $_});if(@($libs|Where-Object sha256 -CEQ $prepared.friendClassesJarSha256).Count -ne 1){throw 'APPEND_ACTUAL_AAR_ON_COMPILER_CLASSPATH'}}
  $result.typedInputs=$typedRecord;$result.runtimeInputs=Get-AppendRecord "$($prepared.buildRoot)/app/reports/runtime-inputs.json"
 }else{
  $reports=@(foreach($module in @('app','bridge')){foreach($variant in @('debug','release')){$r=Get-AppendRecord "$($prepared.buildRoot)/$module/reports/lint-results-$variant.xml";$settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$reader=[Xml.XmlReader]::Create($r.path,$settings);try{$doc=[Xml.XmlDocument]::new();$doc.Load($reader)}finally{$reader.Dispose()};if($doc.DocumentElement.LocalName -cne 'issues' -or $doc.GetElementsByTagName('issue').Count -ne 0){throw 'APPEND_LINT_FINDINGS'};$r}})
  $result.compile=$compileRecord;$result.reports=$reports;$result.tasks=4
 }
}
Assert-AppendFrozen
Write-AppendJson "$out/result.json" $result
Get-AppendRecord "$out/result.json"|ConvertTo-Json -Compress