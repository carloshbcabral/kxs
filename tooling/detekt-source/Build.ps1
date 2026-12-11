param([Parameter(Mandatory)][ValidatePattern('^attempt-[0-9]{3}$')][string]$Attempt,[switch]$AllowNetwork)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Warning-Policy.ps1')
if([string]::IsNullOrWhiteSpace($env:JAVA_HOME) -or !(Test-Path -LiteralPath (Join-Path $env:JAVA_HOME 'bin/java.exe'))){throw 'Set JAVA_HOME to the approved JDK27 build before construction'}
if($env:JAVA_TOOL_OPTIONS -notmatch '^\s*-Djdk.net.unixdomain.tmpdir=\S+\s*$'){throw 'An explicit short socket directory is required in JAVA_TOOL_OPTIONS'}
$packageHash=Assert-ToolPackage
& (Join-Path $PSScriptRoot 'Prepare.ps1') -AllowNetwork:$AllowNetwork
$manifest=Read-ToolJson (Join-Path $PSScriptRoot 'source-manifest.json')
$reference=Read-ToolJson (Join-Path $PSScriptRoot 'runtime-lock.json')
$source=Join-Path $script:DetektHome ('source/'+$manifest.archiveRoot)
$output=Join-Path $script:DetektHome ('construction/'+$Attempt)
if(Test-Path -LiteralPath $output){throw 'Preserve the previous construction attempt'}
[IO.Directory]::CreateDirectory($output)|Out-Null
$arguments=@(':detekt-cli:installDist',':detekt-rules-libraries:jar','--no-daemon','--max-workers=1','--no-build-cache','--no-configuration-cache','--no-scan','--console=plain','--warning-mode=fail','-PwarningsAsErrors=true','-Pkotlin.compiler.execution.strategy=in-process','-Dorg.gradle.java.installations.auto-download=false',('-Dorg.gradle.java.installations.paths='+$env:JAVA_HOME),'-Dorg.gradle.jvmargs=-Xmx1g -XX:MaxMetaspaceSize=1024m -Dfile.encoding=UTF-8','--dependency-verification=strict')
if(!$AllowNetwork){$arguments+=@('--offline')}
Write-ToolJson (Join-Path $output 'command.json') @{arguments=$arguments;source=$source;packageManifestSha256=$packageHash;sourceManifestSha256=(Get-ToolHash (Join-Path $PSScriptRoot 'source-manifest.json'));JAVA_HOME=$env:JAVA_HOME;JAVA_TOOL_OPTIONS=$env:JAVA_TOOL_OPTIONS;lockUpdatesAllowed=$false;qualified=$false}
$env:PATH=(Join-Path $env:JAVA_HOME 'bin')+[IO.Path]::PathSeparator+$env:PATH
$env:JDK_JAVA_OPTIONS='';$env:_JAVA_OPTIONS=''
Push-Location -LiteralPath $source
try{& (Join-Path $source 'gradlew.bat') @arguments *> (Join-Path $output 'build.log');$native=$LASTEXITCODE}finally{Pop-Location}
$warnings=@(Get-EnabledToolWarnings ([IO.File]::ReadAllText((Join-Path $output 'build.log'))))
Write-ToolJson (Join-Path $output 'terminal.json') @{nativeExit=$native;warnings=$warnings;passed=($native -eq 0 -and $warnings.Count -eq 0);selectedTasks=@(':detekt-cli:installDist',':detekt-rules-libraries:jar');transitiveRuleConfigAndMdxGeneration='Executed when required by selected tasks';fullDokkaPublicationAndUpstreamSuite='NOT_EXECUTED'}
Assert-SourceTree $source $manifest
if($native -ne 0 -or $warnings.Count -ne 0){throw 'Tool construction failed or emitted blocking warnings; preserve this attempt'}
$distribution=Join-Path $source 'detekt-cli/build/install/detekt-cli'
$artifacts=@(foreach($pin in $reference.runtime){$path=Assert-ToolPath $distribution $pin.file;if(!(Test-Path -LiteralPath $path)){throw 'Expected constructed artifact absent'};$hash=Get-ToolHash $path;if(!$pin.sourceProjectArtifact -and $hash -cne $pin.sha256){throw 'External runtime dependency changed'};@{file=$pin.file;sha256=$hash;bytes=([IO.File]::ReadAllBytes($path)).Length;sourceProjectArtifact=$pin.sourceProjectArtifact}})
$plugin=Join-Path $source ('detekt-rules-libraries/build/libs/'+[IO.Path]::GetFileName($reference.librariesPlugin.file))
$artifactPath=Join-Path $output 'artifacts.json'
Write-ToolJson $artifactPath @{schema='detekt-source-construction-artifacts-v2';runtime=$artifacts;librariesPlugin=@{file=$reference.librariesPlugin.file;sha256=(Get-ToolHash $plugin);bytes=([IO.File]::ReadAllBytes($plugin)).Length;sourceProjectArtifact=$true};rawIdentityTransferredFromV1=$false;sourceVersion='2.0.0-alpha.6-local-aa25-mr.2'}
Write-ToolJson (Join-Path $output 'artifact-snapshot-receipt.json') @{schema='detekt-source-construction-snapshot-receipt-v2';nativeConstructionExit=0;packageManifestSha256=$packageHash;sourceManifestSha256=(Get-ToolHash (Join-Path $PSScriptRoot 'source-manifest.json'));commandSha256=(Get-ToolHash (Join-Path $output 'command.json'));logSha256=(Get-ToolHash (Join-Path $output 'build.log'));terminalSha256=(Get-ToolHash (Join-Path $output 'terminal.json'));artifactsSha256=(Get-ToolHash $artifactPath);qualification='PENDING'}
& (Join-Path $PSScriptRoot 'Install.ps1') -ConstructionAttempt $Attempt -InstallAttempt $Attempt
