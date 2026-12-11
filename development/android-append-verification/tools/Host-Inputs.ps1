# Validates a fresh normal public HOST caller and its original native parent.
function Get-AppendHostBinding([string]$RepoRoot,[string]$InputsManifest,[string]$ControllerReceipt,[string]$Observations,[string]$ExternalFixtureDirectory,[string]$JdkHome,[string]$JavaToolOptions,$ProductJar,$SharedMappings) {
    $inputRecord=Get-AppendRecord $InputsManifest;$inputs=Read-AppendJson $inputRecord.path
    if ($inputs.schema -cne 'kxs-multisignature-behavior-inputs-v1' -or $inputs.compileNoFriend -isnot [bool] -or !$inputs.compileNoFriend -or $inputs.jvmTarget -cne '17' -or @($inputs.sourceRecords).Count -ne 25 -or @($inputs.runtimeJars).Count -ne 7 -or @($inputs.compilerArguments|Where-Object {$_ -cmatch '^-Xfriend-paths(?:=|$)'}).Count) { throw 'APPEND_NORMAL_PUBLIC_HOST_INPUTS' }
    foreach($row in @($inputs.sourceRecords)+@($inputs.inputFiles)+@($inputs.outputFiles)+@($inputs.runtimeJars)+@($inputs.sourceManifest,$inputs.matrix,$inputs.productJar)){$null=Assert-AppendRecord $row}
    if ($inputs.productJar.sha256 -cne $ProductJar.sha256 -or !(Test-AppendSamePath $inputs.inputRoot "$RepoRoot/verification/test-inputs/multisignature")) { throw 'APPEND_HOST_ACTUAL_AAR_OR_DATA' }
    $publicManifest=Get-AppendRecord "$RepoRoot/verification/test-inputs/multisignature/source-manifest.json"
    if ($inputs.sourceManifest.sha256 -cne $publicManifest.sha256) { throw 'APPEND_HOST_SOURCE_MANIFEST' }
    foreach($mapping in $SharedMappings){$sourceMatches=@($inputs.sourceRecords|Where-Object {Test-AppendSamePath $_.path $mapping.origin.path});if($sourceMatches.Count -ne 1 -or $sourceMatches[0].sha256 -cne $mapping.origin.sha256){throw 'APPEND_HOST_ANDROID_SHARED_SOURCE_BYTES'}}
    $nativeRecord=Get-AppendRecord $ControllerReceipt;$native=Read-AppendJson $nativeRecord.path
    if ($native.passed -isnot [bool] -or !$native.passed -or $native.exited -isnot [bool] -or !$native.exited -or $native.timedOut -isnot [bool] -or $native.timedOut -or $native.nativeExit -ne 0 -or $native.pid -le 0 -or @($native.warnings).Count -ne 0) { throw 'APPEND_HOST_COMMON_PARENT' }
    $controllerRoot=Split-Path -Parent $nativeRecord.path;$launchRecord=Get-AppendRecord "$controllerRoot/launch.json";$launch=Read-AppendJson $launchRecord.path
    $java=Get-AppendRecord "$JdkHome/bin/java.exe"
    if ($launch.pid -ne $native.pid -or (Assert-AppendRecord $launch.executable).sha256 -cne $java.sha256 -or !(Test-AppendSamePath $launch.executable.path $java.path) -or @($launch.arguments).Count -ne 1 -or !$launch.arguments[0].StartsWith('@',[StringComparison]::Ordinal)) { throw 'APPEND_HOST_EXACT_JAVA_LAUNCH' }
    $argumentFile=Get-AppendRecord $launch.arguments[0].Substring(1)
    $arguments=@(foreach($line in [IO.File]::ReadAllLines($argumentFile.path)){if($line -cnotmatch '^"(?:[^"\\]|\\[\\"])*"$'){throw 'APPEND_HOST_JDK_ARGUMENT_ENCODING'};$line.Substring(1,$line.Length-2).Replace('\"','"').Replace('\\','\')})
    $observed=Get-AppendRecord $Observations;$output=Split-Path -Parent $observed.path
    $expected=@('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',((@($inputs.classDirectories)+@($inputs.productJar.path)+@($inputs.runtimeJars.path))-join [IO.Path]::PathSeparator),'kotlinxmlsigner.privatefixtures.multisignature.AppendHostProbe',$inputs.inputRoot,$output,[IO.Path]::GetFullPath($ExternalFixtureDirectory))
    if ($arguments.Count -ne $expected.Count) { throw 'APPEND_HOST_ARGUMENT_COUNT' }
    for($index=0;$index -lt $expected.Count;$index++){
        if($index -cin @(5,6,7)){if(!(Test-AppendSamePath $arguments[$index] $expected[$index])){throw 'APPEND_HOST_PATH_ARGUMENT'}}
        elseif($index -eq 3){$actualParts=$arguments[$index].Split([IO.Path]::PathSeparator);$expectedParts=$expected[$index].Split([IO.Path]::PathSeparator);if($actualParts.Count -ne $expectedParts.Count){throw 'APPEND_HOST_CLASSPATH_COUNT'};for($part=0;$part -lt $actualParts.Count;$part++){if(!(Test-AppendSamePath $actualParts[$part] $expectedParts[$part])){throw 'APPEND_HOST_CLASSPATH'}}}
        elseif($arguments[$index] -cne $expected[$index]){throw 'APPEND_HOST_FLAG_ARGUMENT'}
    }
    foreach($stream in @('stdout','stderr')){if([IO.File]::ReadAllText("$controllerRoot/$stream.log") -cne $native[$stream]){throw 'APPEND_HOST_COMMON_STREAM_BYTES'}}
    if($native.stdout -cne "MULTISIGNATURE_HOST_SHARED42_PASS_K01_ANDROID_OPAQUE_NEX`n" -or $JavaToolOptions -cnotmatch '^-Djdk[.]net[.]unixdomain[.]tmpdir=\S+$' -or $native.stderr -cnotin @("Picked up JAVA_TOOL_OPTIONS: $JavaToolOptions`n","Picked up JAVA_TOOL_OPTIONS: $JavaToolOptions`r`n")){throw 'APPEND_HOST_EXACT_COMPLETION_AND_STARTUP'}
    $matrix=Read-AppendJson $inputs.matrix.path;$lines=[IO.File]::ReadAllLines($observed.path)
    if($matrix.schema -cne 'same-document-second-signature-shared-matrix-v1' -or @($matrix.cases).Count -ne 42 -or $lines.Count -ne 43){throw 'APPEND_HOST_MATRIX_ROWS'}
    for($index=0;$index -lt 42;$index++){$case=$matrix.cases[$index];$fields=$lines[$index].Split([char]9);if($fields.Count -ne 7 -or $fields[0] -cne $case.id -or $fields[1] -cne 'PASS' -or $fields[2] -cne [string]$case.creationCalls -or $fields[3] -cne [string]$case.verificationCalls -or $fields[4] -cne '0' -or $fields[5] -cne [string]($case.creationCalls+$case.verificationCalls)){throw 'APPEND_HOST_WIRE_ACCOUNTING'}}
    if($lines[42] -cne ('K01'+[char]9+'NOT_EXECUTED_PLATFORM_CAPABILITY'+[char]9+'0'+[char]9+'0'+[char]9+'0'+[char]9+'0'+[char]9)){throw 'APPEND_HOST_OPAQUE_K01_NEX'}
    return @{schema='append-normal-public-host-binding-v1';inputs=$inputRecord;native=$nativeRecord;launch=$launchRecord;argumentFile=$argumentFile;observations=$observed;matrix=$inputs.matrix;sourceManifest=$publicManifest;noFriend=$true;androidAssessed=$false;coverageCredit=0}
}