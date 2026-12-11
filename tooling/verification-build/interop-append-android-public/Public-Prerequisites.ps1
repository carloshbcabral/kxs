# Pure managed admission of the current public Android producer and its existing receipts.
Set-StrictMode -Version Latest
function Ap-True($Value){$Value -is [bool] -and $Value}
function Ap-Integer($Value){$Value -is [int] -or $Value -is [long]}
function Ap-Counts($Value,$Expected,[string]$Reason){foreach($key in $Expected.Keys){Ar-Assert ((Ap-Integer $Value[$key]) -and $Value[$key] -eq $Expected[$key]) $Reason}}
function Ap-Collect($Records,$Record){$actual=Ar-Bound $Record 268435456 $true;$Records.Add($actual)}
function Ap-Arguments($Actual,$Expected,[string]$Reason){
    Ar-Assert (@($Actual).Count -eq @($Expected).Count) $Reason
    for($i=0;$i -lt $Expected.Count;$i++){
        Ar-Assert ($Actual[$i] -is [string]) $Reason
        if([IO.Path]::IsPathFullyQualified($Expected[$i])){Ar-Assert (Ar-SamePath $Actual[$i] $Expected[$i]) $Reason}else{Ar-Assert ($Actual[$i] -ceq $Expected[$i]) $Reason}
    }
}
function Ap-CommonNative($Record,$ExpectedExecutable,$ExpectedArguments,$Records){
    Ap-Collect $Records $Record
    $native=Ar-Json $Record.path;$directory=Split-Path -Parent $Record.path
    $launchRecord=Ar-Record (Join-Path $directory 'launch.json');Ap-Collect $Records $launchRecord;$launch=Ar-Json $launchRecord.path
    Ar-Assert ((Ap-True $native.passed) -and (Ap-True $native.exited) -and $native.timedOut -is [bool] -and !$native.timedOut -and (Ap-Integer $native.nativeExit) -and $native.nativeExit -eq 0 -and (Ap-Integer $native.pid) -and $native.pid -gt 0 -and $native.pid -eq $launch.pid -and $native.warnings.Count -eq 0) 'AP_PRODUCER_ACTUAL_COMMON_TERMINAL'
    Ap-Collect $Records $launch.executable;Ap-Collect $Records $ExpectedExecutable
    Ar-Assert ($launch.executable.sha256 -ceq $ExpectedExecutable.sha256 -and (Ar-SamePath $launch.executable.path $ExpectedExecutable.path)) 'AP_PRODUCER_ACTUAL_EXECUTABLE'
    Ap-Arguments $launch.arguments $ExpectedArguments 'AP_PRODUCER_ACTUAL_COMMAND'
    foreach($stream in @('stdout','stderr')){$record=Ar-Record (Join-Path $directory ($stream+'.log')) 268435456 $true;Ap-Collect $Records $record;Ar-Assert ($native[$stream] -is [string] -and [IO.File]::ReadAllText($record.path) -ceq $native[$stream]) 'AP_PRODUCER_ACTUAL_STREAMS'}
    return $native
}
function Ap-ArgumentFile($Transport,[string[]]$Expected,$Records){
    $record=Ar-Record $Transport.path 2097152;Ap-Collect $Records $record
    Ar-Assert ($record.sha256 -ceq $Transport.sha256 -and (Ap-Integer $Transport.argumentCount) -and $Transport.argumentCount -eq $Expected.Count -and $Transport.encoding -ceq 'UTF8_NO_BOM_PRINTABLE_ASCII' -and (Ap-True $Transport.quotedOneArgumentPerLine)) 'AP_PRIMARY_ARGUMENT_TRANSPORT'
    Ar-Assert ((Ar-CanonicalData $Transport.logicalArguments) -ceq (Ar-CanonicalData $Expected)) 'AP_PRIMARY_LOGICAL_ARGUMENTS'
    $encoded=@(foreach($value in $Expected){Ar-Assert ($value -cnotmatch '[^\x20-\x7e]' -and !$value.StartsWith('@',[StringComparison]::Ordinal)) 'AP_PRIMARY_FINITE_ASCII_ARGUMENT';'"'+$value.Replace('\','\\').Replace('"','\"')+'"'})
    Ar-Assert ([IO.File]::ReadAllText($record.path) -ceq (($encoded-join "`n")+"`n")) 'AP_PRIMARY_ARGUMENT_BYTES'
    $json=ConvertTo-Json -InputObject $Expected -Compress
    Ar-Assert ((Ar-Hash ([Text.Encoding]::UTF8.GetBytes($json))) -ceq $Transport.logicalArgumentsSha256) 'AP_PRIMARY_ARGUMENT_HASH'
}
function Ap-Xml([string]$Path,[string]$Root,[string]$RejectedElement){
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=16777216
    $reader=[Xml.XmlReader]::Create($Path,$settings)
    try{$doc=[Xml.XmlDocument]::new();$doc.XmlResolver=$null;$doc.Load($reader)}finally{$reader.Dispose()}
    Ar-Assert ($doc.DocumentElement.LocalName -ceq $Root -and $doc.GetElementsByTagName($RejectedElement).Count -eq 0) 'AP_PRODUCER_ZERO_XML_FINDINGS'
}
function Ap-ProducerQuality($Inputs,$InputRecord,$Cell,$Config,[string]$Module,[string]$ProjectRoot,$Records){
    $producerRoot=[IO.Path]::GetFullPath($ProjectRoot)
    $packed=Ar-Json $Cell.packaging.path;$preparedReceipt=Ar-Json $Cell.preparation.path
    Ar-Assert ($Inputs.schema -ceq 'append-android-consumer-inputs-v1' -and $Inputs.sourceCount -eq 25 -and $Inputs.friendCoreAllowed -is [bool] -and !$Inputs.friendCoreAllowed -and $Inputs.productionSourcesCompiledInConsumer -eq 0 -and $Inputs.sourceOriginMap.Count -eq 25 -and $Inputs.producerSources.Count -gt 0 -and $packed.schema -ceq 'append-android-packaging-v1' -and (Ap-True $packed.passed) -and $packed.preparedReceipt.sha256 -ceq $Cell.preparation.sha256 -and $preparedReceipt.inputs.sha256 -ceq $InputRecord.sha256) 'AP_PUBLIC_CURRENT_PRODUCER'
    foreach($record in @($Inputs.producerSources)+@($Inputs.assets)+@($preparedReceipt.staticFiles)+@($packed.preparedInputs,$packed.typedInputs,$packed.runtimeInputs,$packed.buildReceipt,$packed.lintReceipt,$packed.primaryReceipt,$Inputs.runtimeBinding,$Inputs.producerManifest,$Inputs.jdk.java,$Inputs.jdk.release,$Inputs.androidSdk.compilePlatform)){Ap-Collect $Records $record}
    foreach($source in $Inputs.sourceOriginMap){Ap-Collect $Records $source.origin;Ap-Collect $Records $source.staged;Ar-Assert ($source.origin.sha256 -ceq $source.staged.sha256) 'AP_PUBLIC_STAGED_SOURCE_BYTES'}
    foreach($publication in $Inputs.publications){Ap-Collect $Records $publication.origin;Ap-Collect $Records $publication.staged}
    foreach($relative in @('Invoke.ps1','tools/Build-Child.ps1','tools/Analyze.ps1','tools/Read-Packaging.ps1','art-tools/Read-AppendCell.ps1','sdk-tools/Append-SdkFunctions.ps1','common-controls/Envelope.ps1','common-controls/Recipes.ps1')){
        $path=Join-Path $Module $relative;$record=Ar-Record $path
        Ar-Assert (@($Inputs.producerSources|Where-Object {$_.sha256 -ceq $record.sha256 -and (Ar-SamePath $_.path $record.path)}).Count -eq 1) 'AP_PUBLIC_CANONICAL_PRODUCER_SOURCE'
    }
    $build=Ar-Json $packed.buildReceipt.path;$lint=Ar-Json $packed.lintReceipt.path;$primary=Ar-Json $packed.primaryReceipt.path;$typed=Ar-Json $packed.typedInputs.path
    Ar-Assert ($build.schema -ceq 'append-android-build-result-v1' -and (Ap-True $build.passed) -and $build.preparation.sha256 -ceq $Cell.preparation.sha256 -and $build.typedInputs.sha256 -ceq $packed.typedInputs.sha256 -and $build.runtimeInputs.sha256 -ceq $packed.runtimeInputs.sha256) 'AP_PUBLIC_BUILD_BINDING'
    Ar-Assert ($typed.schema -ceq 'append-actual-aar-agp-compiler-inputs-v1' -and (Ap-True $typed.compileNoFriend) -and $typed.incrementalCompilation -is [bool] -and !$typed.incrementalCompilation -and $typed.sources.Count -eq 25 -and $typed.exactSourceOriginMap.Count -eq 25 -and ((@($typed.sources|Sort-Object)-join '|') -ceq (@($Inputs.sources.path|Sort-Object)-join '|')) -and ((Ar-CanonicalData $typed.exactSourceOriginMap) -ceq (Ar-CanonicalData $Inputs.sourceOriginMap))) 'AP_PUBLIC_EXACT_TYPED_NO_FRIEND_PROFILE'
    $null=Ap-CommonNative $build.native $Config.pwsh @('-NoLogo','-NoProfile','-File',(Join-Path $Module 'tools/Build-Child.ps1'),'-Project',$Inputs.projectRoot,'-Stage','Build') $Records
    Ar-Assert ($lint.schema -ceq 'append-android-lint-result-v1' -and (Ap-True $lint.passed) -and $lint.compile.sha256 -ceq $packed.buildReceipt.sha256 -and $lint.preparation.sha256 -ceq $Cell.preparation.sha256 -and $lint.tasks -eq 4 -and $lint.reports.Count -eq 4) 'AP_PUBLIC_LINT_BINDING'
    $null=Ap-CommonNative $lint.native $Config.pwsh @('-NoLogo','-NoProfile','-File',(Join-Path $Module 'tools/Build-Child.ps1'),'-Project',$Inputs.projectRoot,'-Stage','Lint') $Records
    $lintPaths=@(foreach($name in @('app','bridge')){foreach($variant in @('debug','release')){[IO.Path]::GetFullPath((Join-Path $Inputs.buildRoot ($name+'/reports/lint-results-'+$variant+'.xml')))}})
    Ar-Assert ((@($lint.reports.path|ForEach-Object {[IO.Path]::GetFullPath($_)}|Sort-Object)-join '|') -ieq (($lintPaths|Sort-Object)-join '|')) 'AP_PUBLIC_FOUR_LINT_PATHS'
    foreach($report in $lint.reports){Ap-Collect $Records $report;Ap-Xml $report.path 'issues' 'issue'}
    Ar-Assert ($primary.schema -ceq 'append-android-primary-result-v1' -and (Ap-True $primary.passed) -and $primary.compile.sha256 -ceq $packed.buildReceipt.sha256 -and $primary.preparation.sha256 -ceq $Cell.preparation.sha256 -and $primary.variants -eq 2) 'AP_PUBLIC_PRIMARY_BINDING'
    Ap-Collect $Records $primary.summary;$summary=Ar-Json $primary.summary.path
    Ar-Assert ($summary.schema -ceq 'maintained-append-android-analysis-summary-v1' -and (Ap-True $summary.passed) -and $summary.sources -eq 25 -and $summary.variants -eq 2 -and $summary.receipts.Count -eq 2 -and $summary.localAnalyzerExceptionStillRequired -is [bool] -and !$summary.localAnalyzerExceptionStillRequired) 'AP_PUBLIC_PRIMARY_SUMMARY'
    $variants=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($receipt in $summary.receipts){
        Ap-Collect $Records $receipt;$analysis=Ar-Json $receipt.path;$variant=$analysis.variant
        Ar-Assert ($analysis.schema -ceq 'maintained-append-android-analysis-v1' -and (Ap-True $analysis.passed) -and $variant -cin @('debug','release') -and $variants.Add($variant) -and $analysis.ownFindings -eq 0 -and $analysis.resolutionDiagnostics -eq 0 -and $analysis.warnings.Count -eq 0 -and $analysis.nativeExit -eq 0 -and $analysis.typedInputs.sha256 -ceq $packed.typedInputs.sha256) 'AP_PUBLIC_PRIMARY_NATIVE_FINDINGS'
        foreach($record in @($analysis.analyzerInstallation,$analysis.typedInputs)+@($analysis.compilerLibraries)+@($analysis.configuration.Values)){Ap-Collect $Records $record}
        $installation=Ar-Json $analysis.analyzerInstallation.path;$installRoot=Split-Path -Parent $analysis.analyzerInstallation.path
        Ar-Assert ((Ar-SamePath $analysis.analyzerInstallation.path (Join-Path $ProjectRoot '.tools/detekt-source-v2/install/record.json')) -and $installation.runtime.Count -eq 68) 'AP_PUBLIC_CURRENT_ANALYZER_INSTALLATION'
        $runtime=@(foreach($jar in $installation.runtime){$record=Ar-Record (Join-Path $installRoot $jar.file) 268435456;Ar-Assert ($record.sha256 -ceq $jar.sha256) 'AP_PUBLIC_ANALYZER_RUNTIME_BYTES';Ap-Collect $Records $record;$record.path})
        $compiler=$typed.variants[$variant]
        Ar-Assert ((Ap-True $compiler.warningsAsErrors) -and $compiler.jvmTarget -ceq '17' -and ((@($compiler.freeCompilerArgs|Sort-Object)-join '|') -ceq '-Xexplicit-api=strict|-Xjsr305=strict') -and $analysis.compilerLibraries.Count -eq $compiler.libraries.Count) 'AP_PUBLIC_PRIMARY_COMPILER_CONTRACT'
        for($libraryIndex=0;$libraryIndex -lt $compiler.libraries.Count;$libraryIndex++){Ar-Assert (Ar-SamePath $analysis.compilerLibraries[$libraryIndex].path $compiler.libraries[$libraryIndex]) 'AP_PUBLIC_UNFILTERED_COMPILER_LIBRARIES'}
        $analysisRoot=Split-Path -Parent $receipt.path;$report="$analysisRoot/$variant.xml"
        $arguments=@('-Xmx512m','-XX:ActiveProcessorCount=1','-cp',($runtime -join [IO.Path]::PathSeparator),'dev.detekt.cli.Main','--input',($typed.sources -join [IO.Path]::PathSeparator),'--config',"$producerRoot/.tools/detekt-source-v2/config/harness.yml",'--base-path',$Inputs.qualificationRoot,'--analysis-mode','full','--language-version','2.4','--api-version','2.4','--jvm-target','17','--classpath',($compiler.libraries -join [IO.Path]::PathSeparator),'--jdk-home',$Inputs.jdk.home,'--fail-on-severity','Info','--report',('checkstyle:'+$report),'--','-Xexplicit-api=strict')
        Ap-ArgumentFile $analysis.argumentTransport $arguments $Records
        Ar-Assert (Ar-SamePath $analysis.argumentTransport.path "$analysisRoot/$variant.args") 'AP_PRIMARY_ARGUMENT_FILE_LOCATION'
        $analysisNative=Ap-CommonNative $analysis.nativeProcess $Inputs.jdk.java @(("@$analysisRoot/$variant.args")) $Records
        Ar-Assert (!($analysisNative.stdout+$analysisNative.stderr).Contains('compiler errors found during analysis',[StringComparison]::Ordinal) -and ((Ar-CanonicalData $analysis.sourceInputs) -ceq (Ar-CanonicalData $typed.exactSourceOriginMap))) 'AP_PUBLIC_PRIMARY_COMPLETE_RESOLUTION'
        $reportRecord=Ar-Record $report;Ap-Collect $Records $reportRecord;Ap-Xml $report 'checkstyle' 'error'
    }
    Ar-Assert ($variants.Count -eq 2) 'AP_PUBLIC_BOTH_PRIMARY_VARIANTS'
}
function Aa-PublicPrerequisites($Cell,$InputRecord,$Reader,[string]$CommonFiveControls,[string]$CommonFivePin,[string]$ProjectRoot){
    $records=[Collections.Generic.List[object]]::new();$inputs=Ar-Json $InputRecord.path
    $module=Join-Path ([IO.Path]::GetFullPath($ProjectRoot)) 'development/android-append-verification'
    Ar-Assert ((Ar-SamePath $Reader.path (Join-Path $module 'art-tools/Read-AppendCell.ps1')) -and $inputs.schema -ceq 'append-android-consumer-inputs-v1') 'AP_PUBLIC_READER_SOURCE_FAMILY'
    $context=Ar-Json $Cell.preparedContext.path
    Ar-Assert ($context.schema -ceq 'append-art-tool-context-v1' -and $context.primary.sha256 -ceq (Ar-Json $Cell.packaging.path).primaryReceipt.sha256 -and (Ar-SamePath $Cell.preparedContext.path (Join-Path $inputs.buildRoot 'art-context.json'))) 'AP_PUBLIC_CONTEXT_SCHEMA'
    Ap-Collect $records $context.primary
    $fiveRecord=Ar-Record $CommonFiveControls;Ar-Assert ($fiveRecord.sha256 -ceq $CommonFivePin) 'AP_PUBLIC_COMMON_FIVE_PIN';Ap-Collect $records $fiveRecord
    $five=Ar-Json $fiveRecord.path
    Ar-Assert ($five.schema -ceq 'append-shared-five-context-controls-v1' -and (Ap-True $five.allPassed) -and $five.contextCount -eq 5 -and $five.contexts.Count -eq 5 -and $five.controlCount -eq 120 -and $five.subprobeCount -eq 175 -and $five.newNativeProcesses -eq 0 -and $five.coverageCredit -eq 0 -and $five.newProductCryptoOperations -eq 0 -and $five.releaseQualified -is [bool] -and !$five.releaseQualified) 'AP_PUBLIC_COMMON_FIVE_SCOPE'
    Ap-Counts $five @{contextCount=5;controlCount=120;subprobeCount=175;newNativeProcesses=0;coverageCredit=0;newProductCryptoOperations=0} 'AP_PUBLIC_COMMON_FIVE_INTEGER_COUNTS'
    Ap-Collect $records $five.stage;Ap-Collect $records $five.fourCellReadback;$stage=Ar-Json $five.stage.path;$four=Ar-Json $five.fourCellReadback.path
    Ar-Assert ($stage.schema -ceq 'append-art-stage-result-v1' -and (Ap-True $stage.completed) -and $stage.cells.Count -eq 4 -and $stage.nativeParents.Count -eq 4 -and $stage.closures.Count -eq 2 -and $stage.closureParents.Count -eq 2 -and $four.schema -ceq 'append-android-four-cells-v1' -and (Ap-True $four.passed) -and $four.cells.Count -eq 4 -and $four.closures.Count -eq 2) 'AP_PUBLIC_COMMON_ACTUAL_STAGE'
    Ap-Collect $records $stage.configuration
    . (Join-Path $module 'art-orchestration/AppendArt-Common.ps1')
    $config=Read-AppendArtConfig $stage.configuration.path $stage.configuration.sha256
    Ar-Assert ($config.context.sha256 -ceq $Cell.preparedContext.sha256 -and $config.prepared.sha256 -ceq $InputRecord.sha256) 'AP_PUBLIC_COMMON_CURRENT_CONTEXT'
    Ap-ProducerQuality $inputs $InputRecord $Cell $config $module $ProjectRoot $records
    . (Join-Path $module 'sdk-tools/Append-SdkFunctions.ps1')
    $sdk=Ar-Json $Cell.sdk.path;$attempt=Split-Path -Leaf (Split-Path -Parent $sdk.nativeResults.path)
    $null=Assert-AppendSdkNative (Split-Path -Parent $sdk.plan.path) $attempt $sdk.parentController.parent.records[0].path
    foreach($record in @($sdk.plan,$sdk.nativeResults,$sdk.terminal,$sdk.r8Mapping)+@($sdk.parentController.parent.records)){Ap-Collect $records $record}
    . (Join-Path $module 'common-controls/Envelope.ps1')
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$selected=0
    foreach($receipt in $five.contexts){
        Ap-Collect $records $receipt;$value=Ar-Json $receipt.path
        Ar-Assert ($value.schema -ceq 'append-shared-io-controls-v1' -and (Ap-True $value.allPassed) -and $value.cell -cin @('HOST','api30-debug','api30-r8','api37-debug','api37-r8') -and $seen.Add($value.cell) -and $value.controlCount -eq 24 -and $value.subprobeCount -eq 35 -and $value.negativeCount -eq 23 -and $value.nativeProcessesStarted -eq 0 -and $value.rows.Count -eq 24) 'AP_PUBLIC_COMMON_CONTEXT'
        Ap-Counts $value @{controlCount=24;subprobeCount=35;negativeCount=23;nativeProcessesStarted=0} 'AP_PUBLIC_COMMON_INTEGER_COUNTS'
        Ap-Collect $records $value.sourceEnvelope;$envelope=Ar-Json $value.sourceEnvelope.path
        $native=Ar-Json $value.source.nativeController.path
        $hostOptions=''
        if($value.cell -ceq 'HOST'){$startup=[regex]::Match($native.stderr,'\APicked up JAVA_TOOL_OPTIONS: (-Djdk[.]net[.]unixdomain[.]tmpdir=\S+)\r?\n\z');Ar-Assert $startup.Success 'AP_PUBLIC_HOST_EXACT_OPTIONS_ECHO';$hostOptions=$startup.Groups[1].Value}
        $cellPath=if($value.cell -ceq 'HOST'){''}else{Join-Path $value.source.directory 'result.json'}
        $built=CEnvelope $InputRecord.path $value.cell $cellPath $value.source.nativeController.path $hostOptions
        Ar-Assert ((CEqual $built.envelope $envelope)) 'AP_PUBLIC_COMMON_SOURCE_RECONSTRUCTION'
        foreach($bound in $envelope.sourceBindings){Ap-Collect $records $bound}
        $recipes=@(Get-AppendCommonRecipes)
        for($index=0;$index -lt $recipes.Count;$index++){
            $recipe=$recipes[$index];$row=$value.rows[$index]
            Ar-Assert ($row.id -ceq $recipe.id -and $row.category -ceq $recipe.category -and (Ap-True $row.passed) -and $row.subprobeCount -eq $recipe.probes.Count -and $row.probes.Count -eq $recipe.probes.Count) 'AP_PUBLIC_COMMON_EXACT_CATEGORY'
            for($probeIndex=0;$probeIndex -lt $recipe.probes.Count;$probeIndex++){
                $expected=$recipe.probes[$probeIndex];$actual=$row.probes[$probeIndex];Ap-Collect $records $actual.input;$stored=Ar-Json $actual.input.path
                Ar-Assert ($stored.schema -ceq 'append-shared-synthetic-control-input-v1' -and $stored.controlId -ceq $recipe.id -and $stored.category -ceq $recipe.category -and $stored.subprobe -ceq $expected.name -and $stored.syntheticMutation -is [bool] -and $stored.syntheticMutation -eq !$expected.accept -and $stored.nativeReportRewritten -is [bool] -and !$stored.nativeReportRewritten -and (CEqual $stored.envelope (CMutate $envelope $expected.name $built.portableFiles))) 'AP_PUBLIC_COMMON_EXACT_PROBE_INPUT'
                $reason=$null;try{$null=CAssert $stored.envelope $envelope $built.portableFiles}catch{$reason=$_.Exception.Message}
                Ar-Assert ($actual.name -ceq $expected.name -and (Ap-True $actual.passed) -and $actual.expectedAccepted -is [bool] -and $actual.expectedAccepted -eq $expected.accept -and $actual.actualAccepted -is [bool] -and $actual.actualAccepted -eq ($null -eq $reason) -and (($null -eq $reason) -eq $expected.accept) -and $actual.diagnostic -ceq $reason -and $actual.expectedDiagnostic -ceq $expected.reason -and $reason -ceq $expected.reason) 'AP_PUBLIC_COMMON_EXACT_PROBE_OUTCOME'
            }
        }
        if($value.cell -ceq $Cell.cell){Ar-Assert ($value.source.nativeController.sha256 -ceq $Cell.nativeController.sha256 -and (Ar-SamePath $value.source.directory (Split-Path -Parent $Cell.cellResult.path))) 'AP_PUBLIC_COMMON_SELECTED_CELL';$selected++}
    }
    Ar-Assert ($seen.Count -eq 5 -and $selected -eq 1) 'AP_PUBLIC_COMMON_COMPLETE_MEMBERSHIP'
    . (Join-Path $module 'art-tools/Append-ClosureFunctions.ps1')
    $artContext=Get-AppendArtContext $InputRecord.path
    foreach($closure in $four.closures){$replay=Read-AppendClosure $closure.result.path $closure.controller.path $artContext;Ar-Assert ((ASdkTrue $replay.passed) -and $replay.result.sha256 -ceq $closure.result.sha256 -and $replay.owner.sha256 -ceq $closure.owner.sha256) 'AP_PUBLIC_ACTUAL_CLOSURE_REPLAY';foreach($record in @($replay.result,$replay.controller,$replay.owner)+@($replay.nativeRecords)+@($replay.parentRecords)){Ap-Collect $records $record}}
    return @{commonFive=$fiveRecord;records=$records.ToArray();newNativeProcesses=0;publicProducerRevalidated=$true}
}
