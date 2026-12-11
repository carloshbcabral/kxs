Set-StrictMode -Version Latest
function Apf-Initialize([string]$CoreToolsRoot){
    $core=Ar-PublicPackage;$own=Ar-Record (Join-Path $PSScriptRoot 'package-files.json');$package=Ar-Json $own.path
    Ar-Assert ($package.schema -ceq 'kxs-independent-public-append-full-adapter-package-v1' -and $package.coreReaderPackageSha256 -ceq $core.sha256 -and (Ar-SamePath $core.path (Join-Path $CoreToolsRoot 'package-files.json'))) 'AF_CORE_PACKAGE'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($row in $package.files){Ar-Assert ($row.path -cmatch '^[A-Za-z-]+[.](ps1|md)$' -and $seen.Add($row.path)) 'AF_PACKAGE_OWNER';$null=Ar-Bound @{path=(Join-Path $PSScriptRoot $row.path);bytes=$row.bytes;sha256=$row.sha256}}
    $actual=@(Get-ChildItem -LiteralPath $PSScriptRoot -File|Where-Object Name -CNE 'package-files.json')
    Ar-Assert ($actual.Count -eq $seen.Count -and @($actual|Where-Object {!$seen.Contains($_.Name)}).Count -eq 0) 'AF_PACKAGE_MEMBERSHIP'
    return @{core=$core;adapter=$own;coreRoot=[IO.Path]::GetFullPath($CoreToolsRoot)}
}
function Apf-Header($Assessment,$Inputs,[string]$InputPath,[string]$InputPin,[string]$CollectionRoot,[string]$AssessmentPath){
    foreach($name in @('completed','collectionPassed','parentOwnedProcessReceiptAvailable')){Ar-Assert ($Assessment[$name] -is [bool] -and $Assessment[$name]) 'AF_REAL_NORMAL_PARENT_REQUIRED'}
    foreach($name in @('originalControllerExitRewritten','parentReceiptOrTimestampsInvented')){Ar-Assert ($Assessment[$name] -is [bool] -and !$Assessment[$name]) 'AF_ORIGINAL_PARENT_REQUIRED'}
    Ar-Assert ($Assessment.inputs.sha256 -ceq $InputPin -and (Ar-SamePath $Assessment.inputs.path $InputPath)) 'AF_CURRENT_INPUT_BINDING'
    $coverageScope = & {
        . (Join-Path $PSScriptRoot '../Interop-CollectionAdmission.ps1')
        Get-InteropNormalCollectionScope $InputPath $InputPin
    }
    Ar-Assert ($Assessment.schema -ceq 'portable-verification-collection-owned-v1' -and $Assessment.status -ceq 'PARENT_ADMITTED' -and $Assessment.phase -ceq 'Full' -and $Assessment.originalControllerExit -eq 0 -and $Assessment.groupsPerEngine -eq $coverageScope.groups -and $Assessment.freshTraces -eq $coverageScope.processes -and $Assessment.freshModuleReceipts -eq $coverageScope.receipts -and $Assessment.processes.Count -eq $coverageScope.processes -and !$Assessment.ContainsKey('sourceArchive')) 'AF_CURRENT_FULL_SCOPE'
    $classes = @($Inputs.measuredClasses)
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($class in $classes) {
        Ar-Assert ($class.sha256 -cmatch '^[a-f0-9]{64}$' -and $names.Add($class.relativePath)) 'AF_DUPLICATE_OR_UNPINNED_ORIGIN'
    }
    $product = @($classes | Where-Object relativePath -CLike 'kotlinxmlsigner/*.class')
    $parser = @($classes | Where-Object relativePath -CMatch '^nl/adaptivity/xmlutil/core/KtXmlReader(?:\$.*)?\.class$')
    $expectedOrigins = $coverageScope.productClasses + 8
    Ar-Assert ($Assessment.originResourcesPerProcess -eq $expectedOrigins -and $classes.Count -eq $expectedOrigins -and
        $product.Count -eq $coverageScope.productClasses -and $parser.Count -eq 8) 'AF_CURRENT_ORIGIN_SCOPE'
    Ar-Assert ((Ar-SamePath (Join-Path $CollectionRoot 'assessment-owned.json') $AssessmentPath) -and (Ar-SamePath (Split-Path -Parent (Split-Path -Parent $CollectionRoot)) $Inputs.outputRoot)) 'AF_CURRENT_COLLECTION_ROOT'
}
function Apf-AppendContexts([string]$ProjectRoot,[string]$InputPath,[string]$AssessmentPath,[string]$CollectionRoot){
    & {
        param($Root,$InputFile,$AssessmentFile,$CollectionDirectory)
        $runnerInputs=Get-Content -LiteralPath $InputFile -Raw|ConvertFrom-Json -DateKind String
        $assessment=Get-Content -LiteralPath $AssessmentFile -Raw|ConvertFrom-Json -DateKind String
        $inputRecords=Ar-Json $InputFile
        $recipeRecord=Ar-Bound $inputRecords.runnerRecipe
        $recipe=Ar-Json $recipeRecord.path
        Ar-Assert ($recipe.schema -ceq 'verification-runner-recipe-v1') 'AF_ACTUAL_RUNNER_RECIPE'
        $processSources=@($recipe.files|Where-Object path -CEQ 'Process.ps1')
        Ar-Assert ($processSources.Count -eq 1) 'AF_ACTUAL_PROCESS_SOURCE'
        $processSource=Ar-Bound @{path=(Join-Path $Root 'tooling/verification-runner/Process.ps1');bytes=$processSources[0].bytes;sha256=$processSources[0].sha256}
        $java=Ar-Bound $inputRecords.java
        . (Join-Path $Root 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $Root -ReferenceAuditReport $runnerInputs.currentR70Report.path -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
        . (Join-Path $Root 'tooling/verification-runner/Checks.ps1')
        . (Join-Path $Root 'tooling/verification-runner/Primary.ps1')
        . (Join-Path $Root 'tooling/verification-build/Read-CollectionIdentity.ps1')
        $specs=@($verificationRegistry.groups|Where-Object group -CEQ 'append42')
        Require ($specs.Count -eq 1 -and $specs[0].callerRuntimeProfile -ceq 'multisignature') 'AF_APPEND_PROFILE'
        $spec=$specs[0];$fixture=Get-Content -LiteralPath $runnerInputs.pairedFixture.assessment.path -Raw|ConvertFrom-Json -DateKind String
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $contexts=@(foreach($engine in @('INTELLIJ','JACOCO')){
            $processRoot=Join-Path $CollectionDirectory ('processes/'+$engine+'/append42')
            $reportPath=Join-Path $CollectionDirectory ('reports/'+$engine+'/append42.json')
            $report=Get-Content -LiteralPath $reportPath -Raw|ConvertFrom-Json -DateKind String
            Validate-AppendReport $spec $report
            Require ($report.schema -ceq 'append-validated-wire-index-v1' -and $report.completed -is [bool] -and $report.completed -and $report.executableGroupPassed -is [bool] -and $report.executableGroupPassed -and $report.allPassed -is [bool] -and !$report.allPassed -and $report.sharedPassed -eq 42 -and $report.signatureCalls -eq 85 -and $report.captureDocuments -eq 17 -and $report.captureSignatures -eq 34 -and $report.captureReferences -eq 66 -and $report.files.Count -eq 72 -and $report.publicFixtureDeclaration.sha256 -ceq $fixture.publicFixtureDeclaration.sha256) 'AF_ACTUAL_APPEND_REPORT'
            Require (([IO.Path]::GetFullPath($report.wireDirectory)) -ieq ([IO.Path]::GetFullPath((Join-Path $processRoot 'observations')))) 'AF_ENGINE_CAPTURE_ROOT'
            $nativePath=Join-Path $processRoot 'java/result.json';$launchPath=Join-Path $processRoot 'java/launch.json';$argumentPath=Join-Path $processRoot 'java.args'
            $native=Get-Content -LiteralPath $nativePath -Raw|ConvertFrom-Json -DateKind String
            $launch=Get-Content -LiteralPath $launchPath -Raw|ConvertFrom-Json -DateKind String
            Ar-Members (Ar-Json $launchPath) @('pid','startedUtc','arguments','deadlineSeconds') 'AF_COLLECTOR_LAUNCH_FIELDS'
            Ar-Members (Ar-Json $nativePath) @('pid','nativeExit','timedOut','elapsedMilliseconds','warnings','arguments','exited','stdout','stderr') 'AF_COLLECTOR_NATIVE_FIELDS'
            $identity=Read-CollectionProcessIdentity $launch $native 0 $seen
            $rows=@($assessment.processes|Where-Object {$_.engine -ceq $engine -and $_.group -ceq 'append42'})
            Require ($rows.Count -eq 1 -and $rows[0].processIdentity -ceq $identity.key -and $rows[0].pid -eq $identity.pid -and $rows[0].processReceipt.sha256 -ceq (Hash $nativePath) -and $rows[0].launch.sha256 -ceq (Hash $launchPath) -and $report.process.sha256 -ceq (Hash $nativePath)) 'AF_ACTUAL_APPEND_PROCESS'
            $data=Join-Path $CollectionDirectory ('native/'+$engine+'/append42.'+$(if($engine -ceq 'INTELLIJ'){'ic'}else{'exec'}))
            $resource=Join-Path $CollectionDirectory ('resources/'+$engine+'/append42.tsv')
            $arguments=@('-Xmx256m','-XX:ActiveProcessorCount=1',('-javaagent:'+$runnerInputs.originAgent.path+'='+$runnerInputs.resourceManifest.path+'|'+$resource))
            if($engine -ceq 'INTELLIJ'){
                $options=Join-Path $processRoot 'intellij.options'
                $expressions=@($runnerInputs.measuredClasses|ForEach-Object {'^'+[regex]::Escape($_.relativePath.Substring(0,$_.relativePath.Length-6).Replace('/','.'))+'$'})
                Require ([IO.File]::ReadAllText($options) -ceq (((@($data,'false','false','false','false')+$expressions)-join "`n")+"`n")) 'AF_ACTUAL_INTELLIJ_OPTIONS'
                $arguments+='-javaagent:'+$runnerInputs.agents.INTELLIJ.path+'='+$options
            }else{
                $includes=@($runnerInputs.measuredClasses|ForEach-Object {$_.relativePath.Substring(0,$_.relativePath.Length-6).Replace('/','.')})-join ':'
                $arguments+='-javaagent:'+$runnerInputs.agents.JACOCO.path+'=destfile='+$data+',append=false,dumponexit=true,includes='+$includes
            }
            $cp=@(Get-CallerRuntimePools 'multisignature'|ForEach-Object path)+@($runnerInputs.productJar.path)+@($runnerInputs.runtimeJars.path)
            $arguments+=@('-cp',($cp-join [IO.Path]::PathSeparator),'kotlinxmlsigner.privatefixtures.multisignature.AppendHostProbe',(Join-Path $Root 'verification/test-inputs/multisignature'),(Join-Path $processRoot 'observations'),$runnerInputs.pairedFixture.root)
            $actual=@(Ar-Args $argumentPath)
            Require ($actual.Count -eq $arguments.Count -and $launch.arguments.Count -eq 1 -and $launch.arguments[0] -ceq ('@'+$argumentPath) -and $launch.deadlineSeconds -eq $runnerInputs.deadlineSeconds) 'AF_ACTUAL_APPEND_COMMAND'
            for($index=0;$index -lt $arguments.Count;$index++){Require ($actual[$index] -ceq $arguments[$index]) 'AF_ACTUAL_APPEND_COMMAND'}
            Require ([IO.File]::ReadAllText((Join-Path $processRoot 'java/stdout.log')) -ceq $native.stdout -and [IO.File]::ReadAllText((Join-Path $processRoot 'java/stderr.log')) -ceq $native.stderr) 'AF_ACTUAL_APPEND_LOGS'
            @{effectiveExecutableInput=$java;collectorProcessSource=$processSource;collectorRecipe=$recipeRecord;executableIdentityScope='INPUTS_AND_PINNED_PROCESS_SOURCE_NO_OS_EXECUTABLE_CAPTURE';engine=$engine;captureRoot=(Join-Path $report.wireDirectory 'portable');report=@{path=$reportPath;bytes=(Get-Item -LiteralPath $reportPath).Length;sha256=(Hash $reportPath)};native=@{path=$nativePath;bytes=(Get-Item -LiteralPath $nativePath).Length;sha256=(Hash $nativePath)};launch=@{path=$launchPath;bytes=(Get-Item -LiteralPath $launchPath).Length;sha256=(Hash $launchPath)};argumentFile=@{path=$argumentPath;bytes=(Get-Item -LiteralPath $argumentPath).Length;sha256=(Hash $argumentPath)};identity=$identity.key;files=@($report.files|ForEach-Object {@{path=$_.path;bytes=$_.bytes;sha256=$_.sha256}});fixtureManifest=@{path=$fixture.manifest.path;bytes=$fixture.manifest.bytes;sha256=$fixture.manifest.sha256};publicDeclaration=@{path=$fixture.publicFixtureDeclaration.path;bytes=$fixture.publicFixtureDeclaration.bytes;sha256=$fixture.publicFixtureDeclaration.sha256}}
        })
        $values=@(foreach($context in $contexts){Get-Content -LiteralPath $context.report.path -Raw|ConvertFrom-Json -DateKind String})
        $parity=Compare-AppendCaptureValues $values[0] $values[1]
        Require ((ConvertTo-AppendStableJson $parity) -ceq (ConvertTo-AppendStableJson $assessment.appendParity)) 'AF_PARENT_ADMITTED_APPEND_PARITY'
        @{contexts=$contexts;parity=$parity;registry=@{path=$runnerInputs.registry.path;bytes=$runnerInputs.registry.bytes;sha256=$runnerInputs.registry.sha256}}
    } $ProjectRoot $InputPath $AssessmentPath $CollectionRoot
}
function Apf-ReadSource([string]$Path,[string]$Pin){
    $record=Ar-Record $Path;Ar-Assert ($record.sha256 -ceq $Pin) 'AF_SOURCE_PIN';$value=Ar-Json $Path
    Ar-Assert ($value.schema -ceq 'kxs-independent-public-append-full-source-v1' -and $value.passed -is [bool] -and $value.passed -and $value.status -ceq 'ACTUAL_NORMAL_PARENT_AND_APPEND_REPORTS_REVALIDATED' -and $value.fullParentValidations -eq 1 -and $value.newNativeProcesses -eq 0 -and $value.contexts.Count -eq 2) 'AF_SOURCE_SCOPE'
    foreach($row in @($value.collection,$value.runnerInputs,$value.collectionReader,$value.sourceFunction,$value.registry)+@($value.bindings)){$null=Ar-Bound $row 268435456 $true}
    $inputs=Ar-Json $value.runnerInputs.path;$assessment=Ar-Json $value.collection.path
    Apf-Header $assessment $inputs $value.runnerInputs.path $value.runnerInputs.sha256 $value.collectionRoot $value.collection.path
    $current=Apf-AppendContexts $inputs.repositoryRoot $value.runnerInputs.path $value.collection.path $value.collectionRoot
    Ar-Assert ((Ar-CanonicalData $current.contexts) -ceq (Ar-CanonicalData $value.contexts) -and (Ar-CanonicalData $current.parity) -ceq (Ar-CanonicalData $value.parity)) 'AF_CURRENT_APPEND_SOURCE_CHANGED'
    return @{record=$record;value=$value;inputs=$inputs;contexts=$current.contexts;newNativeProcesses=0}
}
function Apf-Dataset([string]$Path,[string]$Pin,[string]$CoreToolsRoot){
    $record=Ar-Record $Path;Ar-Assert ($record.sha256 -ceq $Pin) 'AF_DATASET_PIN';$value=Ar-Json $Path
    Ar-Members $value @('schema','status','projectRoot','engine','mode','runtime','coreReaderPackage','adapterPackage','sourceProof','captureRoot','publicDeclaration','goldenRoot','goldenManifest','matrix','preparationBindings') 'AF_DATASET_FIELDS'
    Ar-Assert ($value.schema -ceq 'kxs-independent-public-append-full-dataset-v1' -and $value.status -ceq 'PREPARED_NOT_EXECUTED' -and $value.engine -cin @('INTELLIJ','JACOCO') -and $value.mode -ceq 'PORTABLE17') 'AF_DATASET_SCOPE'
    foreach($row in @($value.runtime,$value.coreReaderPackage,$value.adapterPackage,$value.sourceProof,$value.publicDeclaration,$value.goldenManifest,$value.matrix)+@($value.preparationBindings)){$null=Ar-Bound $row 268435456 $true}
    $packages=Apf-Initialize $CoreToolsRoot
    Ar-Assert ($packages.core.sha256 -ceq $value.coreReaderPackage.sha256 -and $packages.adapter.sha256 -ceq $value.adapterPackage.sha256 -and (Ar-SamePath $packages.core.path $value.coreReaderPackage.path) -and (Ar-SamePath $packages.adapter.path $value.adapterPackage.path)) 'AF_DATASET_CURRENT_PACKAGES'
    $runtime=Ar-PublicRuntime $value.projectRoot $value.runtime.path $value.runtime.sha256
    $source=Apf-ReadSource $value.sourceProof.path $value.sourceProof.sha256
    $context=@($source.contexts|Where-Object engine -CEQ $value.engine);Ar-Assert ($context.Count -eq 1 -and (Ar-SamePath $context[0].captureRoot $value.captureRoot) -and $context[0].publicDeclaration.sha256 -ceq $value.publicDeclaration.sha256) 'AF_SELECTED_CURRENT_ENGINE'
    $currentMatrix=Ar-Record (Join-Path $CoreToolsRoot 'matrix.json');Ar-Assert ($currentMatrix.sha256 -ceq $value.matrix.sha256 -and (Ar-SamePath $currentMatrix.path $value.matrix.path)) 'AF_CURRENT_ORACLE_MATRIX'
    $matrix=Ar-Json $value.matrix.path;$public=Ar-PublicDeclaration $value.publicDeclaration.path $value.publicDeclaration.sha256;$goldens=Ar-Goldens $value.goldenRoot $value.goldenManifest.path $value.goldenManifest.sha256
    $inputs=@(Ar-CaptureInputs $value.captureRoot @($matrix.captures|Where-Object mode -CEQ 'PORTABLE17') $goldens $public)
    foreach($inputItem in $inputs){foreach($file in $inputItem.files.Values){$matches=@($context[0].files|Where-Object {Ar-SamePath $_.path $file.path});Ar-Assert ($matches.Count -eq 1 -and $matches[0].sha256 -ceq $file.sha256 -and $matches[0].bytes -eq $file.bytes) 'AF_PARENT_ADMITTED_CAPTURE_BYTES'}}
    return @{record=$record;value=$value;runtime=$runtime;source=$source;context=$context[0];captureInputs=$inputs;matrix=$matrix;public=$public;goldens=$goldens;packages=$packages}
}
function Apf-Arguments($State,[string]$ObservationDirectory){
    $value=$State.value;$runtime=$State.runtime
    return @('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',((@($runtime.value.classesDirectory)+@($runtime.value.dependencies.path)) -join [IO.Path]::PathSeparator),'kotlinxmlsigner.laboratory.ecdsainterop.AppendOracleMain',$value.captureRoot,[IO.Path]::GetFullPath($ObservationDirectory),$value.mode,$value.publicDeclaration.path,$value.publicDeclaration.sha256,$value.goldenRoot,$value.goldenManifest.path,$value.goldenManifest.sha256)
}
function Apf-ProtectedOutput([string]$Output,$State){
    $null=Ar-ProtectedOutput $Output $State.value.projectRoot $State.runtime $State.value.captureRoot $State.value.goldenRoot $State.record.path
    foreach($path in @($PSScriptRoot,$State.source.value.collectionRoot)){$full=[IO.Path]::GetFullPath($path).TrimEnd([IO.Path]::DirectorySeparatorChar);Ar-Assert (!(Ar-SamePath $Output $full) -and ![IO.Path]::GetFullPath($Output).StartsWith($full+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'AF_PROTECTED_SOURCE_OR_COLLECTION_TREE'}
}
