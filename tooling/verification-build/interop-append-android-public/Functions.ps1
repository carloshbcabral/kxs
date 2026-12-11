Set-StrictMode -Version Latest
function Aa-Initialize([string]$CoreToolsRoot,[string]$OutputBase){
    $core=Ar-PublicPackage
    $own=Ar-Record (Join-Path $PSScriptRoot 'package-files.json');$package=Ar-Json $own.path
    Ar-Assert ($package.schema -ceq 'kxs-independent-public-append-android-adapter-package-v1' -and $package.coreReaderPackageSha256 -ceq $core.sha256 -and (Ar-SamePath $core.path (Join-Path $CoreToolsRoot 'package-files.json'))) 'AA_CORE_READER_PACKAGE'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($row in $package.files){Ar-Assert ($row.path -cmatch '^[A-Za-z-]+[.](ps1|md)$' -and $seen.Add($row.path)) 'AA_PACKAGE_OWNER';$null=Ar-Bound @{path=(Join-Path $PSScriptRoot $row.path);bytes=$row.bytes;sha256=$row.sha256}}
    $actual=@(Get-ChildItem -LiteralPath $PSScriptRoot -File|Where-Object Name -CNE 'package-files.json')
    Ar-Assert ($actual.Count -eq $seen.Count -and @($actual|Where-Object {!$seen.Contains($_.Name)}).Count -eq 0) 'AA_PACKAGE_MEMBERSHIP'
    return @{core=$core;adapter=$own;coreRoot=[IO.Path]::GetFullPath($CoreToolsRoot)}
}
function Aa-BindCell([string]$Path,[string]$Pin,[string]$CellReader,[string]$CellReaderPin,[string]$PreparedInputs,[string]$PreparedInputsPin,[string]$CommonFiveControls,[string]$CommonFivePin,[string]$ProjectRoot){
    Ar-Assert (Test-Path -LiteralPath $Path -PathType Leaf) 'AA_CELL_ASSESSMENT_FILE_REQUIRED'
    $record=Ar-Record $Path;Ar-Assert ($record.sha256 -ceq $Pin) 'AA_CELL_ASSESSMENT_PIN';$cell=Ar-Json $Path
    $names=@('schema','passed','cell','cellResult','nativeController','sourceBindings','preparedContext','preparation','packaging','sdk','owner','apk','reports','observations','portableArchive','opaqueArchive','generatedFiles','captureRoot','rows','creationCalls','verificationCalls','publicCalls','portableDocuments','opaqueDocuments','signatures','references','portableFiles','opaqueFiles','transportNegatives','nativeParentPid','nativeParentStartTicksUtc','independentCrypto','trust','releaseQualified')
    Ar-Members $cell $names 'AA_CELL_ASSESSMENT_FIELDS'
    Ar-Assert ($cell.schema -ceq 'append-android-cell-v1' -and $cell.passed -is [bool] -and $cell.passed -and $cell.cell -cin @('api30-debug','api30-r8','api37-debug','api37-r8') -and $cell.releaseQualified -is [bool] -and !$cell.releaseQualified -and $cell.independentCrypto -ceq 'PENDING' -and $cell.trust -ceq 'NOT_ASSESSED') 'AA_CELL_ASSESSMENT_SCOPE'
    foreach($pair in @(@('rows',43),@('creationCalls',35),@('verificationCalls',53),@('publicCalls',88),@('portableDocuments',17),@('opaqueDocuments',1),@('signatures',36),@('references',70),@('portableFiles',68),@('opaqueFiles',4),@('transportNegatives',14))){Ar-Assert (($cell[$pair[0]] -is [int] -or $cell[$pair[0]] -is [long]) -and $cell[$pair[0]] -eq $pair[1]) 'AA_CELL_EXACT_COUNTS'}
    foreach($row in @($cell.cellResult,$cell.nativeController,$cell.preparedContext,$cell.preparation,$cell.packaging,$cell.sdk,$cell.owner,$cell.apk,$cell.reports,$cell.observations,$cell.portableArchive,$cell.opaqueArchive)+@($cell.sourceBindings)+@($cell.generatedFiles)){$null=Ar-Bound $row 268435456 $true}
    $reader=Ar-Record $CellReader;$inputs=Ar-Record $PreparedInputs
    Ar-Assert ($reader.sha256 -ceq $CellReaderPin -and $inputs.sha256 -ceq $PreparedInputsPin -and [IO.Path]::GetFileName($reader.path) -ceq 'Read-AppendCell.ps1') 'AA_CELL_READER_AND_INPUT_PINS'
    $context=Ar-Json $cell.preparedContext.path
    foreach($row in @($context.sources)+@($context.inputs,$context.preparation,$context.packaging,$context.sdk,$context.primary)){$null=Ar-Bound $row 268435456 $true}
    Ar-Assert ($context.inputs.sha256 -ceq $inputs.sha256 -and (Ar-SamePath $context.inputs.path $inputs.path) -and @($context.sources|Where-Object {$_.sha256 -ceq $reader.sha256 -and (Ar-SamePath $_.path $reader.path)}).Count -eq 1 -and $context.preparation.sha256 -ceq $cell.preparation.sha256 -and $context.packaging.sha256 -ceq $cell.packaging.sha256 -and $context.sdk.sha256 -ceq $cell.sdk.sha256) 'AA_CELL_FROZEN_CONTEXT'
    . (Join-Path $PSScriptRoot 'Public-Prerequisites.ps1')
    $prerequisites=Aa-PublicPrerequisites $cell $inputs $reader $CommonFiveControls $CommonFivePin $ProjectRoot
    foreach($bound in $prerequisites.records){$null=Ar-Bound $bound 268435456 $true}
    $replayText=(& $reader.path -PreparedInputs $inputs.path -CellResult $cell.cellResult.path -NativeControllerReceipt $cell.nativeController.path|Out-String)
    $replay=$replayText|ConvertFrom-Json -AsHashtable -DateKind String
    Ar-Assert ((Ar-CanonicalData $cell) -ceq (Ar-CanonicalData $replay)) 'AA_CELL_ACTUAL_READER_REPLAY'
    $parent=Ar-Json $cell.nativeController.path
    Ar-Assert ($parent.passed -is [bool] -and $parent.passed -and $parent.exited -is [bool] -and $parent.exited -and $parent.timedOut -is [bool] -and !$parent.timedOut -and $parent.nativeExit -eq 0 -and $parent.warnings.Count -eq 0 -and $parent.pid -eq $cell.nativeParentPid -and $cell.nativeParentStartTicksUtc -gt 0) 'AA_CELL_ACTUAL_COMMON_PARENT'
    $rawCell=Ar-Json $cell.cellResult.path
    foreach($row in @($rawCell.report.result,$rawCell.transportControls.result)){$null=Ar-Bound $row}
    $transport=Ar-Json $rawCell.transportControls.result.path
    Ar-Assert ($transport.schema -ceq 'append-android-transport-controls-v1' -and $transport.passed -is [bool] -and $transport.passed -and $transport.count -eq 14 -and $transport.cases.Count -eq 14) 'AA_CELL_ACTUAL_TRANSPORT14'
    $nativeReport=Ar-Json $rawCell.report.result.path
    Ar-Assert ($nativeReport.schema -ceq 'append-android-native-report-v1' -and $nativeReport.passed -is [bool] -and $nativeReport.passed -and $nativeReport.nativeParentPid -eq $cell.nativeParentPid -and $nativeReport.nativeParentStartTicksUtc -eq $cell.nativeParentStartTicksUtc -and $nativeReport.generatedFiles.Count -eq 72) 'AA_CELL_NATIVE_REPORT'
    $report=Ar-Json $cell.reports.path;$origin=$report.opaqueKeyReport
    Ar-Assert ($origin.schema -ceq 'append-actual-android-keystore-origin-v1' -and $origin.completed -is [bool] -and $origin.completed -and $origin.allPassed -is [bool] -and $origin.allPassed -and $origin.keyGeneratorProvider -ceq 'AndroidKeyStore' -and $origin.keyStoreProvider -ceq 'AndroidKeyStore' -and $origin.algorithm -ceq 'RSA' -and $origin.bits -eq 2048 -and $origin.ownedAliasDeleted -is [bool] -and $origin.ownedAliasDeleted -and $origin.privateEncodingUnavailable -is [bool] -and $origin.privateEncodingUnavailable -and $origin.privateOriginProof -ceq 'ACTUAL_ANDROID_KEYSTORE_GENERATION_NOT_INFERRED_FROM_SPKI') 'AA_CELL_ACTUAL_KEY_ORIGIN'
    Ar-Assert ($cell.generatedFiles.Count -eq 72) 'AA_CELL_GENERATED_FILES'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($row in $cell.generatedFiles){Ar-Assert ($seen.Add([IO.Path]::GetFullPath($row.path))) 'AA_CELL_DUPLICATE_CAPTURE_FILE'}
    return @{record=$record;value=$cell;reader=$reader;preparedInputs=$inputs;keyOrigin=$origin;transport=$rawCell.transportControls.result;nativeReport=$rawCell.report.result;commonParent=$cell.nativeController;commonFiveControls=$prerequisites.commonFive;sourceReaderReplayed=$true;newNativeProcesses=0}
}
function Aa-CaptureSource($Source,[string]$Mode,$CaptureInputs){
    $kind=if($Mode -ceq 'PORTABLE17'){'portable'}elseif($Mode -ceq 'ANDROID_KEYSTORE1'){'opaque'}else{throw 'AA_MODE'}
    $root=Join-Path $Source.value.captureRoot $kind
    $expectedFiles=@($CaptureInputs|ForEach-Object {$_.files.GetEnumerator()|ForEach-Object Value})
    $declared=@($Source.value.generatedFiles|Where-Object {$_.path.Replace([char]92,[char]47).StartsWith(([IO.Path]::GetFullPath($root).Replace([char]92,[char]47)+'/'),[StringComparison]::OrdinalIgnoreCase)})
    Ar-Assert ($declared.Count -eq $expectedFiles.Count -and $declared.Count -eq $(if($kind -ceq 'portable'){68}else{4})) 'AA_SELECTED_CAPTURE_POPULATION'
    foreach($file in $expectedFiles){$match=@($declared|Where-Object {Ar-SamePath $_.path $file.path});Ar-Assert ($match.Count -eq 1 -and $match[0].sha256 -ceq $file.sha256 -and $match[0].bytes -eq $file.bytes) 'AA_SELECTED_CAPTURE_BYTES'}
    if($kind -ceq 'opaque'){Ar-Assert ($CaptureInputs.Count -eq 1 -and $CaptureInputs[0].files['new-public-key.x509'].sha256 -ceq $Source.keyOrigin.publicKeySha256) 'AA_OPAQUE_ORIGIN_BINDING'}
    return @{captureRoot=[IO.Path]::GetFullPath($root);mode=$Mode;files=$expectedFiles;actualCell=$Source.record;keyOriginAttested=($kind -ceq 'opaque');actualTransportControls=$Source.transport;actualCommonParent=$Source.commonParent;newNativeProcesses=0}
}
function Aa-Dataset([string]$Path,[string]$Pin,[string]$CoreToolsRoot){
    $record=Ar-Record $Path;Ar-Assert ($record.sha256 -ceq $Pin) 'AA_DATASET_PIN';$value=Ar-Json $Path
    Ar-Members $value @('schema','status','projectRoot','mode','runtime','coreReaderPackage','adapterPackage','cellAssessment','cellReader','preparedInputs','captureRoot','publicDeclaration','goldenRoot','goldenManifest','matrix','commonFiveControls','preparationBindings') 'AA_DATASET_FIELDS'
    Ar-Assert ($value.schema -ceq 'kxs-independent-public-append-android-dataset-v1' -and $value.status -ceq 'PREPARED_NOT_EXECUTED' -and $value.mode -cin @('PORTABLE17','ANDROID_KEYSTORE1')) 'AA_DATASET_SCOPE'
    foreach($row in @($value.runtime,$value.coreReaderPackage,$value.adapterPackage,$value.cellAssessment,$value.cellReader,$value.preparedInputs,$value.publicDeclaration,$value.goldenManifest,$value.matrix,$value.commonFiveControls)+@($value.preparationBindings)){$null=Ar-Bound $row 268435456 $true}
    $package=Aa-Initialize $CoreToolsRoot $script:AppendOutputBase
    Ar-Assert ($package.core.sha256 -ceq $value.coreReaderPackage.sha256 -and $package.adapter.sha256 -ceq $value.adapterPackage.sha256 -and (Ar-SamePath $package.core.path $value.coreReaderPackage.path) -and (Ar-SamePath $package.adapter.path $value.adapterPackage.path)) 'AA_DATASET_CURRENT_PACKAGES'
    $runtime=Ar-PublicRuntime $value.projectRoot $value.runtime.path $value.runtime.sha256
    $source=Aa-BindCell $value.cellAssessment.path $value.cellAssessment.sha256 $value.cellReader.path $value.cellReader.sha256 $value.preparedInputs.path $value.preparedInputs.sha256 $value.commonFiveControls.path $value.commonFiveControls.sha256 $value.projectRoot
    $actualMatrix=Ar-Record (Join-Path $CoreToolsRoot 'matrix.json');Ar-Assert ($actualMatrix.sha256 -ceq $value.matrix.sha256 -and (Ar-SamePath $actualMatrix.path $value.matrix.path)) 'AA_CURRENT_ORACLE_MATRIX'
    $matrix=Ar-Json $value.matrix.path;$public=Ar-PublicDeclaration $value.publicDeclaration.path $value.publicDeclaration.sha256;$goldens=Ar-Goldens $value.goldenRoot $value.goldenManifest.path $value.goldenManifest.sha256
    $inputs=@(Ar-CaptureInputs $value.captureRoot @($matrix.captures|Where-Object mode -CEQ $value.mode) $goldens $public)
    $producerInputs=Ar-Json $source.preparedInputs.path;$declared=@($producerInputs.assets|Where-Object asset -CEQ 'public-fixture-declaration.tsv');Ar-Assert ($declared.Count -eq 1 -and $declared[0].sha256 -ceq $public.record.sha256 -and $declared[0].bytes -eq $public.record.bytes) 'AA_ACTUAL_DECLARATION_ASSET'
    $selection=Aa-CaptureSource $source $value.mode $inputs
    Ar-Assert (Ar-SamePath $selection.captureRoot $value.captureRoot) 'AA_DATASET_CAPTURE_ROOT'
    return @{record=$record;value=$value;runtime=$runtime;source=$source;captureInputs=$inputs;selection=$selection;matrix=$matrix;public=$public;goldens=$goldens;packages=$package}
}
function Aa-Arguments($State,[string]$ObservationDirectory){
    $value=$State.value;$runtime=$State.runtime
    return @('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',((@($runtime.value.classesDirectory)+@($runtime.value.dependencies.path)) -join [IO.Path]::PathSeparator),'kotlinxmlsigner.laboratory.ecdsainterop.AppendOracleMain',$value.captureRoot,[IO.Path]::GetFullPath($ObservationDirectory),$value.mode,$value.publicDeclaration.path,$value.publicDeclaration.sha256,$value.goldenRoot,$value.goldenManifest.path,$value.goldenManifest.sha256)
}
function Aa-ProtectedOutput([string]$Output,$State){
    $null=Ar-ProtectedOutput $Output $State.value.projectRoot $State.runtime $State.value.captureRoot $State.value.goldenRoot $State.record.path
    $own=[IO.Path]::GetFullPath($PSScriptRoot).TrimEnd([IO.Path]::DirectorySeparatorChar)
    Ar-Assert (!(Ar-SamePath $Output $own) -and ![IO.Path]::GetFullPath($Output).StartsWith($own+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'AA_PROTECTED_ADAPTER_SOURCE'
}
