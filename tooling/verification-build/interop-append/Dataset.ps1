Set-StrictMode -Version Latest
function Ar-Dataset([string]$Path,[string]$Pin){
    $record=Ar-Record $Path;Ar-Assert ($record.sha256 -ceq $Pin) 'APPEND_DATASET_PIN';$value=Ar-Json $Path
    Ar-Members $value @('schema','status','projectRoot','mode','runtime','readerPackage','hostAssessment','captureRoot','publicDeclaration','goldenRoot','goldenManifest','sharedMatrix','matrix','preparationBindings') 'APPEND_DATASET_FIELDS'
    Ar-Assert ($value.schema -ceq 'kxs-independent-append-dataset-v1' -and $value.status -ceq 'PREPARED_NOT_EXECUTED' -and $value.mode -ceq 'PORTABLE17') 'APPEND_DATASET_SCOPE'
    foreach($row in @($value.runtime,$value.readerPackage,$value.hostAssessment,$value.publicDeclaration,$value.goldenManifest,$value.sharedMatrix,$value.matrix)+@($value.preparationBindings)){$null=Ar-Bound $row 268435456 $true}
    $package=Ar-PublicPackage
    Ar-Assert ($package.sha256 -ceq $value.readerPackage.sha256 -and (Ar-SamePath $package.path $value.readerPackage.path)) 'APPEND_DATASET_CURRENT_READER'
    $runtime=Ar-PublicRuntime $value.projectRoot $value.runtime.path $value.runtime.sha256
    $matrixRecord=Ar-Record (Join-Path $PSScriptRoot 'matrix.json');Ar-Assert ($matrixRecord.sha256 -ceq $value.matrix.sha256) 'APPEND_DATASET_CURRENT_MATRIX';$matrix=Ar-Json $matrixRecord.path
    $public=Ar-PublicDeclaration $value.publicDeclaration.path $value.publicDeclaration.sha256
    $goldens=Ar-Goldens $value.goldenRoot $value.goldenManifest.path $value.goldenManifest.sha256
    $inputs=@(Ar-CaptureInputs $value.captureRoot @($matrix.captures|Where-Object mode -CEQ $value.mode) $goldens $public)
    $source=Ar-ActualHostSource $value.hostAssessment.path $value.hostAssessment.sha256 $value.captureRoot $inputs $value.sharedMatrix.path $value.sharedMatrix.sha256
    return @{record=$record;value=$value;runtime=$runtime;matrix=$matrix;public=$public;goldens=$goldens;captureInputs=$inputs;source=$source;readerPackage=$package}
}
function Ar-OracleArguments($Dataset,[string]$ObservationDirectory){
    $value=$Dataset.value;$runtime=$Dataset.runtime
    return @('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',((@($runtime.value.classesDirectory)+@($runtime.value.dependencies.path)) -join [IO.Path]::PathSeparator),'kotlinxmlsigner.laboratory.ecdsainterop.AppendOracleMain',$value.captureRoot,[IO.Path]::GetFullPath($ObservationDirectory),$value.mode,$value.publicDeclaration.path,$value.publicDeclaration.sha256,$value.goldenRoot,$value.goldenManifest.path,$value.goldenManifest.sha256)
}
