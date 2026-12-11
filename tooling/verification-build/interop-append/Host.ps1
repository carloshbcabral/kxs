Set-StrictMode -Version Latest
function Ar-HostAdmission($Witness,[string]$CaptureRoot,$Inputs){
    $admission=Ar-Json $Witness.sourceAdmission.path
    Ar-Assert ($admission.schema -ceq 'private-append-host-behavior-assessment-v1' -and $admission.passed -is [bool] -and $admission.passed -and $admission.reader.sha256 -ceq $Witness.sourceReader.sha256 -and $admission.sourceReaderPackage.sha256 -ceq $Witness.sourceReaderPackage.sha256 -and $admission.native.sha256 -ceq $Witness.nativeResult.sha256 -and $admission.currentCompiler.sha256 -ceq $Witness.publicApiCompilerInputs.sha256 -and $admission.matrix.sha256 -ceq $Witness.suiteMatrix.sha256 -and $admission.observations.sha256 -ceq $Witness.suiteObservations.sha256 -and !$admission.sourceApprovalTransfer -and !$admission.androidAssessed -and !$admission.independentCryptoAssessed -and $admission.coverageCredit -eq 0) 'APPEND_READER_ACTUAL_HOST_ADMISSION'
    foreach($name in @('inputs','reader','helper','sourceReaderPackage','native','launch','command','argfile','currentCompiler','currentPrimary','coreQuality','matrix','observations')){$null=Ar-Bound $admission[$name]}
    $sourceInputs=Ar-Json $admission.inputs.path
    Ar-Assert ($sourceInputs.schema -ceq 'private-append-host-behavior-inputs-v1' -and $sourceInputs.sourceCount -eq 25 -and $sourceInputs.productSourceCount -eq 165 -and $sourceInputs.productClassCount -eq 343 -and $sourceInputs.friendFlags.Count -eq 0 -and $sourceInputs.runtimeJars.Count -eq 7 -and $sourceInputs.compileReceipt.sha256 -ceq $admission.currentCompiler.sha256 -and $sourceInputs.primaryReceipt.sha256 -ceq $admission.currentPrimary.sha256 -and $sourceInputs.matrix.sha256 -ceq $admission.matrix.sha256 -and $sourceInputs.sourceReaderPackage.sha256 -ceq $admission.sourceReaderPackage.sha256) 'APPEND_READER_HOST_INPUTS'
    foreach($row in @($sourceInputs.bindings)+@($sourceInputs.sources)+@($sourceInputs.compiledResources)+@($sourceInputs.runtimeJars)+@($sourceInputs.assetRecords)+@($sourceInputs.keyRecords)+@($sourceInputs.java,$sourceInputs.jdkRelease,$sourceInputs.productJar,$sourceInputs.helper,$sourceInputs.contract,$sourceInputs.publicDeclaration,$sourceInputs.syntheticManifest)){$null=Ar-Bound $row}
    $sourcePackage=Ar-Json $admission.sourceReaderPackage.path
    Ar-Assert ($sourcePackage.schema -ceq 'private-append-host-source-reader-package-v1') 'APPEND_READER_HOST_READER_PACKAGE'
    foreach($row in $sourcePackage.files){$null=Ar-Bound $row}
    foreach($row in @($admission.reader,$admission.helper)){Ar-Assert (@($sourcePackage.files|Where-Object {$_.sha256 -ceq $row.sha256 -and (Ar-SamePath $_.path $row.path)}).Count -eq 1) 'APPEND_READER_HOST_READER_CLOSURE'}
    Ar-Assert ($admission.helper.sha256 -ceq $sourceInputs.helper.sha256) 'APPEND_READER_HOST_HELPER'
    . (Join-Path $PSScriptRoot 'Host-Checks.ps1')
    $tools=Ar-Json $sourceInputs.toolsInputs.path;$compiler=Ar-Json $admission.currentCompiler.path;$primary=Ar-Json $admission.currentPrimary.path
    $null=Ar-Bound $sourceInputs.toolsInputs
    Ah-Quality $tools $compiler $primary $sourceInputs.toolsInputs.sha256 $admission.currentCompiler.sha256
    $output=Split-Path -Parent $admission.observations.path
    Ar-Assert ((Ar-SamePath $CaptureRoot (Join-Path $output 'portable')) -and (Ar-SamePath $admission.native.path (Join-Path $Witness.nativeController 'result.json'))) 'APPEND_READER_HOST_ORIGINAL_OUTPUT'
    $facts=Ah-Output $output $sourceInputs
    foreach($name in @('sharedPassed','creationCalls','verificationCalls','signatureCalls','constructorChecks','captureDocuments','captureSignatures','captureReferences')){Ar-Assert ($facts[$name] -eq $admission.facts[$name]) 'APPEND_READER_HOST_FACTS'}
    Ar-Assert ($facts.sharedPassed -eq 42 -and $facts.creationCalls -eq 34 -and $facts.verificationCalls -eq 51 -and $facts.signatureCalls -eq 85 -and $facts.captureDocuments -eq 17 -and $facts.captureSignatures -eq 34 -and $facts.captureReferences -eq 66 -and $admission.facts.files.Count -eq 72) 'APPEND_READER_HOST_TOTALS'
    foreach($row in $admission.facts.files){$null=Ar-Bound $row}
    $expected=@('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',((@($sourceInputs.classes,$sourceInputs.productJar.path)+@($sourceInputs.runtimeJars.path))-join [IO.Path]::PathSeparator),$sourceInputs.entrypoint,$sourceInputs.assetRoot,$output,$sourceInputs.keyRoot)
    $native=Ar-Native $Witness.nativeController $expected $sourceInputs.java $true
    Ar-Assert ($native.record.sha256 -ceq $admission.native.sha256 -and $native.value.warnings.Count -eq 0 -and $native.value.stdout -ceq "MULTISIGNATURE_HOST_SHARED42_PASS_K01_ANDROID_OPAQUE_NEX`n") 'APPEND_READER_HOST_NATIVE'
    $startup='Picked up JAVA_TOOL_OPTIONS: -Djdk.net.unixdomain.tmpdir='+$sourceInputs.socketDirectory
    Ar-Assert ($native.value.stderr -cin @(($startup+"`n"),($startup+"`r`n"))) 'APPEND_READER_HOST_STARTUP'
    $captureFiles=@($Inputs|ForEach-Object {$_.files.GetEnumerator()|ForEach-Object Value})
    Ar-Assert ($Witness.captures.Count -eq $captureFiles.Count -and $captureFiles.Count -eq 68) 'APPEND_READER_SOURCE_CAPTURE_COUNT'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($bound in $Witness.captures){$actual=Ar-Bound $bound;$matches=@($captureFiles|Where-Object {Ar-SamePath $_.path $actual.path});Ar-Assert ($seen.Add($actual.path) -and $matches.Count -eq 1 -and $matches[0].sha256 -ceq $actual.sha256 -and @($admission.facts.files|Where-Object {$_.sha256 -ceq $actual.sha256 -and (Ar-SamePath $_.path $actual.path)}).Count -eq 1) 'APPEND_READER_SOURCE_CAPTURE_BINDING'}
}
function Ar-CanonicalData($Value){
    if($null -eq $Value){return 'null'}
    if($Value -is [Collections.IDictionary]){[string[]]$keys=@($Value.Keys);[Array]::Sort($keys,[StringComparer]::Ordinal);return '{'+(@(foreach($key in $keys){($key|ConvertTo-Json -Compress)+':'+(Ar-CanonicalData $Value[$key])}) -join ',')+'}'}
    if($Value -is [string] -or $Value -is [bool]){return ($Value|ConvertTo-Json -Compress)}
    if($Value -is [Collections.IEnumerable]){return '['+(@(foreach($item in $Value){Ar-CanonicalData $item}) -join ',')+']'}
    Ar-Assert ($Value -is [ValueType]) 'APPEND_PROJECTION_DATA_TYPE';return $Value.ToString([Globalization.CultureInfo]::InvariantCulture)
}
function Ar-HostProjection($OldMatrix,$PublicMatrix){
    Ar-Assert ($OldMatrix.schema -ceq 'same-document-second-signature-shared-matrix-v1' -and $PublicMatrix.schema -ceq $OldMatrix.schema -and $OldMatrix.Keys.Count -eq $PublicMatrix.Keys.Count -and $OldMatrix.cases.Count -eq 42 -and $PublicMatrix.cases.Count -eq 42) 'APPEND_SHARED_MATRIX_SCOPE'
    foreach($key in $OldMatrix.Keys){Ar-Assert ($PublicMatrix.ContainsKey($key)) 'APPEND_SHARED_MATRIX_KEYS';if($key -cne 'goldens'){Ar-Assert ((Ar-CanonicalData $OldMatrix[$key]) -ceq (Ar-CanonicalData $PublicMatrix[$key])) ('APPEND_SHARED_MATRIX_VALUE_'+$key)}}
    return @{caseCount=42;accountingPreserved=$true;allNonGoldenFieldsPreserved=$true;goldenLocatorRequiresIndependentDataBinding=$true;nativeApprovalTransferred=$false}
}
function Ar-ActualHostSource([string]$Path,[string]$Pin,[string]$CaptureRoot,$CaptureInputs,[string]$PublicMatrix,[string]$PublicMatrixPin){
    $record=Ar-Record $Path;Ar-Assert ($record.sha256 -ceq $Pin) 'APPEND_ACTUAL_HOST_PIN';$admission=Ar-Json $Path
    $witness=@{sourceAdmission=$record;sourceReader=$admission.reader;sourceReaderPackage=$admission.sourceReaderPackage;nativeResult=$admission.native;publicApiCompilerInputs=$admission.currentCompiler;suiteMatrix=$admission.matrix;suiteObservations=$admission.observations;nativeController=(Split-Path -Parent $admission.native.path);captures=@($admission.facts.files|Where-Object {$_.path.Replace([char]92,[char]47).Contains('/observations/portable/',[StringComparison]::Ordinal)})}
    foreach($row in @($witness.sourceReader,$witness.sourceReaderPackage,$witness.nativeResult,$witness.publicApiCompilerInputs,$witness.suiteMatrix,$witness.suiteObservations)){$null=Ar-Bound $row}
    Ar-HostAdmission $witness $CaptureRoot $CaptureInputs
    $publicRecord=Ar-Record $PublicMatrix;Ar-Assert ($publicRecord.sha256 -ceq $PublicMatrixPin) 'APPEND_PUBLIC_SHARED_MATRIX_PIN'
    $projection=Ar-HostProjection (Ar-Json $admission.matrix.path) (Ar-Json $PublicMatrix)
    return @{kind='ACTUAL_STANDALONE_HOST';assessment=$record;captures=$witness.captures;publicMatrix=$publicRecord;projection=$projection;originalNative=$witness.nativeResult;readOnlyActualSourceRevalidated=$true;newNativeProcesses=0;currentProductReleaseQualified=$false}
}
