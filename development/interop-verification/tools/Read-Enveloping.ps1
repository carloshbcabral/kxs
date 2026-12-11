#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$CaptureRoot,
    [Parameter(Mandatory)][string]$ObservationDirectory,
    [Parameter(Mandatory)][string]$ControllerDirectory,
    [Parameter(Mandatory)][string]$CompilerInputs,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCompilerInputsSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedNativeResultSha256,
    [Parameter(Mandatory)][string]$SocketDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/Read-EnvelopingChecks.ps1"
$policyPath = [IO.Path]::GetFullPath('../../tooling/detekt-source/Warning-Policy.ps1', $InteropRoot)
. $policyPath
$bound = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
function Bind-Enveloping([string]$Path, [long]$Maximum = 16777216, [bool]$AllowEmpty = $false) {
    $full = [IO.Path]::GetFullPath($Path)
    Require ([IO.Path]::IsPathFullyQualified($Path)) 'Absolute local input paths are required.'
    $file = Get-Item -LiteralPath $full
    Require ($file -is [IO.FileInfo] -and ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and $file.Length -le $Maximum -and ($AllowEmpty -or $file.Length -gt 0)) 'A bounded regular input file is required.'
    $record = Record $full
    if (!$bound.ContainsKey($full)) { $bound.Add($full, $record) }
    return $record
}
function Same-EnvelopingPath([string]$Left, [string]$Right) {
    return [string]::Equals([IO.Path]::GetFullPath($Left), [IO.Path]::GetFullPath($Right), [StringComparison]::OrdinalIgnoreCase)
}
function Read-EnvelopingJson([string]$Path) {
    $null = Bind-Enveloping $Path
    return Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -DateKind String
}
$packageRecord = Assert-Package
$null = Bind-Enveloping $packageRecord.path
foreach ($path in @($PSCommandPath, "$PSScriptRoot/Read-EnvelopingChecks.ps1", "$PSScriptRoot/Common.ps1", $policyPath, "$InteropRoot/source-provenance.json", "$InteropRoot/dependencies.json", "$InteropRoot/build.gradle.kts")) { $null = Bind-Enveloping $path }
$compilerRecord = Bind-Enveloping $CompilerInputs
Require ($compilerRecord.sha256 -ceq $ExpectedCompilerInputsSha256) 'The explicit compiler export pin differs.'
$typed = Read-EnvelopingJson $compilerRecord.path
Require ($typed.schema -ceq 'kxs-independent-interop-compiler-inputs-v1' -and $typed.sources.Count -eq 17 -and $typed.resources.Count -eq 57 -and $typed.dependencies.Count -eq 2 -and $typed.warningsAsErrors -is [bool] -and $typed.warningsAsErrors -and $typed.explicitApiStrict -is [bool] -and $typed.explicitApiStrict -and $typed.friendFlags.Count -eq 0 -and $typed.productDependency -is [bool] -and !$typed.productDependency -and $typed.jvmTarget -ceq '17' -and $typed.languageVersion -ceq '2.4' -and $typed.apiVersion -ceq '2.4') 'The actual seventeen-source/57-resource/two-dependency compiler export differs.'
Require (Same-EnvelopingPath $typed.classesDirectory "$InteropRoot/build/classes/kotlin/main") 'Oracle classes are outside the actual local module output.'
$provenance = Read-EnvelopingJson "$InteropRoot/source-provenance.json"
$sourceSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($source in $typed.sources) {
    Require ($source.relativePath -cmatch '^src/main/kotlin/kotlinxmlsigner/laboratory/ecdsainterop/[A-Za-z]+\.kt$' -and $sourceSet.Add($source.relativePath) -and (Same-EnvelopingPath $source.path (Join-Path $InteropRoot $source.relativePath))) 'An oracle source is duplicated or outside its declared root.'
    $actual = Bind-Enveloping $source.path
    $declared = @($provenance.sources | Where-Object path -CEQ $source.relativePath)
    Require ($declared.Count -eq 1 -and $actual.sha256 -ceq $source.sha256 -and $actual.bytes -eq $source.bytes -and $declared[0].originalSourceSha256 -ceq $source.sha256) 'An oracle source differs from actual compile/provenance bytes.'
}
$expectedClasses = @('CreationAlgorithms','CreationColumn','CreationFiles','CreationInput','CreationIntegrity','CreationModelKt','CreationObservation','CreationReceipts','CreationReceiptsKt','CreationScenario','CreationVerificationKt','CreationVerificationKt$WhenMappings','InteropXmlKt','NativeObservation','RejectingXmlErrors','EnvelopingOracleMain','EnvelopingVerificationKt','EnvelopingVerificationKt$WhenMappings','EnvelopingNativeObservation','EnvelopingScenario','DetachedOracleMain','DetachedOracleMode','DetachedKeyRecipe','DetachedPayloadRecipe','DetachedRecipe','DetachedCaptureFiles','DetachedCaptureHashes','DetachedCapture','DetachedOracleWork','DetachedVerificationKt','DetachedVerificationKt$WhenMappings','ClosedDetachedResolver','DetachedScenario','DetachedNativeOperation','DetachedNativeCheck','DetachedResolverReceipt','DetachedNativeObservation','MultiClosedResolver','MultiOracleCapture','MultiOracleInputsKt','MultiOracleVerificationKt','MultiReferenceOracleMain','MultiReferenceOracleMainKt','AppendOracleCapture','AppendOracleFacts','AppendOracleGolden','AppendOracleInputsKt','AppendOracleMain','AppendOracleMainKt','AppendOracleModelKt','AppendOracleRecipe','AppendOracleResolver','AppendOracleResolverKt','AppendOracleShapeKt','AppendOracleSigner','AppendOracleVerificationKt')
$expectedResources = @($expectedClasses | ForEach-Object { 'kotlinxmlsigner/laboratory/ecdsainterop/' + $_ + '.class' }) + @('META-INF/ecdsa_independent_creation.kotlin_module')
$resourceSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($resource in $typed.resources) {
    Require ($resource.relativePath -cin $expectedResources -and $resourceSet.Add($resource.relativePath) -and (Same-EnvelopingPath $resource.path (Join-Path $typed.classesDirectory $resource.relativePath))) 'An undeclared or duplicate compiled resource appeared.'
    $actual = Bind-Enveloping $resource.path
    Require ($actual.sha256 -ceq $resource.sha256 -and $actual.bytes -eq $resource.bytes) 'An actual compiled oracle resource changed.'
}
$actualResources = @(Get-ChildItem -LiteralPath $typed.classesDirectory -Recurse -File | ForEach-Object { [IO.Path]::GetRelativePath($typed.classesDirectory, $_.FullName).Replace('\','/') })
Require ($resourceSet.SetEquals([string[]]$expectedResources) -and $actualResources.Count -eq 57 -and $resourceSet.SetEquals([string[]]$actualResources)) 'The complete actual compiled closure differs.'
$pins = Read-EnvelopingJson "$InteropRoot/dependencies.json"
$coordinates = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($dependency in $typed.dependencies) {
    $declared = @($pins.runtime | Where-Object coordinate -CEQ $dependency.coordinate)
    $actual = Bind-Enveloping $dependency.path
    Require ($coordinates.Add($dependency.coordinate) -and $declared.Count -eq 1 -and $actual.sha256 -ceq $dependency.sha256 -and $actual.bytes -eq $dependency.bytes -and $actual.sha256 -ceq $declared[0].sha256) 'The exact independent runtime dependency set differs.'
}
$nativePath = Join-Path ([IO.Path]::GetFullPath($ControllerDirectory)) 'result.json'
$nativeRecord = Bind-Enveloping $nativePath
Require ($nativeRecord.sha256 -ceq $ExpectedNativeResultSha256) 'The explicit original native result pin differs.'
$native = Read-EnvelopingJson $nativePath
$launch = Read-EnvelopingJson (Join-Path $ControllerDirectory 'launch.json')
$executable = Bind-Enveloping $launch.executable.path
Require ($executable.sha256 -ceq $launch.executable.sha256 -and $executable.bytes -eq $launch.executable.bytes -and $native.pid -gt 0 -and $native.pid -eq $launch.pid -and $native.elapsedMilliseconds -ge 0 -and $native.elapsedMilliseconds -le $launch.deadlineSeconds * 1000 -and $launch.arguments.Count -eq 1 -and $launch.arguments[0].StartsWith('@',[StringComparison]::Ordinal)) 'The actual native launch identity/deadline differs.'
$argumentRecord = Bind-Enveloping $launch.arguments[0].Substring(1) 2097152
$argumentLines = @([IO.File]::ReadAllLines($argumentRecord.path))
Require ($argumentLines.Count -eq 7) 'The native oracle argument count differs.'
$logical = @(foreach ($line in $argumentLines) {
    Require ($line.Length -ge 2 -and $line[0] -ceq '"' -and $line[-1] -ceq '"' -and $line -cnotmatch '[^\x20-\x7e]') 'The bound Java argument transport is malformed.'
    $value = $line.Substring(1,$line.Length-2).Replace('\\','\').Replace('\"','"')
    Require ($line -ceq ('"' + $value.Replace('\','\\').Replace('"','\"') + '"')) 'The bound Java argument escaping differs.'
    $value
})
$classpath = (@($typed.classesDirectory) + @($typed.dependencies.path)) -join [IO.Path]::PathSeparator
Require ($logical[0] -ceq '-Xmx256m' -and $logical[1] -ceq '-XX:ActiveProcessorCount=1' -and $logical[2] -ceq '-cp' -and $logical[3] -ceq $classpath -and $logical[4] -ceq 'kotlinxmlsigner.laboratory.ecdsainterop.EnvelopingOracleMain' -and (Same-EnvelopingPath $logical[5] $CaptureRoot) -and (Same-EnvelopingPath $logical[6] $ObservationDirectory)) 'The actual standalone no-product/no-friend oracle command differs.'
$stdout = Bind-Enveloping (Join-Path $ControllerDirectory 'stdout.log')
$stderr = Bind-Enveloping (Join-Path $ControllerDirectory 'stderr.log')
Require ([IO.File]::ReadAllText($stdout.path) -ceq $native.stdout -and [IO.File]::ReadAllText($stderr.path) -ceq $native.stderr) 'Stored stdout/stderr differs from the actual native result.'
$enabled = @(Get-EnabledToolWarnings ($native.stdout + "`n" + $native.stderr))
Require ($enabled.Count -eq 140 -and $native.warnings.Count -eq 140) 'All enabled native warnings must be present and explicitly classified.'
for ($index=0; $index -lt 140; $index++) { Require ($enabled[$index] -ceq $native.warnings[$index]) 'Original enabled-warning membership differs.' }
$captureDirectory = [IO.Path]::GetFullPath($CaptureRoot)
$expectedIds = @(1..20 | ForEach-Object { 'EE{0:D3}' -f $_ })
$actualIds = @(Get-ChildItem -LiteralPath $captureDirectory -Directory | Select-Object -ExpandProperty Name)
Require ($actualIds.Count -eq 20 -and @($actualIds | Where-Object { $_ -cnotin $expectedIds }).Count -eq 0) 'Exactly twenty original capture directories are required.'
$inputs = @(foreach ($id in $expectedIds) {
    $directory = Join-Path $captureDirectory $id
    $files = @(Get-ChildItem -LiteralPath $directory -File)
    Require ($files.Count -eq 2 -and @($files | Where-Object { $_.Name -cnotin @('document.xml','public-key.x509') }).Count -eq 0) 'Each actual capture requires only XML and its public key.'
    $xml = Bind-Enveloping (Join-Path $directory 'document.xml') 1048576
    $publicKey = Bind-Enveloping (Join-Path $directory 'public-key.x509') 8192
    $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit; $settings.XmlResolver=$null; $settings.MaxCharactersInDocument=1048576
    $reader = [Xml.XmlReader]::Create($xml.path,$settings)
    try { $document=[Xml.XmlDocument]::new(); $document.XmlResolver=$null; $document.Load($reader) } finally { $reader.Dispose() }
    $namespaces=[Xml.XmlNamespaceManager]::new($document.NameTable); $namespaces.AddNamespace('ds','http://www.w3.org/2000/09/xmldsig#')
    $references=@($document.SelectNodes('/ds:Signature/ds:SignedInfo/ds:Reference',$namespaces))
    Require ($references.Count -eq 1 -and $references[0].GetAttribute('URI') -ceq '#enveloping-object') 'The actual original Reference differs.'
    $values=@($references[0].SelectNodes('ds:DigestValue',$namespaces))
    Require ($values.Count -eq 1 -and $values[0].InnerText -cmatch '^[A-Za-z0-9+/]{43}=$' -and [Convert]::FromBase64String($values[0].InnerText).Length -eq 32) 'The original captured SHA-256 digest is malformed.'
    @{id=$id;xml=$xml;publicKey=$publicKey;expectedDigestBase64=$values[0].InnerText}
})
$observationRecord = Bind-Enveloping (Join-Path $ObservationDirectory 'observations.tsv') 1048576
$assessmentPath = Join-Path $ObservationDirectory 'assessment.json'
$assessment = Read-EnvelopingJson $assessmentPath
Require ($assessment.observationsSha256 -ceq $observationRecord.sha256) 'The actual observation-file bytes/hash differ.'
$readback = Assert-EnvelopingObservation $native $inputs $assessment ([IO.File]::ReadAllText($observationRecord.path)) $SocketDirectory
foreach ($record in $bound.Values) { $null = Resolve-Bound $record $InteropRoot }
$packageAfter = Assert-Package
Require ($packageAfter.sha256 -ceq $packageRecord.sha256) 'The reader source package changed during IO admission.'
$output = New-Output $OutputDirectory
$readback.bindings = @($bound.Values | Sort-Object path)
$readback.actualCompilerInputs = $compilerRecord
$readback.actualNativeResult = $nativeRecord
$readback.sourcePackage = $packageRecord
Save-New (Join-Path $output 'assessment.json') $readback
@{status='NATIVE0_EXPECTED_NEGATIVE_WARNINGS_CLASSIFIED';passed=$true;originalGenericPassed=$false;originalGenericOutcomeRewritten=$false;rows=60;nativeBooleanChecks=180;expectedNegativeWarnings=140;newNativeProcesses=0;assessment=(Record (Join-Path $output 'assessment.json'))}|ConvertTo-Json -Depth 5
