#requires -Version 7.6
param(
    [Parameter(Mandatory)][ValidateSet('PORTABLE40','ANDROID_KEYSTORE1')][string]$Mode,
    [Parameter(Mandatory)][string]$CaptureRoot,
    [Parameter(Mandatory)][string]$ObservationDirectory,
    [Parameter(Mandatory)][string]$ControllerDirectory,
    [Parameter(Mandatory)][string]$CompilerInputs,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCompilerInputsSha256,
    [Parameter(Mandatory)][string]$RuntimeManifest,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedRuntimeManifestSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedNativeResultSha256,
    [string]$PublicFixtureDeclaration,
    [string]$ExpectedPublicFixtureDeclarationSha256,
    [Parameter(Mandatory)][string]$SocketDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/Read-DetachedChecks.ps1"
. "$PSScriptRoot/Detached-PublicFixture.ps1"
$policyPath=[IO.Path]::GetFullPath('../../tooling/detekt-source/Warning-Policy.ps1',$InteropRoot)
. $policyPath
$bound=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
function Assert-DetachedAncestors([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force
    while($null -ne $item){
        Require (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'DETACHED_INPUT_REPARSE'
        $item=if($item -is [IO.FileInfo]){$item.Directory}else{$item.Parent}
    }
}
function Bind-Detached([string]$Path,[long]$Maximum=16777216,[bool]$AllowEmpty=$false) {
    Require ([IO.Path]::IsPathFullyQualified($Path)) 'DETACHED_INPUT_ABSOLUTE_PATH'
    $full=[IO.Path]::GetFullPath($Path)
    $file=Get-Item -LiteralPath $full -Force
    Require ($file -is [IO.FileInfo] -and $file.Length -le $Maximum -and ($AllowEmpty -or $file.Length -gt 0)) 'DETACHED_INPUT_FILE_BOUNDS'
    Assert-DetachedAncestors $full
    $record=Record $full
    if($bound.ContainsKey($full)){
        Require ($bound[$full].sha256 -ceq $record.sha256 -and $bound[$full].bytes -eq $record.bytes) 'DETACHED_INPUT_CHANGED_DURING_READ'
    }else{$bound.Add($full,$record)}
    return $record
}
function Read-DetachedJson([string]$Path) {
    $null=Bind-Detached $Path
    return Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json -DateKind String
}
function Same-DetachedPath([string]$Left,[string]$Right) {
    return [string]::Equals([IO.Path]::GetFullPath($Left),[IO.Path]::GetFullPath($Right),[StringComparison]::OrdinalIgnoreCase)
}
function Read-DetachedCapture([string]$Directory,[int]$Index) {
    $recipe=Get-DetachedRecipe $Index $Mode $declaration.publicKeyHashes
    Assert-DetachedAncestors $Directory
    $files=@(Get-ChildItem -LiteralPath $Directory -Force)
    Require ($files.Count -eq 4 -and @($files|Where-Object {$_ -isnot [IO.FileInfo] -or $_.Name -cnotin @('document.xml','public-key.x509','resource.bin','reference-uri.txt')}).Count -eq 0) 'DETACHED_CAPTURE_FILE_SET'
    $xml=Bind-Detached (Join-Path $Directory 'document.xml') 1048576
    $publicKey=Bind-Detached (Join-Path $Directory 'public-key.x509') 8192
    $resource=Bind-Detached (Join-Path $Directory 'resource.bin') 256 $true
    $uri=Bind-Detached (Join-Path $Directory 'reference-uri.txt') 24
    Require ($resource.bytes -eq $recipe.resourceBytes -and $resource.sha256 -ceq $recipe.resourceSha256) 'DETACHED_CAPTURE_RESOURCE'
    Require ($uri.bytes -eq 24 -and $uri.sha256 -ceq $recipe.uriSha256) 'DETACHED_CAPTURE_URI_FILE'
    Require ([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($uri.path)) -ceq $recipe.uri) 'DETACHED_CAPTURE_URI_FILE'
    if($null -ne $recipe.publicKeySha256){Require ($publicKey.sha256 -ceq $recipe.publicKeySha256) 'DETACHED_CAPTURE_KEY_ROLE'}
    $raw=[IO.File]::ReadAllBytes($resource.path)
    Require ($raw.Length -eq $resource.bytes -and [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant() -ceq $resource.sha256) 'DETACHED_CAPTURE_RESOURCE_CHANGED'
    $tampered=if($raw.Length -eq 0){[byte[]]@(1)}else{[byte[]]$raw.Clone()}
    if($raw.Length -gt 0){$tampered[0]=$tampered[0] -bxor 1}
    $expectedDigest=[Security.Cryptography.SHA256]::HashData($raw)
    $tamperedDigest=[Security.Cryptography.SHA256]::HashData([byte[]]$tampered)
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=1048576
    $reader=[Xml.XmlReader]::Create($xml.path,$settings)
    try{$document=[Xml.XmlDocument]::new();$document.XmlResolver=$null;$document.Load($reader)}finally{$reader.Dispose()}
    $namespaces=[Xml.XmlNamespaceManager]::new($document.NameTable);$namespaces.AddNamespace('ds','http://www.w3.org/2000/09/xmldsig#')
    Require ($document.DocumentElement.LocalName -ceq 'Signature' -and $document.DocumentElement.NamespaceURI -ceq 'http://www.w3.org/2000/09/xmldsig#' -and @($document.SelectNodes('//ds:Signature',$namespaces)).Count -eq 1) 'DETACHED_CAPTURE_SIGNATURE_ROOT'
    $rootChildren=@($document.DocumentElement.ChildNodes|Where-Object NodeType -EQ ([Xml.XmlNodeType]::Element))
    Require (($rootChildren.LocalName -join '|') -ceq 'SignedInfo|SignatureValue' -and @($rootChildren|Where-Object NamespaceURI -CNE 'http://www.w3.org/2000/09/xmldsig#').Count -eq 0) 'DETACHED_CAPTURE_SIGNATURE_CHILDREN'
    Require (@($document.SelectNodes('//@xml:base',$namespaces)).Count -eq 0) 'DETACHED_CAPTURE_XML_BASE'
    $references=@($document.SelectNodes('/ds:Signature/ds:SignedInfo/ds:Reference',$namespaces))
    Require ($references.Count -eq 1 -and @($document.SelectNodes('//ds:Reference',$namespaces)).Count -eq 1 -and $references[0].GetAttribute('URI') -ceq $recipe.uri) 'DETACHED_CAPTURE_REFERENCE'
    Require (@($references[0].SelectNodes('ds:Transforms',$namespaces)).Count -eq 0) 'DETACHED_CAPTURE_TRANSFORMS'
    $canonical=@($document.SelectNodes('/ds:Signature/ds:SignedInfo/ds:CanonicalizationMethod',$namespaces))
    $method=@($document.SelectNodes('/ds:Signature/ds:SignedInfo/ds:SignatureMethod',$namespaces))
    Require ($canonical.Count -eq 1 -and $canonical[0].GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/10/xml-exc-c14n#' -and @($canonical[0].ChildNodes|Where-Object NodeType -EQ ([Xml.XmlNodeType]::Element)).Count -eq 0) 'DETACHED_CAPTURE_CANONICALIZATION'
    Require ($method.Count -eq 1 -and $method[0].GetAttribute('Algorithm') -ceq $recipe.signatureMethod -and @($method[0].ChildNodes|Where-Object NodeType -EQ ([Xml.XmlNodeType]::Element)).Count -eq 0) 'DETACHED_CAPTURE_SIGNATURE_METHOD'
    $digestMethod=@($references[0].SelectNodes('ds:DigestMethod',$namespaces))
    $digest=@($references[0].SelectNodes('ds:DigestValue',$namespaces))
    $value=@($document.SelectNodes('/ds:Signature/ds:SignatureValue',$namespaces))
    Require ($digestMethod.Count -eq 1 -and $digestMethod[0].GetAttribute('Algorithm') -ceq 'http://www.w3.org/2001/04/xmlenc#sha256') 'DETACHED_CAPTURE_DIGEST_METHOD'
    Require ($digest.Count -eq 1 -and $digest[0].InnerText -ceq [Convert]::ToBase64String($expectedDigest)) 'DETACHED_CAPTURE_DIGEST_VALUE'
    Require ($value.Count -eq 1 -and $value[0].InnerText -cmatch '^[A-Za-z0-9+/]+={0,2}$') 'DETACHED_CAPTURE_SIGNATURE_VALUE'
    $signatureBytes=[Convert]::FromBase64String($value[0].InnerText)
    Require ($signatureBytes.Length -eq $recipe.signatureBytes) 'DETACHED_CAPTURE_SIGNATURE_WIDTH'
    return @{id=$recipe.id;xml=$xml;publicKey=$publicKey;resource=$resource;uri=$uri;expectedDigestBase64=[Convert]::ToBase64String($expectedDigest);tamperedDigestBase64=[Convert]::ToBase64String($tamperedDigest);tamperedSha256=[Convert]::ToHexString($tamperedDigest).ToLowerInvariant();signatureSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($signatureBytes)).ToLowerInvariant()}
}
$spec=Get-DetachedModeSpec $Mode
$declaration=@{publicKeyHashes=$null};$declarationRecord=$null;$declarationSha256='NOT_APPLICABLE_DEVICE_KEY'
if($Mode -ceq 'PORTABLE40'){
    $declarationRecord=Bind-Detached $PublicFixtureDeclaration 16384
    $declaration=Read-DetachedPublicFixtureDeclaration $PublicFixtureDeclaration $ExpectedPublicFixtureDeclarationSha256
    $declarationSha256=$declaration.record.sha256
}else{Require ([string]::IsNullOrEmpty($PublicFixtureDeclaration) -and [string]::IsNullOrEmpty($ExpectedPublicFixtureDeclarationSha256)) 'DETACHED_OPAQUE_HAS_NO_PORTABLE_FIXTURE'}
$packageRecord=Assert-Package
$null=Bind-Detached $packageRecord.path
foreach($path in @($PSCommandPath,"$PSScriptRoot/Read-DetachedChecks.ps1","$PSScriptRoot/Detached-PublicFixture.ps1","$PSScriptRoot/Common.ps1",$policyPath,"$InteropRoot/source-provenance.json","$InteropRoot/dependencies.json","$InteropRoot/build.gradle.kts")){$null=Bind-Detached $path}
$runtimeRecord=Bind-Detached $RuntimeManifest
Require ($runtimeRecord.sha256 -ceq $ExpectedRuntimeManifestSha256) 'DETACHED_RUNTIME_MANIFEST_PIN'
$runtime=Assert-Runtime $RuntimeManifest
$formatterPolicyPath=[IO.Path]::GetFullPath('../../tooling/formatter/manifest.json',$InteropRoot)
$formatterPolicy=Read-DetachedJson $formatterPolicyPath
foreach($kind in @('compile','primary','format')){
    $gateRecord=Bind-Detached $runtime.value.quality[$kind].path
    $gate=Read-DetachedJson $gateRecord.path
    Require ($gate.passed -is [bool] -and $gate.passed -and $gate.nativeExit -eq 0 -and $gate.findings -eq 0 -and $gate.enabledWarnings.Count -eq 0) 'DETACHED_RUNTIME_QUALITY_GATE'
    foreach($record in $gate.evidence){
        $allowEmpty=$record.bytes -eq 0 -and [IO.Path]::GetFileName($record.path) -cin @('stdout.log','stderr.log')
        $maximum=if($kind -ceq 'format' -and $record.sha256 -ceq $formatterPolicy.executableSha256){134217728}else{16777216}
        $actual=Bind-Detached $record.path $maximum $allowEmpty
        Require ($actual.bytes -eq $record.bytes -and $actual.sha256 -ceq $record.sha256) 'DETACHED_QUALITY_EVIDENCE_CHANGED'
    }
}
$compilerRecord=Bind-Detached $CompilerInputs
Require ($compilerRecord.sha256 -ceq $ExpectedCompilerInputsSha256) 'DETACHED_COMPILER_EXPORT_PIN'
$typed=Read-DetachedJson $CompilerInputs
Require ($typed.schema -ceq 'kxs-independent-interop-compiler-inputs-v1' -and $typed.sources.Count -eq 17 -and $typed.resources.Count -eq 57 -and $typed.dependencies.Count -eq 2) 'DETACHED_COMPILER_CLOSURE'
Require ($typed.warningsAsErrors -is [bool] -and $typed.warningsAsErrors -and $typed.explicitApiStrict -is [bool] -and $typed.explicitApiStrict -and $typed.productDependency -is [bool] -and !$typed.productDependency -and $typed.friendFlags.Count -eq 0) 'DETACHED_COMPILER_STRICTNESS'
Require ($typed.jvmTarget -ceq '17' -and $typed.languageVersion -ceq '2.4' -and $typed.apiVersion -ceq '2.4' -and $typed.compileTask -ceq ':compileKotlin' -and (Same-DetachedPath $typed.classesDirectory $runtime.classesDirectory)) 'DETACHED_COMPILER_TARGET'
foreach($kind in @('sources','resources')){
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($record in $typed.$kind){
        Require ($seen.Add($record.relativePath)) 'DETACHED_COMPILER_DUPLICATE_BINDING'
        $runtimeMatches=@($runtime.value.$kind|Where-Object path -CEQ $record.relativePath)
        Require ($runtimeMatches.Count -eq 1 -and $runtimeMatches[0].sha256 -ceq $record.sha256 -and $runtimeMatches[0].bytes -eq $record.bytes) 'DETACHED_COMPILER_RUNTIME_DISAGREEMENT'
        $base=if($kind -ceq 'sources'){$InteropRoot}else{$runtime.classesDirectory}
        Require (Same-DetachedPath $record.path (Join-Path $base $record.relativePath)) 'DETACHED_COMPILER_PATH'
        $actual=Bind-Detached $record.path
        Require ($actual.sha256 -ceq $record.sha256 -and $actual.bytes -eq $record.bytes) 'DETACHED_COMPILER_BYTES'
    }
}
foreach($dependency in $typed.dependencies){
    $runtimeMatches=@($runtime.value.dependencies|Where-Object coordinate -CEQ $dependency.coordinate)
    Require ($runtimeMatches.Count -eq 1 -and $runtimeMatches[0].sha256 -ceq $dependency.sha256 -and (Same-DetachedPath $runtimeMatches[0].path $dependency.path)) 'DETACHED_DEPENDENCY_RUNTIME_DISAGREEMENT'
    $actual=Bind-Detached $dependency.path
    Require ($actual.sha256 -ceq $dependency.sha256 -and $actual.bytes -eq $dependency.bytes) 'DETACHED_DEPENDENCY_BYTES'
}
$nativePath=Join-Path ([IO.Path]::GetFullPath($ControllerDirectory)) 'result.json'
$nativeRecord=Bind-Detached $nativePath
Require ($nativeRecord.sha256 -ceq $ExpectedNativeResultSha256) 'DETACHED_NATIVE_RESULT_PIN'
$native=Read-DetachedJson $nativePath
$launch=Read-DetachedJson (Join-Path $ControllerDirectory 'launch.json')
$java=Bind-Detached $launch.executable.path
Require ($java.sha256 -ceq $launch.executable.sha256 -and $java.bytes -eq $launch.executable.bytes -and (Same-DetachedPath $java.path $runtime.java.path) -and $java.sha256 -ceq $runtime.java.sha256) 'DETACHED_NATIVE_EXECUTABLE'
Require (($native.pid -is [int] -or $native.pid -is [long]) -and ($launch.pid -is [int] -or $launch.pid -is [long]) -and ($native.elapsedMilliseconds -is [int] -or $native.elapsedMilliseconds -is [long]) -and ($launch.deadlineSeconds -is [int] -or $launch.deadlineSeconds -is [long]) -and $native.pid -gt 0 -and $native.pid -eq $launch.pid -and $native.elapsedMilliseconds -ge 0 -and $launch.deadlineSeconds -gt 0 -and $launch.deadlineSeconds -le 600 -and $native.elapsedMilliseconds -le $launch.deadlineSeconds*1000) 'DETACHED_NATIVE_PROCESS_IDENTITY'
Require ($launch.arguments.Count -eq 1 -and $launch.arguments[0] -is [string] -and $launch.arguments[0].StartsWith('@',[StringComparison]::Ordinal)) 'DETACHED_NATIVE_ARGUMENT_FILE'
$argumentRecord=Bind-Detached $launch.arguments[0].Substring(1) 2097152
$argumentLines=@([IO.File]::ReadAllLines($argumentRecord.path))
$expectedArgumentCount=if($Mode -ceq 'PORTABLE40'){10}else{8}
Require ($argumentLines.Count -eq $expectedArgumentCount) 'DETACHED_NATIVE_ARGUMENT_COUNT'
$logical=@(foreach($line in $argumentLines){
    Require ($line.Length -ge 2 -and $line[0] -ceq '"' -and $line[-1] -ceq '"' -and $line -cnotmatch '[^\x20-\x7e]') 'DETACHED_NATIVE_ARGUMENT_TRANSPORT'
    $value=$line.Substring(1,$line.Length-2).Replace('\\','\').Replace('\"','"')
    Require ($line -ceq ('"'+$value.Replace('\','\\').Replace('"','\"')+'"')) 'DETACHED_NATIVE_ARGUMENT_ESCAPING'
    $value
})
$classpath=(@($typed.classesDirectory)+@($typed.dependencies.path)) -join [IO.Path]::PathSeparator
Require ($logical[0] -ceq '-Xmx256m' -and $logical[1] -ceq '-XX:ActiveProcessorCount=1' -and $logical[2] -ceq '-cp' -and $logical[3] -ceq $classpath -and $logical[4] -ceq 'kotlinxmlsigner.laboratory.ecdsainterop.DetachedOracleMain' -and (Same-DetachedPath $logical[5] $CaptureRoot) -and (Same-DetachedPath $logical[6] $ObservationDirectory) -and $logical[7] -ceq $Mode) 'DETACHED_NATIVE_COMMAND'
if($Mode -ceq 'PORTABLE40'){Require ((Same-DetachedPath $logical[8] $declarationRecord.path) -and $logical[9] -ceq $declarationRecord.sha256) 'DETACHED_NATIVE_PUBLIC_FIXTURE_ARGUMENTS'}
$stdout=Bind-Detached (Join-Path $ControllerDirectory 'stdout.log')
$stderr=Bind-Detached (Join-Path $ControllerDirectory 'stderr.log')
Require ([IO.File]::ReadAllText($stdout.path) -ceq $native.stdout -and [IO.File]::ReadAllText($stderr.path) -ceq $native.stderr) 'DETACHED_NATIVE_STREAM_BYTES'
$enabled=@(Get-EnabledToolWarnings ($native.stdout+"`n"+$native.stderr))
Require ($enabled.Count -eq $spec.warnings -and $native.warnings.Count -eq $spec.warnings) 'DETACHED_ENABLED_WARNING_COUNT'
for($index=0;$index -lt $spec.warnings;$index++){Require ($enabled[$index] -ceq $native.warnings[$index]) 'DETACHED_ENABLED_WARNING_MEMBERSHIP'}
$captureDirectory=[IO.Path]::GetFullPath($CaptureRoot)
Assert-DetachedAncestors $captureDirectory
$actualIds=@(Get-ChildItem -LiteralPath $captureDirectory -Force)
Require ($actualIds.Count -eq $spec.captures -and @($actualIds|Where-Object {$_ -isnot [IO.DirectoryInfo] -or $_.Name -cnotin $spec.ids}).Count -eq 0) 'DETACHED_CAPTURE_DIRECTORY_SET'
$inputs=@(for($index=0;$index -lt $spec.captures;$index++){Read-DetachedCapture (Join-Path $captureDirectory $spec.ids[$index]) $index})
$observationRoot=[IO.Path]::GetFullPath($ObservationDirectory)
Assert-DetachedAncestors $observationRoot
$outputFiles=@(Get-ChildItem -LiteralPath $observationRoot -Force)
Require ($outputFiles.Count -eq 2 -and @($outputFiles|Where-Object {$_ -isnot [IO.FileInfo] -or $_.Name -cnotin @('observations.tsv','assessment.json')}).Count -eq 0) 'DETACHED_NATIVE_OUTPUT_SET'
$observationRecord=Bind-Detached (Join-Path $observationRoot 'observations.tsv') 1048576
$assessment=Read-DetachedJson (Join-Path $observationRoot 'assessment.json')
Require ($assessment.observationsSha256 -ceq $observationRecord.sha256) 'DETACHED_OBSERVATION_FILE_PIN'
$text=[Text.UTF8Encoding]::new($false,$true).GetString([IO.File]::ReadAllBytes($observationRecord.path))
Require (!$text.StartsWith([string][char]0xfeff,[StringComparison]::Ordinal)) 'DETACHED_OBSERVATION_BOM'
$readback=Assert-DetachedObservation $native $inputs $assessment $text $SocketDirectory $Mode $declarationSha256 $declaration.publicKeyHashes
$controls=Test-DetachedObservationControls $native $inputs $assessment $text $SocketDirectory $Mode $declarationSha256 $declaration.publicKeyHashes
foreach($record in $bound.Values){$null=Resolve-Bound $record $InteropRoot}
$packageAfter=Assert-Package
Require ($packageAfter.sha256 -ceq $packageRecord.sha256) 'DETACHED_SOURCE_PACKAGE_CHANGED'
$output=New-Output $OutputDirectory
$readback.bindings=@($bound.Values|Sort-Object path)
$readback.publicFixtureDeclaration=$declarationRecord
$readback.actualCompilerInputs=$compilerRecord
$readback.actualRuntimeManifest=$runtimeRecord
$readback.actualNativeResult=$nativeRecord
$readback.sourcePackage=$packageRecord
$readback.controls=$controls
$readback.controlScope='IN_MEMORY_ACTUAL_DATASET_ROWS_AND_DIAGNOSTICS_ONLY_NOT_NATIVE_EXECUTIONS'
$readback.captureOrigin='CRYPTOGRAPHIC_CAPTURE_VERIFICATION_ONLY_ANDROID_PRODUCER_LINEAGE_IS_SEPARATE'
Save-New (Join-Path $output 'assessment.json') $readback
@{status='NATIVE0_EXPECTED_NEGATIVE_WARNINGS_CLASSIFIED';passed=$true;mode=$Mode;originalGenericPassed=$false;originalGenericOutcomeRewritten=$false;rows=$spec.rows;nativeBooleanChecks=$spec.booleans;expectedNegativeWarnings=$spec.warnings;ioControls=12;newNativeProcesses=0;assessment=(Record (Join-Path $output 'assessment.json'))}|ConvertTo-Json -Depth 5
