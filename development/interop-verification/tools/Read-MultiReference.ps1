#requires -Version 7.6
param(
    [Parameter(Mandatory)][ValidateSet('PORTABLE29','ANDROID_KEYSTORE1')][string]$Mode,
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
. "$PSScriptRoot/Read-MultiReferenceChecks.ps1"
. "$PSScriptRoot/Detached-PublicFixture.ps1"
$bound=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
function Bind-Multi([string]$Path,[long]$Maximum=16777216,[bool]$AllowEmpty=$false) {
    Require ([IO.Path]::IsPathFullyQualified($Path)) 'MULTI_READER_ABSOLUTE_INPUT'
    $file=Get-Item -LiteralPath $Path
    Require ($file -is [IO.FileInfo] -and $file.Length -le $Maximum -and ($AllowEmpty -or $file.Length -gt 0)) 'MULTI_READER_REGULAR_BOUND'
    $ancestor=$file;while($null -ne $ancestor){Require (($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'MULTI_READER_REPARSE';$ancestor=if($ancestor -is [IO.FileInfo]){$ancestor.Directory}else{$ancestor.Parent}}
    $record=Record $file.FullName;if(!$bound.ContainsKey($record.path)){$bound.Add($record.path,$record)};return $record
}
function Same-MultiPath([string]$Left,[string]$Right) { [string]::Equals([IO.Path]::GetFullPath($Left),[IO.Path]::GetFullPath($Right),[StringComparison]::OrdinalIgnoreCase) }
function Read-MultiJson([string]$Path) { $null=Bind-Multi $Path;Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json -DateKind String }
$package=Assert-Package
foreach($path in @($PSCommandPath,"$PSScriptRoot/Read-MultiReferenceChecks.ps1","$PSScriptRoot/Common.ps1",$package.path)){$null=Bind-Multi $path}
$runtimeRecord=Bind-Multi $RuntimeManifest
Require ($runtimeRecord.sha256 -ceq $ExpectedRuntimeManifestSha256) 'MULTI_READER_RUNTIME_PIN'
$runtime=Assert-Runtime $RuntimeManifest
foreach($record in @($runtime.java)+@($runtime.dependencies)){$null=Bind-Multi $record.path}
foreach($record in $runtime.value.resources){$null=Bind-Multi (Join-Path $runtime.classesDirectory $record.path)}
foreach($record in $runtime.value.sources){$null=Bind-Multi (Join-Path $InteropRoot $record.path)}
foreach($name in @('compile','primary','format')){$null=Bind-Multi ([IO.Path]::GetFullPath($runtime.value.quality[$name].path,(Split-Path -Parent $RuntimeManifest)))}
$compilerRecord=Bind-Multi $CompilerInputs
Require ($compilerRecord.sha256 -ceq $ExpectedCompilerInputsSha256) 'MULTI_READER_COMPILER_PIN'
$typed=Read-MultiJson $CompilerInputs
Require ($typed.schema -ceq 'kxs-independent-interop-compiler-inputs-v1' -and $typed.sources.Count -eq 17 -and $typed.resources.Count -eq 57 -and $typed.dependencies.Count -eq 2 -and $typed.warningsAsErrors -is [bool] -and $typed.warningsAsErrors -and $typed.explicitApiStrict -is [bool] -and $typed.explicitApiStrict -and $typed.productDependency -is [bool] -and !$typed.productDependency -and $typed.friendFlags.Count -eq 0 -and $typed.jvmTarget -ceq '17' -and $typed.languageVersion -ceq '2.4' -and $typed.apiVersion -ceq '2.4' -and (Same-MultiPath $typed.classesDirectory $runtime.classesDirectory)) 'MULTI_READER_COMPILER_CONTRACT'
foreach($pair in @(@('sources','sources'),@('resources','resources'))){
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($record in $typed.($pair[0])){
        $relative=$record.relativePath;$match=@($runtime.value.($pair[1])|Where-Object path -CEQ $relative)
        $base=if($pair[0] -ceq 'sources'){$InteropRoot}else{$runtime.classesDirectory}
        Require ($seen.Add($relative) -and $match.Count -eq 1 -and (Same-MultiPath $record.path (Join-Path $base $relative)) -and $record.sha256 -ceq $match[0].sha256 -and $record.bytes -eq $match[0].bytes) 'MULTI_READER_COMPILER_CLOSURE'
        $actual=Bind-Multi $record.path;Require ($actual.sha256 -ceq $record.sha256 -and $actual.bytes -eq $record.bytes) 'MULTI_READER_COMPILER_BYTES'
    }
}
$dependencyNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach($record in $typed.dependencies){$match=@($runtime.dependencies|Where-Object sha256 -CEQ $record.sha256);$coordinate=@($runtime.value.dependencies|Where-Object coordinate -CEQ $record.coordinate);Require ($dependencyNames.Add($record.coordinate) -and $match.Count -eq 1 -and $coordinate.Count -eq 1 -and $coordinate[0].sha256 -ceq $record.sha256 -and (Same-MultiPath $match[0].path $record.path) -and $match[0].bytes -eq $record.bytes) 'MULTI_READER_DEPENDENCIES'}
$declarationHash='NOT_APPLICABLE_DEVICE_KEY'
if($Mode -ceq 'PORTABLE29'){
    $declaration=Bind-Multi $PublicFixtureDeclaration 16384
    Require ($ExpectedPublicFixtureDeclarationSha256 -cmatch '^[a-f0-9]{64}$' -and $declaration.sha256 -ceq $ExpectedPublicFixtureDeclarationSha256) 'MULTI_READER_DECLARATION_PIN'
    $declarationHash=$declaration.sha256
    $publicFixture=Read-DetachedPublicFixtureDeclaration $PublicFixtureDeclaration $ExpectedPublicFixtureDeclarationSha256
}else{Require ([string]::IsNullOrEmpty($PublicFixtureDeclaration) -and [string]::IsNullOrEmpty($ExpectedPublicFixtureDeclarationSha256)) 'MULTI_READER_OPAQUE_DECLARATION'}
$plan=@(Get-MultiPlan $Mode);$root=[IO.Path]::GetFullPath($CaptureRoot)
$entries=@(Get-ChildItem -LiteralPath $root -Force)
Require ($entries.Count -eq $plan.Count -and @($entries|Where-Object {$_.Name -cnotin $plan.id -or !($_ -is [IO.DirectoryInfo]) -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)}).Count -eq 0) 'MULTI_READER_CAPTURE_SET'
$inputs=@(foreach($item in $plan){
    $directory=Join-Path $root $item.id;$files=@(Get-ChildItem -LiteralPath $directory -Force)
    Require ($files.Count -eq 3 -and @($files|Where-Object {$_.Name -cnotin @('document.xml','public-key.x509','targets.tsv') -or !($_ -is [IO.FileInfo])}).Count -eq 0) 'MULTI_READER_CAPTURE_FILES'
    $xml=Bind-Multi (Join-Path $directory 'document.xml') 1048576;$key=Bind-Multi (Join-Path $directory 'public-key.x509') 8192;$targets=Bind-Multi (Join-Path $directory 'targets.tsv') 16384
    Require ([IO.File]::ReadAllText($targets.path) -ceq $item.targetsText -and $targets.sha256 -ceq [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($item.targetsText))).ToLowerInvariant()) 'MULTI_READER_TARGET_DECLARATION'
    if($Mode -ceq 'PORTABLE29'){$declared=@($publicFixture.keys|Where-Object id -CEQ $item.role);Require ($declared.Count -eq 1 -and $declared[0].sha256 -ceq $key.sha256) 'MULTI_READER_SPKI_DECLARATION'}
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=1048576
    $reader=[Xml.XmlReader]::Create($xml.path,$settings)
    try{$document=[Xml.XmlDocument]::new();$document.XmlResolver=$null;$document.Load($reader)}finally{$reader.Dispose()}
    $namespaces=[Xml.XmlNamespaceManager]::new($document.NameTable);$namespaces.AddNamespace('ds','http://www.w3.org/2000/09/xmldsig#')
    $signatures=@($document.SelectNodes('//ds:Signature',$namespaces));Require ($signatures.Count -eq 1) 'MULTI_READER_SIGNATURE_COUNT'
    $references=@($signatures[0].SelectNodes('ds:SignedInfo/ds:Reference',$namespaces));Require ($references.Count -eq $item.targets.Count) 'MULTI_READER_REFERENCE_COUNT'
    $digests=@(for($index=0;$index -lt $references.Count;$index++){
        Require ($references[$index].GetAttribute('URI') -ceq ('#'+$item.targets[$index])) 'MULTI_READER_REFERENCE_ORDER'
        $digest=@($references[$index].SelectNodes('ds:DigestValue',$namespaces));Require ($digest.Count -eq 1 -and $digest[0].InnerText -cmatch '^[A-Za-z0-9+/]{43}=$') 'MULTI_READER_DIGEST_VALUE';$digest[0].InnerText
    })
    $signature=@($signatures[0].SelectNodes('ds:SignatureValue',$namespaces));Require ($signature.Count -eq 1) 'MULTI_READER_SIGNATURE_VALUE'
    @{id=$item.id;xml=$xml;publicKey=$key;targets=$targets;expectedDigests=$digests;signatureSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Convert]::FromBase64String($signature[0].InnerText))).ToLowerInvariant()}
})
$nativeRecord=Bind-Multi (Join-Path $ControllerDirectory 'result.json');Require ($nativeRecord.sha256 -ceq $ExpectedNativeResultSha256) 'MULTI_READER_NATIVE_PIN'
$native=Read-MultiJson $nativeRecord.path;$launch=Read-MultiJson (Join-Path $ControllerDirectory 'launch.json')
$executable=Bind-Multi $launch.executable.path
Require ($executable.sha256 -ceq $runtime.java.sha256 -and $executable.bytes -eq $runtime.java.bytes -and $executable.sha256 -ceq $launch.executable.sha256 -and $executable.bytes -eq $launch.executable.bytes -and $native.pid -gt 0 -and $native.pid -eq $launch.pid -and $native.elapsedMilliseconds -ge 0 -and $native.elapsedMilliseconds -le $launch.deadlineSeconds*1000 -and $launch.arguments.Count -eq 1 -and $launch.arguments[0].StartsWith('@',[StringComparison]::Ordinal)) 'MULTI_READER_LAUNCH'
$argfile=Bind-Multi $launch.arguments[0].Substring(1) 2097152
$logical=@(foreach($line in [IO.File]::ReadAllLines($argfile.path)){
    Require ($line -cmatch '^"[\x20-\x21\x23-\x7e]*"$') 'MULTI_READER_ARGFILE'
    $value=$line.Substring(1,$line.Length-2).Replace('\\','\').Replace('\"','"')
    Require ($line -ceq ('"'+$value.Replace('\','\\').Replace('"','\"')+'"')) 'MULTI_READER_ESCAPING';$value
})
$expected=@('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',((@($runtime.classesDirectory)+@($runtime.dependencies.path)) -join [IO.Path]::PathSeparator),'kotlinxmlsigner.laboratory.ecdsainterop.MultiReferenceOracleMain',$root,[IO.Path]::GetFullPath($ObservationDirectory),$Mode)
if($Mode -ceq 'PORTABLE29'){$expected+=@([IO.Path]::GetFullPath($PublicFixtureDeclaration),$declarationHash)}
Require ($logical.Count -eq $expected.Count) 'MULTI_READER_ARGUMENT_COUNT'
for($index=0;$index -lt $expected.Count;$index++){Require ($logical[$index] -ceq $expected[$index]) 'MULTI_READER_COMMAND'}
$stdout=Bind-Multi (Join-Path $ControllerDirectory 'stdout.log');$stderr=Bind-Multi (Join-Path $ControllerDirectory 'stderr.log')
Require ([IO.File]::ReadAllText($stdout.path) -ceq $native.stdout -and [IO.File]::ReadAllText($stderr.path) -ceq $native.stderr) 'MULTI_READER_TRANSPORT'
$outputEntries=@(Get-ChildItem -LiteralPath $ObservationDirectory -Force)
Require ($outputEntries.Count -eq 2 -and @($outputEntries|Where-Object {$_.Name -cnotin @('observations.tsv','assessment.json') -or !($_ -is [IO.FileInfo])}).Count -eq 0) 'MULTI_READER_OUTPUT_CLOSURE'
$wire=Bind-Multi (Join-Path $ObservationDirectory 'observations.tsv');$assessment=Read-MultiJson (Join-Path $ObservationDirectory 'assessment.json')
$readback=Assert-MultiObservations $native $inputs $assessment ([IO.File]::ReadAllText($wire.path)) $Mode $declarationHash $SocketDirectory
foreach($record in $bound.Values){$null=Resolve-Bound $record $InteropRoot}
Require ((Assert-Package).sha256 -ceq $package.sha256) 'MULTI_READER_PACKAGE_CHANGED'
$output=New-Output $OutputDirectory
$readback.bindings=@($bound.Values|Sort-Object path);$readback.compilerInputs=$compilerRecord;$readback.runtimeManifest=$runtimeRecord;$readback.originalNativeResult=$nativeRecord
Save-New (Join-Path $output 'assessment.json') $readback
$readback|ConvertTo-Json -Depth 8
