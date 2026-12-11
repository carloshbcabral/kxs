param([Parameter(Mandatory)][string]$PreparationDirectory,[ValidatePattern('^[a-z0-9-]+$')][string]$Attempt='inspection-001',[string]$ParentControllerReceipt)
. "$PSScriptRoot/Detached-SdkFunctions.ps1"
. "$PSScriptRoot/MultiReference-SdkFunctions.ps1"
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath($PreparationDirectory)
$directory=Join-Path $root "attempts/$Attempt"
$plan=Get-Content -LiteralPath "$root/inspection-plan.json" -Raw|ConvertFrom-Json -AsHashtable
$entryPoint = if ($plan.profile -ceq 'MultiReference') { 'kotlinxmlsigner.multireferenceandroid.MultiReferenceInstrumentation' } elseif ($plan.ContainsKey('profile') -and $plan.profile -ceq 'Detached') { 'kotlinxmlsigner.detachedandroid.DetachedInstrumentation' } elseif ($plan.ContainsKey('profile') -and $plan.profile -ceq 'Enveloping') { 'kotlinxmlsigner.envelopingandroid.EnvelopingInstrumentation' } else { 'kotlinxmlsigner.ecengineandroid.EcdsaEngineInstrumentation' }
if ($plan.profile -ceq 'Detached') { Assert-Dd (![string]::IsNullOrEmpty($ParentControllerReceipt)) 'DD_SDK_PARENT_REQUIRED'; $null=Assert-DdSdkNative $root $Attempt $ParentControllerReceipt }
if ($plan.profile -ceq 'MultiReference') { Assert-Dd (![string]::IsNullOrEmpty($ParentControllerReceipt)) 'MR_SDK_PARENT_REQUIRED'; $null=Assert-MrSdkNative $root $Attempt $ParentControllerReceipt }
$freeze=Get-Content -LiteralPath "$root/preexecution-freeze.json" -Raw|ConvertFrom-Json -AsHashtable
function Require([bool]$Condition,[string]$Message){if(!$Condition){throw $Message}}
function Hash([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Record([string]$Path){@{path=$Path;bytes=(Get-Item -LiteralPath $Path).Length;sha256=(Hash $Path)}}
foreach($file in $freeze.files){Require ((Hash $file.path) -ceq $file.sha256) 'SDK input bytes changed.'}
$terminal=Get-Content -LiteralPath "$directory/terminal.json" -Raw|ConvertFrom-Json -AsHashtable
$native=@(Get-Content -LiteralPath "$directory/native-results.json" -Raw|ConvertFrom-Json -AsHashtable)
$expected=[ordered]@{}
foreach($variant in $plan.variants){
    $name=$variant.variant
    $expected[$name+'-signature']=0
    $expected[$name+'-manifest']=0
    $expected[$name+'-damaged-signature']=1
    foreach($dex in $variant.dex){$expected[$name+'-'+$dex.name]=0}
}
Require ($terminal.completed -and $terminal.nativeProcesses -eq $expected.Count -and $native.Count -eq $expected.Count) 'Missing SDK native operations.'
foreach($name in $expected.Keys){
    $rows=@($native|Where-Object name -CEQ $name)
    Require ($rows.Count -eq 1) 'Missing/duplicate SDK job.'
    $row=$rows[0]
    Require (!$row.timedOut -and $row.nativeExit -eq $expected[$name] -and $row.warnings.Count -eq 0 -and $row.unexpectedStderr.Count -eq 0) 'A native SDK job did not meet its exact outcome.'
    Require ((Hash "$directory/$name.stdout.txt") -ceq $row.stdoutSha256 -and (Hash "$directory/$name.stderr.txt") -ceq $row.stderrSha256) 'Native SDK log bytes changed.'
}
$variants=@(foreach($variant in $plan.variants){
    $name=$variant.variant
    $signature=[IO.File]::ReadAllText("$directory/$name-signature.stdout.txt")
    Require ($signature -cmatch '(?m)^Verifies\r?$') 'No completed native APK signature verification.'
    Require ($signature -cmatch 'Verified using v2 scheme \(APK Signature Scheme v2\): true') 'Required platform-compatible signed-content scheme not verified.'
    $negative=[IO.File]::ReadAllText("$directory/$name-damaged-signature.stdout.txt")+"`n"+[IO.File]::ReadAllText("$directory/$name-damaged-signature.stderr.txt")
    Require ($negative -cmatch 'DOES NOT VERIFY' -and $negative -cmatch 'APK integrity check failed' -and $negative -cmatch 'digest mismatch') 'Tampered signed content was not rejected for the expected integrity reason.'
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null
    $reader=[Xml.XmlReader]::Create("$directory/$name-manifest.stdout.txt",$settings)
    try{$manifest=[Xml.XmlDocument]::new();$manifest.XmlResolver=$null;$manifest.Load($reader)}finally{$reader.Dispose()}
    $ns='http://schemas.android.com/apk/res/android'
    Require ($manifest.DocumentElement.Name -ceq 'manifest' -and $manifest.DocumentElement.GetAttribute('package') -ceq 'kotlinxmlsigner.ecengineconsumer') 'Unexpected actual manifest package.'
    $sdk=$manifest.SelectSingleNode('/manifest/uses-sdk')
    Require ($sdk.GetAttribute('minSdkVersion',$ns) -ceq '30' -and $sdk.GetAttribute('targetSdkVersion',$ns) -ceq '37') 'Wrong actual Android SDK contract.'
    $app=$manifest.SelectSingleNode('/manifest/application')
    Require ($app.GetAttribute('allowBackup',$ns) -ceq 'false' -and $app.GetAttribute('usesCleartextTraffic',$ns) -ceq 'false') 'Unexpected fixture application protection flags.'
    $isDebug=$app.GetAttribute('debuggable',$ns) -ceq 'true'
    Require ($isDebug -eq ($name -ceq 'debug')) 'Actual APK debug condition differs.'
    Require ($manifest.GetElementsByTagName('uses-permission').Count -eq 0) 'Unexpected application permission.'
    $instrumentation=@($manifest.GetElementsByTagName('instrumentation'))
    Require ($instrumentation.Count -eq 1 -and $instrumentation[0].GetAttribute('name',$ns) -ceq $entryPoint -and $instrumentation[0].GetAttribute('targetPackage',$ns) -ceq 'kotlinxmlsigner.ecengineconsumer') 'Unexpected framework entry point.'
    $classes=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $duplicates=@()
    foreach($dex in $variant.dex){
        $text=[IO.File]::ReadAllText("$directory/$name-$($dex.name).stdout.txt")
        $descriptors=@([regex]::Matches($text,"(?m)^\s*Class descriptor\s*:\s*'([^']+)'\r?$"))
        Require ($descriptors.Count -gt 0) 'Native DEX tool emitted no classes.'
        foreach($descriptor in $descriptors){if(!$classes.Add($descriptor.Groups[1].Value)){$duplicates+=$descriptor.Groups[1].Value}}
    }
    Require ($duplicates.Count -eq 0) 'Duplicate class definitions in APK DEX files.'
    Require ($classes.Contains('L'+$entryPoint.Replace('.','/')+';')) 'Framework entry point absent from actual DEX.'
    Require (@($classes|Where-Object {$_ -cmatch '^L(?:org/bouncycastle|com/madgag/spongycastle)/'}).Count -eq 0) 'Forbidden crypto namespace in actual DEX.'
    $classNames=@($classes|Sort-Object)
    [IO.File]::WriteAllText("$directory/$name-class-inventory.json",(@{variant=$name;count=$classNames.Count;descriptors=$classNames;duplicates=0}|ConvertTo-Json -Depth 8)+"`n",[Text.UTF8Encoding]::new($false))
    @{variant=$name;apk=@{path=$variant.apk;sha256=$variant.apkSha256};signatureVerified=$true;tamperedSignedContentRejected=$true;manifest=(Record "$directory/$name-manifest.stdout.txt");minSdk=30;targetSdk=37;debuggable=$isDebug;dexFiles=$variant.dex.Count;classCount=$classes.Count;duplicateClasses=0;entryPointPresent=$true;forbiddenNamedCryptoClasses=0;inventory=(Record "$directory/$name-class-inventory.json")}
})
$mappingPath=$plan.mappingPath
$mapping=[IO.File]::ReadAllText($mappingPath)
$renames=@([regex]::Matches($mapping,'(?m)^(kotlinxmlsigner\.internal\.[^ ]+) -> ([^:]+):\r?$')|Where-Object {$_.Groups[1].Value -cne $_.Groups[2].Value})
Require ($renames.Count -gt 0) 'No actual internal product class renaming observed from R8.'
$result=@{schema='ecdsa-android-sdk-inspection-readback-v1';passed=$true;nativeOperations=$native.Count;variants=$variants;r8Mapping=(Record $mappingPath);internalProductClassRenames=$renames.Count;rawToR8ClassBijection='NOT_CLAIMED';manifestAndSdkSignatureAreNotAndroidExecution=$true;localAnalyzerExceptionStillRequired=$true;androidExecution='NEX';releaseQualified=$false;plan=(Record "$root/inspection-plan.json");nativeResults=(Record "$directory/native-results.json");terminal=(Record "$directory/terminal.json")}
if ($plan.profile -ceq 'Detached') { $result.profile='Detached';$result.parentController=(Record $ParentControllerReceipt);$result.actualParentNativeIdentityVerified=$true }
if ($plan.profile -ceq 'MultiReference') { $result.profile='MultiReference';$result.parentController=(Record $ParentControllerReceipt);$result.actualParentNativeIdentityVerified=$true }
[IO.File]::WriteAllText("$directory/assessment.json",($result|ConvertTo-Json -Depth 25)+"`n",[Text.UTF8Encoding]::new($false))
$result|ConvertTo-Json -Depth 25

