param(
    [Parameter(Mandatory)][ValidateSet('api30-debug','api30-r8','api37-debug','api37-r8')][string]$Cell,
    [Parameter(Mandatory)][string]$PackagingReadback,
    [Parameter(Mandatory)][string]$SdkAssessment,
    [Parameter(Mandatory)][string]$OwnerFile,
    [Parameter(Mandatory)][string]$DestinationDirectory,
    [string]$PreparedInputs = "$PSScriptRoot/../build/consumer-inputs.json"
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/Owner.ps1"
$root = [IO.Path]::GetFullPath('..',$PSScriptRoot)
$build = Split-Path -Parent ([IO.Path]::GetFullPath($PreparedInputs))
$out = Assert-NewOutput $DestinationDirectory "$build/execution"
$prepared = Get-Content -LiteralPath $PreparedInputs -Raw | ConvertFrom-Json -AsHashtable -DateKind String
$isEnveloping = $prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Enveloping'
$isDetached = $prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Detached'
$isMultiReference = $prepared.ContainsKey('profile') -and $prepared.profile -ceq 'MultiReference'
$processQualificationRoot = if ($isEnveloping -or $isDetached -or $isMultiReference) { $build } else { $null }
$suite = if ($isMultiReference) { 'multireference' } elseif ($isDetached) { 'detached' } elseif ($isEnveloping) { 'enveloping' } else { 'ecdsaEngine' }
$entryPoint = if ($isMultiReference) { 'kotlinxmlsigner.multireferenceandroid.MultiReferenceInstrumentation' } elseif ($isDetached) { 'kotlinxmlsigner.detachedandroid.DetachedInstrumentation' } elseif ($isEnveloping) { 'kotlinxmlsigner.envelopingandroid.EnvelopingInstrumentation' } else { 'kotlinxmlsigner.ecengineandroid.EcdsaEngineInstrumentation' }
$packaging = Get-Content -LiteralPath $PackagingReadback -Raw | ConvertFrom-Json -AsHashtable -DateKind String
$sdk = Get-Content -LiteralPath $SdkAssessment -Raw | ConvertFrom-Json -AsHashtable -DateKind String
$owner = Get-Content -LiteralPath $OwnerFile -Raw | ConvertFrom-Json -AsHashtable -DateKind String
$api = if ($Cell.StartsWith('api30')) { 30 } else { 37 }
$variant = if ($Cell.EndsWith('debug')) { 'debug' } else { 'release' }
if (!$packaging.passed -or !$sdk.passed -or $owner.api -ne $api) { throw 'Current packaging, SDK assessment and matching owned AVD are required.' }
$apk = @($packaging.variants | Where-Object variant -CEQ $variant)
$inspected = @($sdk.variants | Where-Object variant -CEQ $variant)
if ($apk.Count -ne 1 -or $inspected.Count -ne 1 -or $apk[0].apk.sha256 -cne $inspected[0].apk.sha256) { throw 'SDK inspection does not bind the selected APK.' }
$null = Assert-Record $apk[0].apk $root; $null = Assert-Record $prepared.runtimeBinding $root
if ($prepared.runtimeBinding.sha256 -cne (Get-Sha256 $prepared.runtimeBinding.path)) { throw 'Current runtime binding changed.' }
$null = Assert-EmulatorOwner $owner
$adb = $owner.adb
[void][IO.Directory]::CreateDirectory($out)
function Invoke-Adb([string]$Name,[string[]]$AdbArguments) {
    $receipt = (& "$PSScriptRoot/Invoke-OwnedProcess.ps1" -QualificationRoot $processQualificationRoot -Executable $adb -Arguments $AdbArguments -WorkingDirectory $root -DestinationDirectory "$out/$Name" | Out-String) | ConvertFrom-Json -AsHashtable -DateKind String
    [IO.File]::ReadAllText($receipt.stdout.path)
}
function Check-Device([string]$Prefix) {
    $null = Assert-EmulatorOwner $owner
    if ((Invoke-Adb "$Prefix-state" @('-s',$owner.serial,'get-state')).Trim() -cne 'device') { throw 'Owned emulator is not ready.' }
    if ((Invoke-Adb "$Prefix-api" @('-s',$owner.serial,'shell','getprop','ro.build.version.sdk')).Trim() -cne [string]$api) { throw 'Actual API differs.' }
    if ((Invoke-Adb "$Prefix-abi" @('-s',$owner.serial,'shell','getprop','ro.product.cpu.abi')).Trim() -cne 'x86_64') { throw 'Actual ABI differs.' }
    $avd = (Invoke-Adb "$Prefix-avd" @('-s',$owner.serial,'emu','avd','name')) -split '\r?\n'
    if ($avd[0].TrimEnd([char]13) -cne $owner.avd) { throw 'Actual AVD differs.' }
}
Write-NewJson "$out/input-bindings.json" @{ cell = $Cell; owner = (Get-FileRecord $OwnerFile); packaging = (Get-FileRecord $PackagingReadback); sdk = (Get-FileRecord $SdkAssessment); prepared = (Get-FileRecord $PreparedInputs); apk = $apk[0].apk }
Check-Device 'before'
$install = Invoke-Adb 'install' @('-s',$owner.serial,'install','-r','-t','--no-incremental',$apk[0].apk.path)
if ($install -cnotmatch '(?m)^Success\r?$') { throw 'Install did not report success.' }
$null = Invoke-Adb 'instrument' @('-s',$owner.serial,'shell','am','instrument','-w','-r','-e','suite',$suite,'-e','cell',$Cell,'-e','expectedApkSha256',$apk[0].apk.sha256,'-e','expectedBindingSha256',$prepared.runtimeBinding.sha256,('kotlinxmlsigner.ecengineconsumer/'+$entryPoint))
Check-Device 'after'
$reportReader=if($isMultiReference){'Read-MultiReferenceInstrumentationReport.ps1'}else{'Read-InstrumentationReport.ps1'}
$transportRunner=if($isMultiReference){'Run-MultiReferenceTransportControls.ps1'}else{'Run-TransportControls.ps1'}
$readback = (& (Join-Path $PSScriptRoot $reportReader) -PreparedInputs $PreparedInputs -StdoutPath "$out/instrument/stdout.log" -Cell $Cell -ExpectedApkSha256 $apk[0].apk.sha256 -DestinationDirectory "$out/readback" | Out-String) | ConvertFrom-Json -AsHashtable -DateKind String
$negative = (& (Join-Path $PSScriptRoot $transportRunner) -PreparedInputs $PreparedInputs -ReportPath "$out/readback/reports.json" -Cell $Cell -ExpectedApkSha256 $apk[0].apk.sha256 -DestinationDirectory "$out/transport-controls" | Out-String) | ConvertFrom-Json -AsHashtable -DateKind String
$cellResult=@{ passed = $true; cell = $Cell; report = $readback; transportControls = $negative; ownerBeforeAndAfter = $true; actualAndroidExecution = $true; releaseQualified = $false }
if ($isDetached -or $isMultiReference) { $cellResult.nativeParentPid=$PID;$cellResult.nativeParentStartTicksUtc=(Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks }
Write-NewJson "$out/result.json" $cellResult
@{ passed = $true; cell = $Cell; result = (Get-FileRecord "$out/result.json") } | ConvertTo-Json -Depth 8
