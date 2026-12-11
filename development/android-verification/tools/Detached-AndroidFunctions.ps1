# Identical host/Android accounting guard; constructors are never signature operations.
function Assert-DetachedAtomicAccounting($Matrix) {
    $changed = @('DD142','DD148','DD149','DD151','DD152','DD168','DD170','DD172')
    $expected = @{signatureOperationsHost=290;signatureOperationsAndroid=292;explicitConstructorChecks=3;constructorChecksExcludedFromSignatureOperations=$true;implicitConfigurationConstructionNotCounted=$true;hostResolverCalls=125;hostDeliveries=118;androidResolverCalls=126;androidDeliveries=119;addedSignatureOperations=13;addedVerificationOperations=12;addedCreationOperations=1}
    $matrixKeys=if($Matrix -is [Collections.IDictionary]){@($Matrix.psbase.Keys)}else{@($Matrix.PSObject.Properties.Name)}
    if(@('operationAccounting','sharedRows','compoundRows')|Where-Object {$_ -cnotin $matrixKeys}){throw 'DETACHED_ATOMIC_ACCOUNTING'}
    $account = $Matrix.operationAccounting
    $keys = if($account -is [Collections.IDictionary]){@($account.psbase.Keys)}else{@($account.PSObject.Properties.Name)}
    if($keys.Count -ne $expected.Count -or @($keys | Where-Object {$_ -cnotin $expected.Keys}).Count -ne 0){throw 'DETACHED_ATOMIC_ACCOUNTING'}
    foreach($key in $expected.Keys){
        $actual=$account.($key)
        if($expected[$key] -is [bool]){if($actual -isnot [bool] -or $actual -ne $expected[$key]){throw 'DETACHED_ATOMIC_ACCOUNTING'}}
        elseif(($actual -isnot [int] -and $actual -isnot [long]) -or $actual -ne $expected[$key]){throw 'DETACHED_ATOMIC_ACCOUNTING'}
    }
    $rows=@($Matrix.sharedRows)
    if($rows.Count -ne 192){throw 'DETACHED_ATOMIC_ACCOUNTING'}
    foreach($row in $rows){
        $rowKeys=if($row -is [Collections.IDictionary]){@($row.psbase.Keys)}else{@($row.PSObject.Properties.Name)}
        if(@('id','operations','resolverCalls','deliveries','explicitConstructorChecks')|Where-Object {$_ -cnotin $rowKeys}){throw 'DETACHED_ATOMIC_ACCOUNTING'}
        $constructors=$row.explicitConstructorChecks
        if(($constructors -isnot [int] -and $constructors -isnot [long]) -or $constructors -ne $(if($row.id -ceq 'DD170'){3}else{0})){throw 'DETACHED_ATOMIC_ACCOUNTING'}
        if($row.id -cnotin $changed){if('atomicProbes' -cin $rowKeys -or 'expectedDetails' -cin $rowKeys){throw 'DETACHED_ATOMIC_ACCOUNTING'};continue}
        if('atomicProbes' -cnotin $rowKeys -or 'expectedDetails' -cnotin $rowKeys){throw 'DETACHED_ATOMIC_ACCOUNTING'}
        $probes=@($row.atomicProbes);$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach($probe in $probes){
            $probeKeys=if($probe -is [Collections.IDictionary]){@($probe.psbase.Keys)}else{@($probe.PSObject.Properties.Name)}
            if($probeKeys.Count -ne 5 -or @($probeKeys|Where-Object {$_ -cnotin @('id','kind','expected','resolverCalls','deliveries')}).Count -ne 0){throw 'DETACHED_ATOMIC_ACCOUNTING'}
            if($probe.id -isnot [string] -or !$seen.Add($probe.id) -or $probe.kind -cnotin @('CREATE','VERIFY','CONSTRUCTOR') -or $probe.expected -isnot [string]){throw 'DETACHED_ATOMIC_ACCOUNTING'}
            foreach($name in @('resolverCalls','deliveries')){if(($probe.($name) -isnot [int] -and $probe.($name) -isnot [long]) -or $probe.($name) -lt 0){throw 'DETACHED_ATOMIC_ACCOUNTING'}}
            if($probe.kind -ceq 'CONSTRUCTOR' -and ($probe.expected -cne 'IllegalArgumentException' -or $probe.resolverCalls -ne 0 -or $probe.deliveries -ne 0)){throw 'DETACHED_ATOMIC_ACCOUNTING'}
        }
        if(@($probes|Where-Object kind -CNE 'CONSTRUCTOR').Count -ne $row.operations -or @($probes|Where-Object kind -CEQ 'CONSTRUCTOR').Count -ne $constructors -or ($probes.resolverCalls|Measure-Object -Sum).Sum -ne $row.resolverCalls -or ($probes.deliveries|Measure-Object -Sum).Sum -ne $row.deliveries){throw 'DETACHED_ATOMIC_ACCOUNTING'}
        $details=@($probes|ForEach-Object {$_.id+'='+$_.expected})
        $compound=@($probes|ForEach-Object {$_.kind+' '+$_.id+' => '+$_.expected+'; resolverCalls='+$_.resolverCalls+'; deliveries='+$_.deliveries})
        if(($details -join '|') -cne (@($row.expectedDetails) -join '|') -or ($compound -join '|') -cne (@($Matrix.compoundRows.($row.id)) -join '|')){throw 'DETACHED_ATOMIC_ACCOUNTING'}
    }
    if(($rows.operations|Measure-Object -Sum).Sum -ne 290 -or ($rows.explicitConstructorChecks|Measure-Object -Sum).Sum -ne 3 -or ($rows.resolverCalls|Measure-Object -Sum).Sum -ne 125 -or ($rows.deliveries|Measure-Object -Sum).Sum -ne 118 -or 290+$rows[191].android.operations -ne 292){throw 'DETACHED_ATOMIC_ACCOUNTING'}
}
function Get-DetachedExplicitConstructorChecks($Rows) {
    $selected=@($Rows|Where-Object id -CEQ 'DD170')
    if($selected.Count -ne 1){throw 'DETACHED_EXPLICIT_CONSTRUCTOR_CHECKS'}
    $details=($selected[0].details -join '|').Split([char]124)
    foreach($value in @('NEGATIVE_RESOURCE_STORAGE=IllegalArgumentException','NEGATIVE_RESOURCE_DIGEST_WORK=IllegalArgumentException','NEGATIVE_RESOURCE_RESOLVER_CALLS=IllegalArgumentException')){
        if(@($details|Where-Object {$_ -ceq $value}).Count -ne 1){throw 'DETACHED_EXPLICIT_CONSTRUCTOR_CHECKS'}
    }
    return 3
}
# Read-only Detached Android admission primitives. No native tool execution.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/Assert-DetachedQualificationRoot.ps1"
function Assert-Dd([bool]$Condition,[string]$Code) { if (!$Condition) { throw $Code } }
function Test-DdTrue($Value) { $Value -is [bool] -and $Value }
function Test-DdFalse($Value) { $Value -is [bool] -and !$Value }
function Test-DdInteger($Value) { $Value -is [int] -or $Value -is [long] }
function Get-DdHash([byte[]]$Bytes) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant() }
function Assert-DdMembers($Value,[string[]]$Names,[string]$Code) {
    Assert-Dd ($Value -is [Collections.IDictionary] -and $Value.psbase.Count -eq $Names.Count -and @($Value.psbase.Keys | Where-Object { $_ -cnotin $Names }).Count -eq 0) $Code
}
function Assert-DdJsonUnique($Element) {
    if ($Element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($property in $Element.EnumerateObject()) { Assert-Dd ($seen.Add($property.Name)) 'DD_JSON_DUPLICATE'; Assert-DdJsonUnique $property.Value }
    } elseif ($Element.ValueKind -eq [Text.Json.JsonValueKind]::Array) { foreach ($value in $Element.EnumerateArray()) { Assert-DdJsonUnique $value } }
}
function ConvertFrom-DdJson([string]$Text) {
    $document=[Text.Json.JsonDocument]::Parse($Text)
    try { Assert-DdJsonUnique $document.RootElement } finally { $document.Dispose() }
    ConvertFrom-Json -InputObject $Text -AsHashtable -DateKind String
}
function Read-DdJson([string]$Path) {
    Assert-DetachedNoReparse $Path
    $item=Get-Item -LiteralPath $Path
    Assert-Dd (!$item.PSIsContainer -and $item.Length -le 2097152) 'DD_JSON_BOUND'
    $text=[Text.UTF8Encoding]::new($false,$true).GetString([IO.File]::ReadAllBytes($item.FullName))
    Assert-Dd (!$text.StartsWith([string][char]0xfeff,[StringComparison]::Ordinal)) 'DD_UTF8_BOM'
    ConvertFrom-DdJson $text
}
function Get-DdExpectedRows($Matrix,[string]$Platform) {
    Assert-Dd ($Matrix.schema -ceq 'kxs-detached-predeclared-matrix-v1' -and $Matrix.id -ceq 'detached-public192-v1' -and $Matrix.executionState -ceq 'NOT_EXECUTED' -and @($Matrix.sharedRows).Count -eq 192) 'DD_MATRIX'
    Assert-DetachedAtomicAccounting $Matrix
    $rows=@(for ($index=0;$index -lt 192;$index++) {
        $value=$Matrix.sharedRows[$index];$id='DD'+($index+1).ToString('D3')
        Assert-Dd ($value.id -ceq $id) 'DD_MATRIX_ID'
        $selected=if ($Platform -ceq 'ANDROID' -and $id -ceq 'DD192') { $value.android } else { $value }
        $keys=if($value -is [Collections.IDictionary]){@($value.psbase.Keys)}else{@($value.PSObject.Properties.Name)}
        $details=if('expectedDetails' -cin $keys){@($value.expectedDetails)}else{$null}
        @{id=$id;status=$selected.expectedStatus;observation=$selected.observation;operations=$selected.operations;resolverCalls=$selected.resolverCalls;deliveries=$selected.deliveries;expectedDetails=$details;explicitConstructorChecks=$value.explicitConstructorChecks}
    })
    Assert-Dd (@($rows | Where-Object status -CEQ 'NOT_EXECUTED').Count -eq $(if($Platform -ceq 'HOST'){1}else{0})) 'DD_PLATFORM_NEX'
    ,$rows
}
function Assert-DdPrivateWorkerDetails($Details,[string]$Code='DD_PRIVATE_WORKER_WITNESS') {
    Assert-Dd ($Details -is [Array] -and $Details.Count -eq 6 -and ($Details -join '|') -ceq 'ENTRY_MAIN=true|PRIVATE_METADATA_WORKER=true|RESUMED_MAIN=true|PRIVATE_READS=1|EXPORT_READS=0|SAME_CANCELLATION=true') $Code
}
function Assert-DdWire([string]$Text,$Expected,[string]$Platform) {
    Assert-Dd ($Text.EndsWith("`n",[StringComparison]::Ordinal) -and !$Text.Contains("`r")) 'DD_WIRE_ENCODING'
    $lines=$Text.Substring(0,$Text.Length-1).Split([char]10)
    Assert-Dd ($lines.Count -eq 192) 'DD_ROWS_COUNT'
    $rows=@(for($index=0;$index -lt 192;$index++) {
        $parts=$lines[$index].Split([char]9);$plan=$Expected[$index]
        Assert-Dd ($parts.Count -eq 7 -and $parts[0] -ceq $plan.id) 'DD_ROW_ID'
        Assert-Dd ($parts[1] -ceq $plan.status) 'DD_ROW_STATUS'
        Assert-Dd ($parts[2] -ceq $plan.observation) 'DD_ROW_OBSERVATION'
        foreach($pair in @(@(3,'operations'),@(4,'resolverCalls'),@(5,'deliveries'))) { Assert-Dd ($parts[$pair[0]] -ceq [string]$plan[$pair[1]]) 'DD_ROW_COUNTS' }
        $details=if($parts[6].Length -eq 0){@()}else{@($parts[6].Split([char]124))}
        if($null -ne $plan.expectedDetails){Assert-Dd (($details -join '|') -ceq (@($plan.expectedDetails) -join '|')) 'DD_ROW_DETAILS'}
        if($plan.id -ceq 'DD185') { Assert-DdPrivateWorkerDetails $details }
        if($plan.id -ceq 'DD190') { Assert-Dd ($parts[6] -cmatch ('^'+$(if($Platform -ceq 'HOST'){'HOST_MAIN_SURROGATE'}else{'ANDROID_MAIN'})+'[|]ENTRY_MAIN=true[|]RESUMED_MAIN=true[|]PUBLIC_READS=[1-9][0-9]*$')) 'DD_MAIN' }
        if($plan.id -ceq 'DD191') { Assert-Dd ($parts[6] -ceq ($(if($Platform -ceq 'HOST'){'HOST_MAIN_SURROGATE'}else{'ANDROID_MAIN'})+'|CANCELLED=true|HEARTBEAT=1')) 'DD_CANCELLATION' }
        @{id=$parts[0];status=$parts[1];observation=$parts[2];operations=[int]$parts[3];resolverCalls=[int]$parts[4];deliveries=[int]$parts[5];details=$details}
    })
    ,$rows
}
function Read-DdEncoded($Value,[int]$Maximum,[string]$Code) {
    Assert-DdMembers $Value @('encoding','bytes','sha256','base64') $Code
    Assert-Dd ($Value.encoding -ceq 'UTF8_BASE64' -and (Test-DdInteger $Value.bytes) -and $Value.bytes -gt 0 -and $Value.bytes -le $Maximum -and $Value.base64 -is [string] -and $Value.base64.Length -le (($Maximum+2)*2)) $Code
    try { $bytes=[Convert]::FromBase64String($Value.base64) } catch { throw $Code }
    Assert-Dd ($bytes.Length -eq $Value.bytes -and (Get-DdHash $bytes) -ceq $Value.sha256 -and [Convert]::ToBase64String($bytes) -ceq $Value.base64) $Code
    [Text.UTF8Encoding]::new($false,$true).GetString($bytes)
}
function Assert-DdHostArgumentFile($LaunchArguments,$BoundArgumentFile) {
    Assert-Dd ($LaunchArguments -is [Array] -and $LaunchArguments.Count -eq 1 -and $LaunchArguments[0] -is [string]) 'DD_HOST_NATIVE_ARGUMENTS'
    $argument=$LaunchArguments[0]
    Assert-Dd ($argument.StartsWith('@',[StringComparison]::Ordinal) -and $argument.Length -gt 1) 'DD_HOST_NATIVE_ARGUMENTS'
    $path=$argument.Substring(1)
    Assert-Dd ($path -cmatch '^[A-Za-z]:[\\/]' -and !$path.Contains('@') -and [IO.Path]::IsPathFullyQualified($path)) 'DD_HOST_NATIVE_ARGUMENTS'
    Assert-DetachedBoundFile $BoundArgumentFile
    Assert-Dd ($BoundArgumentFile.path -cmatch '^[A-Za-z]:[\\/]') 'DD_HOST_NATIVE_ARGUMENTS'
    try { $full=[IO.Path]::GetFullPath($path);$expected=[IO.Path]::GetFullPath($BoundArgumentFile.path) } catch { throw 'DD_HOST_NATIVE_ARGUMENTS' }
    Assert-Dd ([string]::Equals($full,$expected,[StringComparison]::OrdinalIgnoreCase)) 'DD_HOST_NATIVE_ARGUMENTS'
}
function Get-DdContext([string]$PreparedInputs) {
    $prepared=Read-DdJson $PreparedInputs
    Assert-Dd ($prepared.profile -ceq 'Detached') 'DD_PREPARATION_PROFILE'
    $build=Split-Path -Parent ([IO.Path]::GetFullPath($PreparedInputs))
    $null=Assert-DetachedQualificationRoot $build
    Assert-Dd ((Test-DdFalse $prepared.friendCoreAllowed) -and $prepared.sources.Count -eq 29 -and $prepared.assets.Count -eq 23) 'DD_PREPARATION_PROFILE'
    foreach($record in @($prepared.runtimeBinding)+@($prepared.hostBinding.Values | Where-Object { $_ -is [Collections.IDictionary] -and $_.Contains('path') })+@($prepared.assets)) { Assert-DetachedBoundFile $record }
    $binding=Read-DdJson $prepared.runtimeBinding.path
    Assert-Dd ($binding.schema -ceq 'detached-android-runtime-v1' -and $binding.profile -ceq 'Detached') 'DD_PREPARATION_BINDING'
    $assetMap=@{};foreach($asset in $prepared.assets){Assert-Dd (!$assetMap.ContainsKey($asset.asset)) 'DD_ASSET_DUPLICATE';$assetMap[$asset.asset]=$asset}
    $matrix=Read-DdJson $assetMap['detached/matrix.json'].path
    Assert-Dd ($assetMap['detached/matrix.json'].sha256 -ceq '30e9e61a631b1afa5badbcddc381ce4411f6e4e14da98c5842ee036efba67c4b' -and $binding.matrixSha256 -ceq $assetMap['detached/matrix.json'].sha256) 'DD_MATRIX'
    $hostExpected=Get-DdExpectedRows $matrix 'HOST'
    $hostText=[Text.UTF8Encoding]::new($false,$true).GetString([IO.File]::ReadAllBytes($prepared.hostBinding.observations.path)).Replace("`r`n","`n")
    $hostRows=Assert-DdWire $hostText $hostExpected 'HOST'
    Assert-Dd ($prepared.hostBinding.observations.sha256 -ceq $binding.hostObservationsSha256 -and $assetMap['detached/host-observations.tsv'].sha256 -ceq $binding.hostObservationsSha256 -and $prepared.hostBinding.classesJar.sha256 -ceq $binding.classesJarSha256 -and $binding.classesJarSha256 -ceq $prepared.friendClassesJarSha256 -and $prepared.hostBinding.sharedSourceManifest.sha256 -ceq $binding.sharedSourceManifestSha256) 'DD_PREPARATION_BINDING'
    $controller=Read-DdJson $prepared.hostBinding.controller.path;$launch=Read-DdJson $prepared.hostBinding.launch.path
    Assert-Dd ((Test-DdTrue $controller.passed) -and (Test-DdTrue $controller.exited) -and (Test-DdFalse $controller.timedOut) -and $controller.nativeExit -eq 0 -and $controller.pid -gt 0 -and $controller.pid -eq $launch.pid -and @($controller.warnings).Count -eq 0) 'DD_HOST_NATIVE_IDENTITY'
    $nativeRoot=Split-Path -Parent $prepared.hostBinding.controller.path
    Assert-Dd ([IO.File]::ReadAllText((Join-Path $nativeRoot 'stdout.log')) -ceq $controller.stdout -and [IO.File]::ReadAllText((Join-Path $nativeRoot 'stderr.log')) -ceq $controller.stderr -and $controller.stdout.TrimEnd([char]13,[char]10) -ceq 'DETACHED_HOST_REQUIRED191_PASS_ROW192_KEYSTORE_NEX') 'DD_HOST_NATIVE_STREAMS'
    Assert-DdHostArgumentFile $launch.arguments $prepared.hostBinding.argumentFile
    $hostInputs=Read-DdJson $prepared.hostBinding.inputs.path
    Assert-Dd ($hostInputs.schema -ceq 'kxs-detached-behavior-inputs-v1' -and (Test-DdTrue $hostInputs.compileNoFriend) -and @($hostInputs.sourceRecords).Count -eq 24 -and @($hostInputs.runtimeJars).Count -eq 7 -and $hostInputs.productJar.sha256 -ceq $binding.classesJarSha256) 'DD_HOST_COMPILER'
    foreach($record in @($hostInputs.sourceRecords)+@($hostInputs.outputFiles)+@($hostInputs.runtimeJars)+@($hostInputs.productJar,$hostInputs.sourceManifest)){Assert-DetachedBoundFile $record}
    $arguments=@(foreach($line in [IO.File]::ReadAllLines($prepared.hostBinding.argumentFile.path)) {
        Assert-Dd ($line -cmatch '^"(?:[^"\\]|\\[\\"])*"$') 'DD_HOST_NATIVE_ARGUMENTS'
        $line.Substring(1,$line.Length-2).Replace('\"','"').Replace('\\','\')
    })
    Assert-Dd ($arguments.Count -eq 8 -and $arguments[0] -ceq '-Xmx512m' -and $arguments[1] -ceq '-XX:ActiveProcessorCount=1' -and $arguments[2] -ceq '-cp' -and $arguments[4] -ceq 'kotlinxmlsigner.privatefixtures.detached.DetachedHostProbe') 'DD_HOST_NATIVE_ARGUMENTS'
    $classpath=@($hostInputs.classDirectories)+@($hostInputs.productJar.path)+@($hostInputs.runtimeJars.path)
    Assert-Dd ($arguments[3] -ceq ($classpath -join [IO.Path]::PathSeparator) -and [IO.Path]::GetFullPath($arguments[6]) -ieq [IO.Path]::GetFullPath((Split-Path -Parent $prepared.hostBinding.observations.path))) 'DD_HOST_NATIVE_ARGUMENTS'
    foreach($mapping in $prepared.sourceOriginMap){
        if($mapping.origin.path -cmatch '[\\/]verification[\\/]src[\\/]detached[\\/]'){
            $matches=@($hostInputs.sourceRecords | Where-Object { [IO.Path]::GetFullPath($_.path) -ieq [IO.Path]::GetFullPath($mapping.origin.path) })
            Assert-Dd ($matches.Count -eq 1 -and $matches[0].sha256 -ceq $mapping.origin.sha256) 'DD_HOST_ANDROID_SOURCE_PARITY'
        }
    }
    $roles=@('EC_256_01','EC_384_01','EC_521_01','RSA_2048_01','EC_256_02','RSA_2048_02','EC_256_03')
    $keyManifest=$assetMap['paired/SYNTHETIC-KEYS.tsv'];Assert-Dd ($keyManifest.sha256 -ceq '21c3b0ac23aec9b8656d8fcbe281923455c6a9d057dd5c0d89b76edeff0ab8e2' -and $keyManifest.sha256 -ceq $binding.pairedKeyManifestSha256) 'DD_KEY_MANIFEST'
    $public=@{};$keyLines=[IO.File]::ReadAllLines($keyManifest.path);Assert-Dd ($keyLines.Count -eq 7) 'DD_KEY_MANIFEST'
    for($i=0;$i -lt 7;$i++){ $f=$keyLines[$i].Split([char]9);Assert-Dd ($f.Count -eq 5 -and $f[0] -ceq $roles[$i]) 'DD_KEY_MANIFEST';$public[$f[0]]=$f[3];foreach($pair in @(@('.public.x509',3),@('.SYNTHETIC.private.pk8',4))){Assert-Dd ($assetMap['paired/'+$f[0]+$pair[0]].sha256 -ceq $f[$pair[1]]) 'DD_KEY_MANIFEST'} }
    $usage=(@('manifestSha256'+[char]9+$keyManifest.sha256)+@($roles | ForEach-Object {'key'+[char]9+$_})) -join "`n";$usage+="`n"
    Assert-Dd ([IO.File]::ReadAllText($prepared.hostBinding.keyUsage.path).Replace("`r`n","`n") -ceq $usage) 'DD_KEY_USAGE'
    $suffix='src/main/kotlin/kotlinxmlsigner/creationandroid/AndroidFixtureDispatchers.kt'
    $dispatchers=@($prepared.sourceOriginMap.origin.path | Where-Object { $_.Replace('\','/').EndsWith($suffix,[StringComparison]::Ordinal) })
    Assert-Dd ($dispatchers.Count -eq 1) 'DD_TOOL_SOURCE_ROOT'
    $toolProjectRoot=$dispatchers[0].Substring(0,$dispatchers[0].Length-$suffix.Length).TrimEnd([char]47,[char]92)
    $toolRoot=Join-Path $toolProjectRoot 'tools'
    @{prepared=$prepared;build=$build;toolProjectRoot=$toolProjectRoot;toolRoot=$toolRoot;binding=$binding;matrix=$matrix;hostRows=$hostRows;expected=(Get-DdExpectedRows $matrix 'ANDROID');publicKeys=$public;usage=$usage;assets=$assetMap}
}
