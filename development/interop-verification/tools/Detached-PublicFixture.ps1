# Public test-data declarations only. No approval, private-key input or XML capture is accepted.
function Require-DetachedPublicFixture([bool]$Condition,[string]$Code) { if(!$Condition){throw $Code} }
function Get-DetachedPublicFixtureRoles {
    return @('EC_256_01','EC_384_01','EC_521_01','RSA_2048_01','EC_256_02','RSA_2048_02','EC_256_03')
}
function Get-DetachedPublicFixtureRecord([string]$Path,[long]$Maximum=16384) {
    Require-DetachedPublicFixture ([IO.Path]::IsPathFullyQualified($Path)) 'DETACHED_PUBLIC_FIXTURE_ABSOLUTE_PATH'
    $file=Get-Item -LiteralPath $Path -Force
    Require-DetachedPublicFixture ($file -is [IO.FileInfo] -and $file.Length -gt 0 -and $file.Length -le $Maximum) 'DETACHED_PUBLIC_FIXTURE_FILE_BOUNDS'
    $item=$file
    while($null -ne $item){Require-DetachedPublicFixture (!( $item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'DETACHED_PUBLIC_FIXTURE_REPARSE';$item=if($item -is [IO.FileInfo]){$item.Directory}else{$item.Parent}}
    return @{path=$file.FullName;bytes=$file.Length;sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
}
function Read-DetachedPublicFixtureText([string]$Path) {
    $bytes=[IO.File]::ReadAllBytes($Path)
    Require-DetachedPublicFixture (@($bytes|Where-Object {$_ -gt 127 -or ($_ -lt 32 -and $_ -notin @(9,10))}).Count -eq 0) 'DETACHED_PUBLIC_FIXTURE_ASCII_LF'
    $text=[Text.Encoding]::ASCII.GetString($bytes)
    Require-DetachedPublicFixture ($text.EndsWith("`n",[StringComparison]::Ordinal) -and !$text.EndsWith("`n`n",[StringComparison]::Ordinal)) 'DETACHED_PUBLIC_FIXTURE_TERMINAL_LF'
    return $text
}
function Read-DetachedPublicFixtureDeclaration([string]$Path,[string]$ExpectedSha256) {
    $record=Get-DetachedPublicFixtureRecord $Path
    Require-DetachedPublicFixture ($ExpectedSha256 -cmatch '^[a-f0-9]{64}$' -and $record.sha256 -ceq $ExpectedSha256) 'DETACHED_PUBLIC_FIXTURE_DECLARATION_PIN'
    $text=Read-DetachedPublicFixtureText $record.path
    Require-DetachedPublicFixture ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($text))).ToLowerInvariant() -ceq $record.sha256) 'DETACHED_PUBLIC_FIXTURE_SNAPSHOT_PIN'
    $lines=@($text.Substring(0,$text.Length-1).Split("`n",[StringSplitOptions]::None))
    Require-DetachedPublicFixture ($lines.Count -eq 9 -and $lines[0] -ceq 'kxs-detached-public-fixture-v2') 'DETACHED_PUBLIC_FIXTURE_SCHEMA'
    $source=$lines[1].Split("`t")
    Require-DetachedPublicFixture ($source.Count -eq 2 -and $source[0] -ceq 'sourceSyntheticManifestSha256' -and $source[1] -cmatch '^[a-f0-9]{64}$') 'DETACHED_PUBLIC_FIXTURE_SOURCE_MANIFEST'
    $roles=@(Get-DetachedPublicFixtureRoles);$hashes=@{};$keys=@();$seenHashes=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for($index=0;$index -lt 7;$index++){
        $fields=$lines[$index+2].Split("`t",[StringSplitOptions]::None)
        Require-DetachedPublicFixture ($fields.Count -eq 7 -and $fields[0] -ceq $roles[$index]) 'DETACHED_PUBLIC_FIXTURE_ROLE_ORDER'
        $parts=$roles[$index].Split('_');$algorithm=$parts[0];$bits=[int]$parts[1];$curve=if($algorithm -ceq 'EC'){'secp'+$bits+'r1'}else{'NONE'}
        Require-DetachedPublicFixture ($fields[1] -ceq $algorithm -and $fields[2] -ceq [string]$bits -and $fields[3] -ceq $curve -and $fields[4] -cmatch '^[1-9][0-9]{0,3}$' -and [int]$fields[4] -le 8192 -and $fields[5] -cmatch '^[a-f0-9]{64}$' -and $fields[6] -cmatch '^[A-Za-z0-9+/]+={0,2}$') 'DETACHED_PUBLIC_FIXTURE_RECIPE'
        $encoded=[Convert]::FromBase64String($fields[6])
        Require-DetachedPublicFixture ($encoded.Length -eq [int]$fields[4] -and [Convert]::ToBase64String($encoded) -ceq $fields[6] -and [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($encoded)).ToLowerInvariant() -ceq $fields[5]) 'DETACHED_PUBLIC_FIXTURE_SPKI_BYTES'
        Require-DetachedPublicFixture ($seenHashes.Add($fields[5])) 'DETACHED_PUBLIC_FIXTURE_DISTINCT_KEYS'
        $hashes.Add($fields[0],$fields[5]);$keys+=@{id=$fields[0];algorithm=$algorithm;bits=$bits;curve=$curve;bytes=$encoded.Length;sha256=$fields[5]}
    }
    Require-DetachedPublicFixture ((Get-DetachedPublicFixtureRecord $record.path).sha256 -ceq $record.sha256) 'DETACHED_PUBLIC_FIXTURE_CHANGED_DURING_READ'
    return @{record=$record;sourceSyntheticManifestSha256=$source[1];publicKeyHashes=$hashes;keys=$keys;scope='PUBLIC_TEST_DATA_ONLY_NOT_EXECUTION_APPROVAL'}
}
function Write-DetachedPublicFixtureDeclaration([string]$KeyManifest,[string]$ExpectedKeyManifestSha256,[string]$Destination) {
    $manifest=Get-DetachedPublicFixtureRecord $KeyManifest
    Require-DetachedPublicFixture ($manifest.sha256 -ceq $ExpectedKeyManifestSha256 -and [IO.Path]::GetFileName($manifest.path) -ceq 'SYNTHETIC-KEYS.tsv') 'DETACHED_PUBLIC_FIXTURE_SOURCE_PIN'
    $text=Read-DetachedPublicFixtureText $manifest.path
    Require-DetachedPublicFixture ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($text))).ToLowerInvariant() -ceq $manifest.sha256) 'DETACHED_PUBLIC_FIXTURE_SOURCE_SNAPSHOT_PIN'
    $rows=@($text.Substring(0,$text.Length-1).Split("`n",[StringSplitOptions]::None));$roles=@(Get-DetachedPublicFixtureRoles)
    Require-DetachedPublicFixture ($rows.Count -eq 7) 'DETACHED_PUBLIC_FIXTURE_SOURCE_ROWS'
    $lines=@('kxs-detached-public-fixture-v2',('sourceSyntheticManifestSha256'+"`t"+$manifest.sha256));$records=@($manifest)
    for($index=0;$index -lt 7;$index++){
        $fields=$rows[$index].Split("`t",[StringSplitOptions]::None);$parts=$roles[$index].Split('_');$bits=[int]$parts[1];$curve=if($parts[0] -ceq 'EC'){'secp'+$bits+'r1'}else{'NONE'}
        Require-DetachedPublicFixture ($fields.Count -eq 5 -and $fields[0] -ceq $roles[$index] -and $fields[1] -ceq $parts[0] -and $fields[2] -ceq [string]$bits -and $fields[3] -cmatch '^[a-f0-9]{64}$' -and $fields[4] -cmatch '^[a-f0-9]{64}$') 'DETACHED_PUBLIC_FIXTURE_SOURCE_ROLE'
        $public=Get-DetachedPublicFixtureRecord (Join-Path (Split-Path -Parent $manifest.path) ($roles[$index]+'.public.x509')) 8192
        Require-DetachedPublicFixture ($public.sha256 -ceq $fields[3]) 'DETACHED_PUBLIC_FIXTURE_SOURCE_PUBLIC_HASH'
        $encoded=[IO.File]::ReadAllBytes($public.path);$records+=@($public)
        $lines+=(@($roles[$index],$parts[0],[string]$bits,$curve,[string]$public.bytes,$public.sha256,[Convert]::ToBase64String($encoded)) -join "`t")
    }
    foreach($bound in $records){$actual=Get-DetachedPublicFixtureRecord $bound.path;Require-DetachedPublicFixture ($actual.sha256 -ceq $bound.sha256 -and $actual.bytes -eq $bound.bytes) 'DETACHED_PUBLIC_FIXTURE_SOURCE_CHANGED'}
    Require-DetachedPublicFixture ([IO.Path]::IsPathFullyQualified($Destination) -and !(Test-Path -LiteralPath $Destination)) 'DETACHED_PUBLIC_FIXTURE_NEW_OUTPUT'
    $parent=Get-Item -LiteralPath (Split-Path -Parent $Destination) -Force
    while($null -ne $parent){Require-DetachedPublicFixture (!( $parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'DETACHED_PUBLIC_FIXTURE_REPARSE';$parent=$parent.Parent}
    $stream=[IO.File]::Open($Destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$stream.Write([Text.Encoding]::ASCII.GetBytes(($lines -join "`n")+"`n"))}finally{$stream.Dispose()}
    $record=Get-DetachedPublicFixtureRecord $Destination
    $result=Read-DetachedPublicFixtureDeclaration $record.path $record.sha256
    $result.sourceBindings=$records;$result.privateKeyFilesRead=0;$result.nativeProcessesStarted=0
    return $result
}
