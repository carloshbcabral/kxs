#requires -Version 7.6
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$script:AuditToolRoot=$PSScriptRoot
$script:AuditProject=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
. (Join-Path $PSScriptRoot '../detekt-source/Common.ps1')
. (Join-Path $PSScriptRoot '../detekt-source/Warning-Policy.ps1')
. (Join-Path $PSScriptRoot '../verification-runner/Checks.ps1')
function Require-Audit([bool]$Value,[string]$Message){if(!$Value){throw $Message}}
function Get-AuditRecord([string]$Path){$file=Get-Item -LiteralPath $Path;@{path=$file.FullName;bytes=$file.Length;sha256=(Get-ToolHash $file.FullName)}}
function Assert-AuditRecord($Record){Require-Audit ((Get-ToolHash $Record.path) -ceq $Record.sha256) ('Audit input changed: '+$Record.path);if($Record.Contains('bytes')){Require-Audit ((Get-Item -LiteralPath $Record.path).Length -eq $Record.bytes) 'Audit input length changed.'}}
function Save-AuditJson([string]$Path,$Value){Require-Audit (!(Test-Path -LiteralPath $Path)) 'Preserve the existing local audit artifact.';Write-ToolJson $Path $Value}
function Read-AuditJson([string]$Path){Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json -AsHashtable}
function Assert-AuditJdk([string]$JdkRoot){$release=[IO.File]::ReadAllText((Join-Path $JdkRoot 'release'));Require-Audit ($release -cmatch '(?m)^JAVA_VERSION="27"\r?$' -and $release -cmatch '(?m)^JAVA_RUNTIME_VERSION="27\+35"\r?$') 'Use the selected JDK27+35 toolchain.';foreach($name in @('java','javac','javap','jar')){Require-Audit (Test-Path -LiteralPath (Join-Path $JdkRoot ('bin/'+$name+'.exe')) -PathType Leaf) 'Selected JDK executable absent.'}}
function Get-AuditProductScope([string]$Name) {
    return Get-CoverageProductShape $Name
}
function Get-AuditProductSources([string]$SourceDirectory, $Producer, $Scope) {
    $sources = @(Get-CoreKotlinSources $SourceDirectory)
    Require-Audit ($sources.Count -eq $Scope.productSources -and $sources.Count -eq $Producer.sourceIdentity.Count) 'Product source population differs from the selected scope or producer.'
    $paths = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach ($source in $sources) { $paths.Add($source.name, $source.path) }
    foreach ($entry in $Producer.sourceIdentity) {
        $path = ''
        Require-Audit ($paths.Remove($entry.path, [ref]$path)) 'Source membership differs from the current producer export.'
        Require-Audit ((Get-ToolHash $path) -ceq $entry.sha256) 'Source bytes differ from the current producer export.'
    }
    return $sources
}
function Get-AuditEntryHash($Entry) {
    $stream = $Entry.Open()
    try { return [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($stream)) }
    finally { $stream.Dispose() }
}

function Assert-AuditProductArchives($Producer, $Scope) {
    $artifacts = $Producer.artifacts
    foreach ($record in @($artifacts.aar, $artifacts.classesJar, $artifacts.sourcesJar)) {
        Assert-AuditRecord $record
    }
    $aar = [IO.Compression.ZipFile]::OpenRead($artifacts.aar.path)
    try {
        $jars = @($aar.Entries | Where-Object FullName -CEQ 'classes.jar')
        Require-Audit ($jars.Count -eq 1 -and (Get-AuditEntryHash $jars[0]) -ceq $artifacts.classesJar.sha256) 'Packaged classes.jar differs from the producer export.'
    } finally { $aar.Dispose() }

    $classes = [IO.Compression.ZipFile]::OpenRead($artifacts.classesJar.path)
    try {
        $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($entry in $classes.Entries) {
            if (!$entry.FullName.EndsWith('.class', [StringComparison]::Ordinal)) { continue }
            Require-Audit ($entry.FullName -cmatch '^kotlinxmlsigner/.+\.class$') 'Class outside the protected product namespace.'
            Require-Audit ($names.Add($entry.FullName)) 'Duplicate protected product class.'
        }
        Require-Audit ($names.Count -eq $Scope.productClasses) 'Unexpected packaged product class count.'
    } finally { $classes.Dispose() }

    $expected = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach ($source in $Producer.sourceIdentity) { $expected.Add($source.path, $source.sha256) }
    $archive = [IO.Compression.ZipFile]::OpenRead($artifacts.sourcesJar.path)
    try {
        foreach ($entry in $archive.Entries) {
            if (!$entry.FullName.EndsWith('.kt', [StringComparison]::Ordinal)) { continue }
            $hash = ''
            Require-Audit ($expected.Remove($entry.FullName, [ref]$hash)) 'Unexpected or duplicate packaged Kotlin source.'
            Require-Audit ((Get-AuditEntryHash $entry) -ceq $hash) 'Packaged source bytes differ from the producer export.'
        }
        Require-Audit ($expected.Count -eq 0) 'Source archive is missing producer entries.'
    } finally { $archive.Dispose() }
}

function Assert-AuditPackage {
    $path=Join-Path $script:AuditToolRoot 'package-files.json'
    $package=Read-AuditJson $path
    $actual=@(Get-ChildItem -LiteralPath $script:AuditToolRoot -File -Recurse|Where-Object Name -CNE 'package-files.json'|ForEach-Object {[IO.Path]::GetRelativePath($script:AuditToolRoot,$_.FullName).Replace('\','/')})
    Require-Audit ($actual.Count -eq $package.files.Count -and @($actual|Sort-Object -Unique -CaseSensitive).Count -eq $actual.Count) 'Audit package membership differs.'
    foreach($file in $package.files){Require-Audit ($file.file -cin $actual) 'Audit package file missing.';Require-Audit ((Get-ToolHash (Assert-ToolPath $script:AuditToolRoot $file.file)) -ceq $file.sha256) 'Audit package bytes changed.'}
    foreach($file in $package.toolSources){Require-Audit ((Get-ToolHash (Assert-ToolPath $script:AuditProject $file.file)) -ceq $file.sha256) 'Shared audit tool source changed.'}
    return Get-ToolHash $path
}
function Get-AuditFingerprint([object[]]$Entries){
    Require-Audit ($Entries.Count -gt 0) 'Empty fingerprint input.'
    $map=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach($entry in $Entries){Require-Audit (![string]::IsNullOrWhiteSpace($entry.name) -and $entry.name.IndexOfAny([char[]]"`t`r`n\") -lt 0 -and !$map.ContainsKey($entry.name)) 'Unsafe or duplicate fingerprint name.';$map.Add($entry.name,(Get-ToolHash $entry.path))}
    $names=[Collections.Generic.List[string]]::new($map.Keys);$names.Sort([StringComparer]::Ordinal)
    $text=[Text.StringBuilder]::new();foreach($name in $names){[void]$text.Append($name).Append("`t").Append($map[$name]).Append("`n")}
    return [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData([Text.UTF8Encoding]::new($false).GetBytes($text.ToString())))
}
function Read-AuditTsv([string]$Path){
    $rows=@(foreach($line in [IO.File]::ReadLines($Path)){if($line -eq '' -or $line.StartsWith('#')){continue};$fields=$line.Split("`t");Require-Audit ($fields.Count -gt 1) 'Malformed audit TSV.';@{tag=$fields[0];values=@($fields|Select-Object -Skip 1|ForEach-Object {[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_))})}})
    return ,$rows
}
function Write-AuditManifest([string]$Path,[object[]]$Records){
    $rows=@($Records|ForEach-Object {'HASH'+"`t"+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.name))+"`t"+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.sha256))})
    Require-Audit (!(Test-Path -LiteralPath $Path)) 'Preserve the prior manifest.'
    [IO.File]::WriteAllLines($Path,$rows,[Text.UTF8Encoding]::new($false))
}
function Assert-LiveR70Proof([string]$ProofPath,[string]$ExpectedProofSha256,[string]$ArtifactManifest){
    $package=Assert-AuditPackage
    if(![string]::IsNullOrWhiteSpace($ExpectedProofSha256)){Require-Audit ($ExpectedProofSha256 -cmatch '^[a-f0-9]{64}$' -and (Get-ToolHash $ProofPath) -ceq $ExpectedProofSha256) 'Explicit proof hash differs.'}
    $proof=Read-AuditJson $ProofPath
    Require-Audit ($proof.schema -ceq 'local-post-snapshot-resolver-capability-proof-v1' -and $proof.status -ceq 'STATIC_SCOPE_PASS' -and $proof.packageSha256 -ceq $package -and $proof.seedCount -eq 5 -and $proof.finiteLeaves -eq 94 -and $proof.checkpointSites -eq 7 -and $proof.freshScannerControls -eq 21 -and !$proof.machineReceiptTransferred) 'Current local static proof required.'
    foreach($record in @($proof.files)+@($proof.auditResult,$proof.controlsResult)){Assert-AuditRecord $record}
    $audit=Read-AuditJson $proof.auditResult.path;$controls=Read-AuditJson $proof.controlsResult.path
    Require-Audit ($audit.passed -and $audit.packageSha256 -ceq $package -and $controls.completed -and $controls.allPassed -and $controls.packageSha256 -ceq $package -and $controls.cases.Count -eq 21 -and $controls.auditResult.sha256 -ceq $proof.auditResult.sha256) 'Local audit/control admission is stale.'
    Assert-AuditRecord $audit.inputs;$inputs=Read-AuditJson $audit.inputs.path
    $scope=Get-AuditProductScope ($inputs['productScope'] ?? 'Full37')
    if([string]::IsNullOrWhiteSpace($ArtifactManifest)){$ArtifactManifest=Join-Path $script:AuditProject 'build/reports/verification/android-consumer-artifacts.json'}
    Require-Audit ((Get-ToolHash $ArtifactManifest) -ceq $inputs.artifactProducer.sha256) 'Live artifact publisher differs from the proof.'
    $producer=Read-AuditJson $ArtifactManifest
    Require-Audit ($producer.schema -ceq 'kxs-android-consumer-artifacts-v1' -and $producer.artifacts.classesJar.sha256 -ceq $inputs.productJar.sha256) 'Live packaged product differs.'
    Assert-AuditRecord $producer.artifacts.classesJar;Assert-AuditRecord $producer.artifacts.aar
    $core=@($inputs.pools|Where-Object label -CEQ 'product');Require-Audit ($core.Count -eq 1) 'Product class pool missing.'
    $classes=@(Get-ChildItem -LiteralPath $core[0].root -File -Recurse -Filter '*.class'|ForEach-Object {@{name=[IO.Path]::GetRelativePath($core[0].root,$_.FullName).Replace('\','/');path=$_.FullName}})
    $jar=[IO.Compression.ZipFile]::OpenRead($producer.artifacts.classesJar.path)
    try{$entries=@($jar.Entries|Where-Object {$_.FullName.EndsWith('.class')});Require-Audit ($entries.Count -eq $classes.Count -and $classes.Count -eq $scope.productClasses) 'Live product class membership differs.';foreach($entry in $entries){$stream=$entry.Open();try{$hash=[Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($stream))}finally{$stream.Dispose()};Require-Audit ((Get-ToolHash (Assert-ToolPath $core[0].root $entry.FullName)) -ceq $hash) 'Live product class bytes differ.'}}finally{$jar.Dispose()}
    $sources=@(Get-AuditProductSources $inputs.productSourceRoot $producer $scope)
    $sources+=@{name='kotlinxmlsigner/verification/XmlReferenceProbeSession.kt';path=$inputs.callbackSource.path}
    $runtimeClasses=@($classes)+@(@{name='verification/kotlinxmlsigner/verification/XmlReferenceProbeSessions.class';path=$inputs.callbackClass.path})
    $dependencies=@()
    foreach($identity in @(@{coordinate='org.jetbrains.kotlin:kotlin-stdlib:2.4.21';label='kotlin-stdlib-2.4.21.jar'},@{coordinate='org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.11.0';label='kotlinx-coroutines-core-jvm-1.11.0.jar'})){$matches=@($producer.runtimeLibraries|Where-Object coordinate -CEQ $identity.coordinate);Require-Audit ($matches.Count -eq 1) 'Live dependency coordinate set differs.';Assert-AuditRecord $matches[0].original;Assert-AuditRecord $matches[0].implementation;Require-Audit ($matches[0].original.sha256 -ceq $matches[0].implementation.sha256) 'Live dependency source/implementation differs.';$dependencies+=@{name=$identity.label;path=$matches[0].implementation.path}}
    $current=@{Source=(Get-AuditFingerprint $sources);AndroidClasses=(Get-AuditFingerprint $classes);HostClasses=(Get-AuditFingerprint $runtimeClasses);Dependencies=(Get-AuditFingerprint $dependencies)}
    foreach($name in @('Source','AndroidClasses','HostClasses','Dependencies')){Require-Audit ($current[$name] -ceq $proof.fingerprints[$name]) ('Live R70 fingerprint differs: '+$name)}
    return $proof
}
function Get-R70DeclarationText($Proof,[string]$ProofSha256){
    $text=[IO.File]::ReadAllText((Join-Path $script:AuditToolRoot 'templates/XmlReferenceProbeAudit.kt.template')).Replace("`r`n","`n").TrimEnd([char[]]"`r`n")
    return $text.Replace('__PROOF__',$ProofSha256).Replace('__SOURCE__',$Proof.fingerprints.Source).Replace('__ANDROID__',$Proof.fingerprints.AndroidClasses).Replace('__HOST__',$Proof.fingerprints.HostClasses).Replace('__DEPENDENCIES__',$Proof.fingerprints.Dependencies)+"`n"
}
