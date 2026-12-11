# Evidence-specific IO guards. Native work is delegated to the existing owned-child controller.
. (Join-Path $PSScriptRoot 'Common.ps1')
function Assert-EvidenceRecord($Record) {
    $actual=Get-BuildRecord $Record.path
    if($actual.bytes -ne $Record.bytes -or $actual.sha256 -cne $Record.sha256){throw 'Current evidence input/output bytes changed.'}
}
function Get-EvidenceInputs([string]$Path) {
    $manifest=Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json -AsHashtable
    if($manifest.schema -cne 'packaged-evidence-caller-inputs-v1' -or $manifest.productSourcesCompiledIntoCallers -or $manifest.behaviorExecuted -or $manifest.androidExecution -cne 'NEX'){throw 'Current packaged evidence caller manifest required.'}
    Assert-EvidenceRecord $manifest.productArtifact
    $artifact=Get-Content -LiteralPath $manifest.productArtifact.path -Raw|ConvertFrom-Json -AsHashtable
    if($artifact.schema -cne 'packaged-evidence-artifact-v1' -or $artifact.coordinate -cnotmatch '^io[.]github[.]carloshbcabral[.]kotlinxmlsigner:kotlinxmlsigner-evidence:[A-Za-z0-9_.-]+$' -or $artifact.runtimeLibraries.Count -ne 6 -or !$artifact.runtimeUsesActualAarPayload -or $artifact.productSourcesCompiledIntoCallers){throw 'Actual packaged evidence AAR/source/runtime scope differs.'}
    $scopePath="$script:VerificationProject/evidence-verification/artifact-scopes.json"
    $scopes=Get-Content -LiteralPath $scopePath -Raw|ConvertFrom-Json -AsHashtable
    $version=($artifact.coordinate -split ':')[-1]
    if($scopes.schema -cne 'evidence-artifact-scopes-v1' -or !$scopes.versions.ContainsKey($version)){throw 'Current evidence artifact version has no declared scope.'}
    $scope=$scopes.versions[$version]
    if($artifact.sourceInputs.Count -ne $scope.sourceCount -or $artifact.measuredClasses.Count -ne $scope.classCount){throw 'Packaged evidence differs from the declared version scope.'}
    foreach($record in @($artifact.aar,$artifact.classesJar,$artifact.sourcesJar,$manifest.registry,$manifest.testInputs,$manifest.identity)+@($artifact.sourceInputs)+@($manifest.sourceInputs)+@($manifest.analysisClasspath)){Assert-EvidenceRecord $record}
    if(($manifest.artifact|ConvertTo-Json -Depth 50 -Compress) -cne ($artifact|ConvertTo-Json -Depth 50 -Compress)){throw 'Caller artifact copy differs from its producer manifest.'}
    $null=& "$script:VerificationProject/evidence-verification/test-inputs/Validate-Inputs.ps1"
    $sourceManifest=Get-Content "$script:VerificationProject/evidence-verification/test-inputs/source-manifest.json" -Raw|ConvertFrom-Json -AsHashtable
    $testSources=@($manifest.sourceInputs|Where-Object {$_.path.Replace([char]92,[char]47).Contains('/evidence-verification/src/main/kotlin/',[StringComparison]::Ordinal)})
    $coverageSources=@($manifest.sourceInputs|Where-Object {$_.path.Replace([char]92,[char]47).Contains('/verification/src/main/kotlin/kotlinxmlsigner/verification/coverage/',[StringComparison]::Ordinal)})
    $expectedCallers=$sourceManifest.sources.Count+5
    if($testSources.Count -ne $sourceManifest.sources.Count -or $coverageSources.Count -ne 5 -or
       $manifest.sourceInputs.Count -ne $expectedCallers -or
       @($manifest.sourceInputs.path|Sort-Object -Unique).Count -ne $expectedCallers){throw 'Evidence compilation must contain the declared tests and exactly five shared reporters.'}
    foreach($source in $sourceManifest.sources){$expected=[IO.Path]::GetFullPath($source.path,$script:VerificationProject);$matches=@($testSources|Where-Object {$_.path -ceq $expected});if($matches.Count -ne 1 -or $matches[0].sha256 -cne $source.sha256){throw 'Evidence caller source differs from its public source manifest.'}}
    if($manifest.compiler.jvmTarget -cne '17' -or !$manifest.compiler.warningsAsErrors -or $manifest.compiler.arguments.Count -ne 3 -or '-Xexplicit-api=strict' -cnotin $manifest.compiler.arguments -or '-Xjsr305=strict' -cnotin $manifest.compiler.arguments -or ('-Xfriend-paths='+$artifact.classesJar.path) -cnotin $manifest.compiler.arguments){throw 'Evidence compiler target/warning/friend flags differ.'}
    $aar=[IO.Compression.ZipFile]::OpenRead($artifact.aar.path)
    try{$entry=@($aar.Entries|Where-Object FullName -CEQ 'classes.jar');if($entry.Count -ne 1){throw 'Actual evidence AAR classes.jar inventory differs.'};$stream=$entry[0].Open();try{$hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()}finally{$stream.Dispose()};if($hash -cne $artifact.classesJar.sha256){throw 'Compiler friend is not the original AAR classes.jar.'}}finally{$aar.Dispose()}
    $owned=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach($record in $artifact.measuredClasses){if(!$record.relativePath.StartsWith('kotlinxmlsigner/evidence/',[StringComparison]::Ordinal) -or !$owned.TryAdd($record.relativePath,$record.sha256)){throw 'Evidence owned class scope is duplicated or invalid.'}}
    $product=[IO.Compression.ZipFile]::OpenRead($artifact.classesJar.path)
    try{$classes=@($product.Entries|Where-Object FullName -CLike '*.class');if($classes.Count -ne $scope.classCount){throw 'Complete actual evidence class count differs.'};foreach($entry in $classes){$stream=$entry.Open();try{$hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()}finally{$stream.Dispose()};if(!$owned.ContainsKey($entry.FullName) -or $owned[$entry.FullName] -cne $hash){throw 'Measured evidence payload differs from the actual AAR.'}}}finally{$product.Dispose()}
    $runtimePaths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($library in $artifact.runtimeLibraries){Assert-EvidenceRecord $library.original;Assert-EvidenceRecord $library.implementation;if(!$runtimePaths.Add($library.implementation.path) -or $library.coordinate -cmatch 'bouncycastle|spongycastle'){throw 'Duplicate or forbidden evidence runtime library.'};if([IO.Path]::GetExtension($library.original.path) -ceq '.aar'){$zip=[IO.Compression.ZipFile]::OpenRead($library.original.path);try{$entry=$zip.GetEntry('classes.jar');$stream=$entry.Open();try{$hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()}finally{$stream.Dispose()};if($hash -cne $library.implementation.sha256){throw 'Android dependency implementation differs from its selected AAR.'}}finally{$zip.Dispose()}}elseif($library.original.sha256 -cne $library.implementation.sha256){throw 'Dependency JAR bytes differ.'}}
    $actual=@(Get-ChildItem -LiteralPath $manifest.callerClasses -Recurse -File)
    if($actual.Count -ne $manifest.resources.Count -or @($manifest.resources.resource|Sort-Object -Unique).Count -ne $manifest.resources.Count){throw 'Evidence caller output membership differs.'}
    foreach($file in $actual){$relative=[IO.Path]::GetRelativePath($manifest.callerClasses,$file.FullName).Replace([char]92,[char]47);$rows=@($manifest.resources|Where-Object resource -CEQ $relative);if($rows.Count -ne 1 -or $relative.StartsWith('kotlinxmlsigner/evidence/',[StringComparison]::Ordinal) -or $relative.Contains('/coverage/raw/',[StringComparison]::Ordinal)){throw 'Evidence caller output shadows product or contains RAW code.'};Assert-EvidenceRecord $rows[0]}
    if(@($manifest.resources|Where-Object resource -CLike '*.kotlin_module').Count -ne 1 -or @($manifest.resources|Where-Object resource -CLike '*.class').Count -eq 0){throw 'Evidence caller class/module metadata scope differs.'}
    $expectedRuntime=@($manifest.callerClasses,$artifact.classesJar.path)+@($artifact.runtimeLibraries|ForEach-Object {$_.implementation.path})
    if($manifest.runtimeClasspath.Count -ne 8 -or (@($manifest.runtimeClasspath|Sort-Object) -join ';') -cne (@($expectedRuntime|Sort-Object) -join ';')){throw 'Evidence runtime must contain caller+actualAAR+six real implementation libraries.'}
    return $manifest
}
