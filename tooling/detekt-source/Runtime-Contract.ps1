function Get-CanonicalRuntimeOrderHash($Records){
 $text=(@($Records|ForEach-Object file) -join "`n")+"`n"
 [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($text))).ToLowerInvariant()
}
function Assert-ReferenceRuntime($Reference,[string]$ExpectedOrderHash){
 $names=@($Reference.runtime|ForEach-Object file)
 if($names.Count -ne 68 -or @($names|Sort-Object -Unique -CaseSensitive).Count -ne 68 -or @($names|Where-Object {$_ -cnotmatch '^lib/[A-Za-z0-9_.-]+\.jar$'}).Count -ne 0){throw 'Qualified runtime set/count/unique path differs'}
 if((Get-CanonicalRuntimeOrderHash $Reference.runtime) -cne $ExpectedOrderHash){throw 'Qualified runtime lock order differs'}
 if($Reference.librariesPlugin.file -cnotmatch '^plugins/[A-Za-z0-9_.-]+\.jar$'){throw 'Qualified plugin path differs'}
}
function Select-ConstructedRuntime([string[]]$Paths,$Reference){
 $names=@($Paths|ForEach-Object {[IO.Path]::GetFileName($_)})
 $expected=@($Reference.runtime|ForEach-Object {[IO.Path]::GetFileName($_.file)})
 if($names.Count -ne 68 -or @($names|Sort-Object -Unique -CaseSensitive).Count -ne 68 -or @($names|Where-Object {$_ -cnotin $expected}).Count -ne 0){throw 'Constructed runtime set/count/unique differs'}
 foreach($pin in $Reference.runtime){
  $name=[IO.Path]::GetFileName($pin.file);$position=[array]::IndexOf($names,$name);$path=$Paths[$position]
  if((Get-ToolHash $path) -cne $pin.sha256){throw ('Constructed runtime raw hash differs: '+$name)}
  [pscustomobject]@{file=$pin.file;sha256=$pin.sha256;sourcePath=$path;generatedLauncherPosition=$position;sourceProjectArtifact=$pin.sourceProjectArtifact}
 }
}
function Assert-InstalledRuntime($Record,$Reference,[string]$InstallRoot){
 $names=@($Record.runtime|ForEach-Object file);$expected=@($Reference.runtime|ForEach-Object file)
 if($names.Count -ne 68 -or @($names|Sort-Object -Unique -CaseSensitive).Count -ne 68 -or ($names -join ';') -cne ($expected -join ';')){throw 'Installed runtime canonical order/count/unique differs'}
 $actual=@(Get-ChildItem -LiteralPath (Join-Path $InstallRoot 'lib') -File -Filter '*.jar'|ForEach-Object {'lib/'+$_.Name})
 if($actual.Count -ne 68 -or @($actual|Where-Object {$_ -cnotin $expected}).Count -ne 0){throw 'Installed runtime artifact set differs'}
 for($index=0;$index -lt 68;$index++){$entry=$Record.runtime[$index];if($entry.sha256 -cne $Reference.runtime[$index].sha256 -or (Get-ToolHash (Assert-ToolPath $InstallRoot $entry.file)) -cne $entry.sha256){throw 'Installed runtime raw identity differs'}}
 $plugin=$Record.librariesPlugin
 if($plugin.file -cne $Reference.librariesPlugin.file -or $plugin.sha256 -cne $Reference.librariesPlugin.sha256 -or (Get-ToolHash (Assert-ToolPath $InstallRoot $plugin.file)) -cne $plugin.sha256){throw 'Installed libraries plugin raw identity differs'}
 $actualPlugins=@(Get-ChildItem -LiteralPath (Join-Path $InstallRoot 'plugins') -File -Filter '*.jar')
 if($actualPlugins.Count -ne 1 -or $actualPlugins[0].Name -cne [IO.Path]::GetFileName($plugin.file)){throw 'Installed plugin artifact set differs'}
}
function Get-ConstructedReference($Lock,$Snapshot){
 $locked=@($Lock.runtime|ForEach-Object file);$built=@($Snapshot.runtime|ForEach-Object file)
 if($built.Count -ne 68 -or @($built|Sort-Object -Unique -CaseSensitive).Count -ne 68 -or ($built -join ';') -cne ($locked -join ';')){throw 'Constructed snapshot canonical set/order differs'}
 for($index=0;$index -lt 68;$index++){
  $pin=$Lock.runtime[$index];$artifact=$Snapshot.runtime[$index]
  if($artifact.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $artifact.sourceProjectArtifact -cne $pin.sourceProjectArtifact){throw 'Constructed snapshot raw hash/ownership differs'}
  if(!$pin.sourceProjectArtifact -and $artifact.sha256 -cne $pin.sha256){throw 'External runtime raw pin differs'}
 }
 if($Snapshot.librariesPlugin.file -cne $Lock.librariesPlugin.file -or $Snapshot.librariesPlugin.sha256 -cnotmatch '^[0-9a-f]{64}$'){throw 'Constructed plugin snapshot differs'}
 return $Snapshot
}
