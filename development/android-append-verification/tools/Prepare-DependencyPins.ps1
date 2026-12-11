# Preserve upstream/public pins and add only exact locally exported publications.
function Write-AppendDependencyPins([string]$Baseline,[string]$Destination,$Publications) {
    $baselineRecord=Get-AppendRecord $Baseline
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null
    $reader=[Xml.XmlReader]::Create($Baseline,$settings)
    $document=[Xml.XmlDocument]::new();$document.PreserveWhitespace=$true
    try{$document.Load($reader)}finally{$reader.Dispose()}
    $components=$document.DocumentElement.SelectSingleNode("*[local-name()='components']");$ns=$document.DocumentElement.NamespaceURI
    if($null -eq $components -or $document.DocumentElement.LocalName -cne 'verification-metadata'){throw 'APPEND_STRICT_DEPENDENCY_METADATA'}
    $marker=@($components.ChildNodes|Where-Object {$_.NodeType -eq [Xml.XmlNodeType]::Element -and $_.GetAttribute('group') -ceq 'com.android.application' -and $_.GetAttribute('name') -ceq 'com.android.application.gradle.plugin'})
    if(!$marker.Count){throw 'APPEND_APPLICATION_PLUGIN_MARKER_PIN_REQUIRED'}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$added=0
    foreach($publication in $Publications){
        $r=Assert-AppendRecord $publication.staged;$parts=$publication.coordinate.Split(':');$name=[IO.Path]::GetFileName($r.path)
        if($parts.Count -ne 3 -or $parts[0] -cne 'io.github.carloshbcabral.kotlinxmlsigner' -or !$seen.Add($publication.coordinate+'/'+$name)){throw 'APPEND_EXACT_LOCAL_DEPENDENCY_IDENTITY'}
        $publicationMatches=@($components.ChildNodes|Where-Object {$_.NodeType -eq [Xml.XmlNodeType]::Element -and $_.GetAttribute('group') -ceq $parts[0] -and $_.GetAttribute('name') -ceq $parts[1] -and $_.GetAttribute('version') -ceq $parts[2]})
        if($publicationMatches.Count -gt 1){throw 'APPEND_DUPLICATE_DEPENDENCY_COMPONENT'}
        $component=if($publicationMatches.Count){$publicationMatches[0]}else{$node=$document.CreateElement('component',$ns);$node.SetAttribute('group',$parts[0]);$node.SetAttribute('name',$parts[1]);$node.SetAttribute('version',$parts[2]);$null=$components.AppendChild($node);$node}
        $entries=@($component.ChildNodes|Where-Object {$_.NodeType -eq [Xml.XmlNodeType]::Element -and $_.GetAttribute('name') -ceq $name})
        if($entries.Count -gt 1){throw 'APPEND_DUPLICATE_DEPENDENCY_ARTIFACT'}
        if($entries.Count){$hashes=@($entries[0].ChildNodes|Where-Object LocalName -CEQ 'sha256'|ForEach-Object {$_.GetAttribute('value')});if($hashes.Count -ne 1 -or $hashes[0] -cne $r.sha256){throw 'APPEND_EXISTING_LOCAL_DEPENDENCY_PIN_MISMATCH'}}
        else{$node=$document.CreateElement('artifact',$ns);$node.SetAttribute('name',$name);$hash=$document.CreateElement('sha256',$ns);$hash.SetAttribute('value',$r.sha256);$hash.SetAttribute('origin','Exact current local publication export verified against its producer manifest.');$null=$node.AppendChild($hash);$null=$component.AppendChild($node);$added++}
    }
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Destination));if(Test-Path -LiteralPath $Destination){throw 'APPEND_PRESERVE_DEPENDENCY_METADATA'};$document.Save($Destination)
    return @{baseline=$baselineRecord;derived=Get-AppendRecord $Destination;localArtifactPinsAdded=$added;existingPinsPreserved=$true;trustAllUsed=$false;writeVerificationMetadataUsed=$false}
}