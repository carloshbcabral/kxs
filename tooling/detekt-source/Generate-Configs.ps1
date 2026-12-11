param()
. (Join-Path $PSScriptRoot 'Common.ps1')
$mapping=(Read-ToolJson (Join-Path $PSScriptRoot 'canonical-rule-group-mapping.json')).mapping
if($mapping.Count -ne 33){throw 'The reviewed canonical mapping must contain33 exact rules'}
function Block([string]$Text,[string]$Key){$roots=@([regex]::Matches($Text,'(?m)^[A-Za-z][A-Za-z0-9_-]*:[ \t]*\r?$'));$found=@($roots|Where-Object {$_.Value.Trim() -ceq ($Key+':')});if($found.Count -ne 1){throw ('Expected exact root block '+$Key)};$start=$found[0].Index;$next=@($roots|Where-Object Index -GT $start|Select-Object -First 1);$end=if($next.Count){$next[0].Index}else{$Text.Length};@{start=$start;length=$end-$start;text=$Text.Substring($start,$end-$start)}}
$records=@()
foreach($name in @('production.yml','harness.yml')){
 $source=Join-Path $script:DetektProject ('config/detekt/'+$name)
 $before=[IO.File]::ReadAllText($source)
 $processor=Block $before 'processors'
 $processorLines=@($processor.text -split '\r?\n'|Where-Object {$_ -notmatch '^\s*(?:#.*)?$'}|ForEach-Object {$_.Trim()})
 if(($processorLines -join ';') -cnotin @('processors:;active: true;exclude:','processors:;active: true;exclude: []')){throw 'Only proven default active/empty-exclude processors may be omitted'}
 if([regex]::IsMatch($before,'(?m)^standard-library:')){throw 'The stock canonical source must not already contain the derived group'}
 $spans=@(foreach($entry in $mapping){
  $group=Block $before $entry.baselineGroup
  if(![regex]::IsMatch($group.text,'(?m)^  active: true\r?$') -or [regex]::IsMatch($group.text,'(?m)^  (?!active:)[a-z][A-Za-z0-9_-]*:')){throw 'Moved group has nondefault inactive/filtered parent behavior'}
  $keys=@([regex]::Matches($group.text,'(?m)^  [A-Za-z][A-Za-z0-9_-]*:[ \t]*\r?$'))
  $rule=@($keys|Where-Object {$_.Value.Trim() -ceq ($entry.rule+':')})
  if($rule.Count -ne 1){throw ('Configured canonical rule missing/duplicate '+$entry.rule)}
  $start=$rule[0].Index;$next=@($keys|Where-Object Index -GT $start|Select-Object -First 1);$end=if($next.Count){$next[0].Index}else{$group.text.Length}
  @{rule=$entry.rule;start=$group.start+$start;length=$end-$start;text=$group.text.Substring($start,$end-$start)}
 })
 $after=$before
 foreach($span in @($spans+@($processor)|Sort-Object start -Descending)){$after=$after.Remove($span.start,$span.length)}
 $newline=if($before.Contains("`r`n")){"`r`n"}else{"`n"}
 $after=$after.TrimEnd()+$newline+$newline+'standard-library:'+$newline+'  active: true'+$newline+(@($spans|Sort-Object rule|ForEach-Object text) -join '')
 foreach($span in $spans){if([regex]::Matches($after,[regex]::Escape($span.text)).Count -ne 1){throw 'A moved rule block/options/severity was not retained verbatim'}}
 $output=Join-Path $script:DetektHome ('config/'+$name)
 [IO.Directory]::CreateDirectory((Split-Path -Parent $output))|Out-Null
 [IO.File]::WriteAllText($output,$after,[Text.UTF8Encoding]::new($false))
 $records+=@(@{source=('config/detekt/'+$name);sourceSha256=(Get-ToolHash $source);derived=('config/'+$name);derivedSha256=(Get-ToolHash $output);ruleBlocksRetainedVerbatim=33;onlyDefaultProcessorStanzaRemoved=$true;validationAndWarningsUnchanged=$true;logicalRuleValuesChanged=$false})
}
Write-ToolJson (Join-Path $script:DetektHome 'config/manifest.json') @{schema='derived-detekt-config-adapter-v1';mappingSha256=(Get-ToolHash (Join-Path $PSScriptRoot 'canonical-rule-group-mapping.json'));files=$records;genericYamlParserClaim=$false;operation='Surgical relocation of33 exact configured rule blocks; no generic YAML interpretation or option rewrite'}
Write-Output 'Derived33 canonical group mappings per config; original rule blocks retained verbatim, default-only processor omission verified.'