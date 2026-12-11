param([Parameter(Mandatory)][ValidateSet('Stock','Maintained')][string]$Profile,[string]$StockInputs,[switch]$ForQualification)
. (Join-Path $PSScriptRoot 'Common.ps1')
$package=Assert-ToolPackage
if($Profile -ceq 'Maintained'){
 & (Join-Path $PSScriptRoot 'Verify.ps1') -AllowUnqualified:$ForQualification | Out-Null
 $path=Join-Path $script:DetektHome 'install/record.json';$record=Read-ToolJson $path
 $tools=@($record.runtime|ForEach-Object {@{file=(Join-Path $script:DetektHome ('install/'+$_.file));basename=[IO.Path]::GetFileName($_.file);sha256=$_.sha256}})
 $plugins=@(@{file=(Join-Path $script:DetektHome ('install/'+$record.librariesPlugin.file));basename=[IO.Path]::GetFileName($record.librariesPlugin.file);sha256=$record.librariesPlugin.sha256})
 $binding=Get-ToolHash $path
}else{
 if(!$StockInputs){$StockInputs=Join-Path $script:DetektProject 'build/reports/tooling/detekt-analysis-inputs.json'}
 $inputs=Read-ToolJson $StockInputs
 if($inputs.schema -cne 'detekt-integrated-analysis-inputs-v1' -or $inputs.inputs.analyzer.Count -ne 44){throw 'Stock inputs are not the actual pinned export'}
 $tools=@($inputs.inputs.analyzer|ForEach-Object {if((Get-ToolHash $_.file) -cne $_.sha256){throw 'Stock tool changed'};@{file=$_.file;basename=[IO.Path]::GetFileName($_.file);sha256=$_.sha256}})
 $plugins=@($inputs.inputs.libraryRules|ForEach-Object {if((Get-ToolHash $_.file) -cne $_.sha256){throw 'Stock plugin changed'};@{file=$_.file;basename=[IO.Path]::GetFileName($_.file);sha256=$_.sha256}})
 $binding=Get-ToolHash $StockInputs
}
@{schema='detekt-explicit-profile-selection-v1';profile=$Profile;toolingBindingSha256=$binding;packageManifestSha256=$package;tools=$tools;libraryPlugins=$plugins;runtimeDependenciesModified=$false;projectSourcesModified=$false;existingReceiptsRebound=$false;newConsumerBindingRequired=$true;selectionScope='TOOLING_ONLY; preserved runtime/assets/HOST identities must still be independently checked by each consumer';forQualification=$ForQualification.IsPresent}|ConvertTo-Json -Depth 12