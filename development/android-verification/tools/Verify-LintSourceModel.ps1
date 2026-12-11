param([string]$PreparedInputs = "$PSScriptRoot/../build/consumer-inputs.json")
. "$PSScriptRoot/Common.ps1"
$root = [IO.Path]::GetFullPath('..', $PSScriptRoot)
$build = Split-Path -Parent ([IO.Path]::GetFullPath($PreparedInputs))
$alternate = $build -ine [IO.Path]::GetFullPath("$root/build")
$bridgeBuild = if ($alternate) { "$build/bridge" } else { "$root/bridge/build" }
$appBuild = if ($alternate) { "$build/app" } else { "$root/app/build" }
$prepared = Get-Content -LiteralPath $PreparedInputs -Raw | ConvertFrom-Json -AsHashtable
$sourceCount = if ($prepared.ContainsKey('profile') -and $prepared.profile -ceq 'MultiReference') { 34 } elseif ($prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Detached') { 29 } elseif ($prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Enveloping') { 13 } else { 24 }
function Load-Xml([string]$Path) {
    $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create($Path, $settings)
    try { $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null; $document.Load($reader); $document } finally { $reader.Dispose() }
}
$rows = @(foreach ($variant in @('debug','release')) {
    $title = (Get-Culture).TextInfo.ToTitleCase($variant)
    $directory = "$bridgeBuild/intermediates/lint_model/$variant/generate${title}LintModel"
    $module = Load-Xml "$directory/module.xml"; $model = Load-Xml "$directory/$variant.xml"
    if ($module.DocumentElement.get_LocalName() -cne 'lint-module' -or $module.DocumentElement.GetAttribute('name') -cne ':bridge') { throw 'Wrong actual lint module.' }
    $options = $module.SelectSingleNode('/lint-module/lintOptions')
    foreach ($name in @('checkDependencies','abortOnError','warningsAsErrors','checkReleaseBuilds','checkGeneratedSources')) { if ($options.GetAttribute($name) -cne 'true') { throw "Required lint control absent: $name" } }
    if ($options.HasAttribute('baselineFile') -or $options.HasAttribute('disable')) { throw 'Unexpected lint baseline or disabled rules.' }
    if ($model.DocumentElement.get_LocalName() -cne 'variant' -or $model.DocumentElement.GetAttribute('name') -cne $variant) { throw 'Wrong lint variant.' }
    $actual = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($provider in $model.SelectNodes('/variant/sourceProviders/sourceProvider')) {
        foreach ($entry in $provider.GetAttribute('javaDirectories').Split(';',[StringSplitOptions]::RemoveEmptyEntries)) {
            $path = Resolve-InputPath "$root/bridge" $entry
            if (Test-Path -LiteralPath $path -PathType Container) { foreach ($file in Get-ChildItem -LiteralPath $path -Recurse -File | Where-Object Extension -CIn @('.kt','.java')) { [void]$actual.Add($file.FullName) } }
        }
    }
    if ($actual.Count -ne $sourceCount) { throw 'Actual lint model does not cover the exact selected caller source set.' }
    foreach ($source in $prepared.sources) { if (!$actual.Contains([IO.Path]::GetFullPath($source.path)) -or (Get-Sha256 $source.path) -cne $source.sha256) { throw 'Actual lint source identity differs.' } }
    foreach ($moduleName in @('app','bridge')) {
        $moduleBuild = if ($moduleName -ceq 'bridge') { $bridgeBuild } else { $appBuild }
        $lint = Load-Xml "$moduleBuild/reports/lint-results-$variant.xml"
        if ($lint.DocumentElement.get_LocalName() -cne 'issues' -or @($lint.SelectNodes('/issues/issue')).Count -ne 0) { throw 'Actual lint findings are blocking.' }
    }
    @{ variant = $variant; ownSources = $sourceCount; module = (Get-FileRecord "$directory/module.xml"); model = (Get-FileRecord "$directory/$variant.xml") }
})
@{ passed = $true; sourceCount = $sourceCount; variants = $rows; androidExecution = 'NEX' } | ConvertTo-Json -Depth 15
