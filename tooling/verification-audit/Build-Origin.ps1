#requires -Version 7.6
param([Parameter(Mandatory)][string]$Inputs,[Parameter(Mandatory)][string]$JdkHome,[switch]$ExecuteJvm)
. (Join-Path $PSScriptRoot 'Common.ps1')
$package=Assert-AuditPackage;$bound=Read-AuditJson $Inputs
Assert-AuditJdk $JdkHome
$scope=Get-AuditProductScope ($bound['productScope'] ?? 'Full37')
Require-Audit ($bound.schema -ceq 'local-runtime-origin-inputs-v1' -and $bound.packageSha256 -ceq $package -and $bound.resources.Count -eq $scope.resources) 'Current local origin preparation required.'
$originCount=$scope.resources.ToString([Globalization.CultureInfo]::InvariantCulture)
$productAndParser="$($scope.productClasses)+$($scope.parserClasses)"
$scopePattern='(?<![0-9])'+$originCount+'(?![0-9])|'+[regex]::Escape($productAndParser)
foreach($record in @($bound.artifacts)+@($bound.producer,$bound.inputList)){Assert-AuditRecord $record}
if(!$ExecuteJvm){"LOCAL_ORIGIN${originCount}_INPUTS_BOUND_AGENT_MANIFEST_PENDING_NO_JVM";return}
$root=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Inputs));$output="$root/construction"
Require-Audit (!(Test-Path -LiteralPath $output)) 'Preserve existing origin construction.'
[IO.Directory]::CreateDirectory("$output/classes")|Out-Null
$sourceBindings = foreach ($relative in @('kxscoverageguard/RuntimeGuard.java', 'kxscoverageqa/RuntimeResourceManifest.java')) {
    $original = Get-AuditRecord (Join-Path $PSScriptRoot "origin/src/$relative")
    $text = [IO.File]::ReadAllText($original.path)
    $expectedCount = if ($relative.StartsWith('kxscoverageguard/', [StringComparison]::Ordinal)) { 2 } else { 1 }
    Require-Audit ([regex]::Matches($text, '(?<![0-9])350(?![0-9])').Count -eq $expectedCount -and
        [regex]::Matches($text, '342\+8').Count -eq 1 -and $text -cnotmatch $scopePattern) 'Shared origin source scope changed.'
    $derived = $text.Replace('350', $originCount).Replace('342+8', $productAndParser)
    Require-Audit ($derived.Replace($originCount, '350').Replace($productAndParser, '342+8') -ceq $text) 'Origin adaptation changed a non-scope byte.'
    $path = "$output/source/$relative"
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $path))
    [IO.File]::WriteAllText($path, $derived, [Text.UTF8Encoding]::new($false))
    @{ original = $original; derived = Get-AuditRecord $path }
}
$sources = @($sourceBindings | ForEach-Object { $_.derived.path })
$compile=Invoke-DetektProcess 'origin-javac' "$JdkHome/bin/javac.exe" (@('-Xlint:all','-Werror','-encoding','UTF-8','--release','27','-d',"$output/classes")+$sources) "$output/compile"
Require-Audit $compile.passed 'Origin tool compiler failed or warned.'
[IO.File]::WriteAllText("$output/MANIFEST.MF","Manifest-Version: 1.0`nPremain-Class: kxscoverageguard.RuntimeGuard`n`n",[Text.UTF8Encoding]::new($false))
$agent="$output/runtime-origin-guard.jar"
$jar=Invoke-DetektProcess 'origin-agent-jar' "$JdkHome/bin/jar.exe" @('--create','--file',$agent,'--date=2026-01-01T00:00:00Z','--manifest',"$output/MANIFEST.MF",'-C',"$output/classes",'kxscoverageguard/RuntimeGuard.class') "$output/jar"
Require-Audit $jar.passed 'Origin agent packaging failed or warned.'
$manifest="$output/resource-manifest.tsv"
$generated=Invoke-DetektProcess 'origin-java-url-manifest' "$JdkHome/bin/java.exe" @('-Xmx128m','-cp',"$output/classes",'kxscoverageqa.RuntimeResourceManifest',$bound.inputList.path,$manifest) "$output/manifest"
Require-Audit $generated.passed 'Native Java URL manifest generation failed.'
$classpath=@($agent)+@($bound.artifacts|ForEach-Object path)
$control=Invoke-DetektProcess 'origin-native-controls' "$JdkHome/bin/java.exe" @('-Xmx128m','-cp',($classpath -join [IO.Path]::PathSeparator),'kxscoverageguard.RuntimeGuard',$manifest,"$output/control-files") "$output/controls"
Require-Audit $control.passed 'Positive/wrong-hash origin controls failed or warned.'
$controlReport=$control.stdout|ConvertFrom-Json
Require-Audit ($controlReport.completed -is [bool] -and $controlReport.completed -and $controlReport.allPassed -is [bool] -and $controlReport.allPassed -and $controlReport.id -ceq 'SC003' -and $controlReport.resources -eq $bound.resources.Count) 'Exact nonempty native origin-control report required.'
Save-AuditJson "$output/result.json" @{schema='local-runtime-origin-construction-v1';passed=$true;packageSha256=$package;inputs=(Get-AuditRecord $Inputs);originAgent=(Get-AuditRecord $agent);resourceManifest=(Get-AuditRecord $manifest);measuredClasses=@($bound.resources|ForEach-Object {@{relativePath=$_.name;sha256=$_.sha256;jar=$_.jar}});nativeResourceRows=$controlReport.resources;sourceBindings=$sourceBindings;positiveAndWrongHashNativeControlsPassed=$true;processes=@{compile=(Get-AuditRecord "$output/compile/terminal.json");jar=(Get-AuditRecord "$output/jar/terminal.json");manifest=(Get-AuditRecord "$output/manifest/terminal.json");controls=(Get-AuditRecord "$output/controls/terminal.json")};actualInstrumentedWorkloadReceipt='PENDING';releaseQualified=$false}
@{result="$output/result.json";agent=$agent;manifest=$manifest;instrumentedWorkloadReceipt='PENDING'}|ConvertTo-Json
