#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$AuditResult,
    [Parameter(Mandatory)][string]$JdkHome,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [switch]$ExecuteJvm
)
. (Join-Path $PSScriptRoot 'Common.ps1')
$package=Assert-AuditPackage;$audit=Read-AuditJson $AuditResult
Assert-AuditJdk $JdkHome
Require-Audit ($audit.passed -and $audit.packageSha256 -ceq $package -and $audit.auditorClasses.Count -eq 4) 'Current local auditor construction required.'
foreach($record in @($audit.auditorClasses)+@($audit.auditorSource)){Assert-AuditRecord $record}
$sourceRoot=Join-Path $PSScriptRoot 'controls/original';$primitiveSourceRoot=Join-Path $PSScriptRoot 'controls/primitive'
$original=Read-AuditJson (Join-Path $PSScriptRoot 'controls/original-matrix.json');$primitive=Read-AuditJson (Join-Path $PSScriptRoot 'controls/primitive-matrix.json')
$scalar=Read-AuditJson (Join-Path $PSScriptRoot 'controls/scalar-matrix.json')
Require-Audit ($original.Count -eq 15 -and $primitive.Count -eq 4 -and $scalar.Count -eq 2) 'Exact original15 plus overload4 plus scalar2 controls required.'
if(!$ExecuteJvm){'LOCAL_SCANNER_CONTROLS_DECLARED_21_NOT_EXECUTED';return}
$output=[IO.Path]::GetFullPath($OutputDirectory)
Require-Audit ($output.StartsWith([IO.Path]::GetFullPath((Join-Path $script:AuditProject 'build/')),[StringComparison]::OrdinalIgnoreCase) -and !(Test-Path -LiteralPath $output)) 'Use a fresh local build/ controls directory.'
[IO.Directory]::CreateDirectory($output)|Out-Null
$toolClasses=[IO.Path]::GetDirectoryName($audit.auditorClasses[0].path)
function ControlNative([string]$Name,[string]$Tool,[string[]]$Arguments,[int]$ExpectedExit=0){$native=Invoke-DetektProcess $Name "$JdkHome/bin/$Tool.exe" $Arguments "$output/$Name" $ExpectedExit;Require-Audit $native.passed ('Native scanner control/build failed: '+$Name);return $native}
foreach($pool in @(@{label='original';sources=$sourceRoot},@{label='primitive';sources=$primitiveSourceRoot},@{label='scalar-safe';sources=(Join-Path $PSScriptRoot 'controls/scalar-safe')},@{label='scalar-unknown';sources=(Join-Path $PSScriptRoot 'controls/scalar-unknown')})){
    $classes="$output/$($pool.label)-classes";[IO.Directory]::CreateDirectory($classes)|Out-Null
    $sources=@(Get-ChildItem -LiteralPath $pool.sources -File -Filter '*.java'|ForEach-Object FullName)
    $null=ControlNative ($pool.label+'-javac') 'javac' (@('-Xlint:all','-Werror','-encoding','UTF-8','--release','27','-d',$classes)+$sources)
}
$null=ControlNative 'emit-condy-fixtures' 'java' @('-Xmx128m','-cp',"$output/original-classes",'auditcontrols.CondyControlFixtures',"$output/original-classes")
$fixture=Join-Path $script:AuditProject 'verification/test-inputs/matrices/reference-engine70.json'
Require-Audit ((Get-ToolHash $fixture) -ceq 'bcd222f0e383132106730a91cb0966b0454cacf72ec6cae5eaf2b3edd1c34d15') 'Original fixture bytes differ.'
$results=@()
foreach($pool in @(@{label='original';classes="$output/original-classes";sources=$sourceRoot;cases=$original;policy='controls-policy.tsv'},@{label='primitive';classes="$output/primitive-classes";sources=$primitiveSourceRoot;cases=$primitive;policy='controls-plus-two-policy.tsv'},@{label='scalar-safe';classes="$output/scalar-safe-classes";sources=(Join-Path $PSScriptRoot 'controls/scalar-safe');cases=@($scalar|Where-Object pool -CEQ 'scalar-safe');policy='controls-plus-long-policy.tsv'},@{label='scalar-unknown';classes="$output/scalar-unknown-classes";sources=(Join-Path $PSScriptRoot 'controls/scalar-unknown');cases=@($scalar|Where-Object pool -CEQ 'scalar-unknown');policy='controls-plus-long-policy.tsv'})){
    $records=@(foreach($file in Get-ChildItem -LiteralPath $pool.classes -File -Recurse -Filter '*.class'){@{name='CLASS/'+[IO.Path]::GetRelativePath($pool.classes,$file.FullName).Replace('\','/');sha256=(Get-ToolHash $file.FullName)}})
    $records+=@(foreach($file in Get-ChildItem -LiteralPath $pool.sources -File -Recurse -Filter '*.java'){@{name='SOURCE/'+[IO.Path]::GetRelativePath($pool.sources,$file.FullName).Replace('\','/');sha256=(Get-ToolHash $file.FullName)}})
    $records+=@{name='FIXTURE/fixtures-v1.json';sha256=(Get-ToolHash $fixture)}
    foreach($case in $pool.cases){
        $manifest="$output/$($case.id)-manifest.tsv";$mutated=@($records|ForEach-Object {@{name=$_.name;sha256=$_.sha256}})
        if($case.id -ceq 'missing-hash'){$mutated=@($mutated|Select-Object -Skip 1)}
        if($case.id -ceq 'wrong-hash'){$mutated[0].sha256='0'*64}
        Write-AuditManifest $manifest $mutated
        $directory="$output/$($case.id)";$report="$directory/report.tsv"
        $native=ControlNative $case.id 'java' @('-Xmx128m','-cp',$toolClasses,'ResolverClosureAudit','audit',$pool.classes,$pool.sources,$fixture,$manifest,(Join-Path $PSScriptRoot ('controls/config/'+$pool.policy)),(Join-Path $PSScriptRoot ('controls/config/'+$case.id+'-seed.tsv')),$report) $case.expectedExit
        $decoded=Read-AuditTsv $report;$text=(@($decoded|ForEach-Object {$_.tag+' | '+($_.values -join ' | ')}) -join "`n")
        $passed=$text -match $case.expectedDiagnostic -and $text -match $case.expectedEdge
        if($pool.label.StartsWith('scalar-',[StringComparison]::Ordinal)){$passed=$passed -and $text -match $case.expectedCallback}
        Require-Audit $passed ('Expected scanner diagnostic/edge absent: '+$case.id)
        $results+=@{id=$case.id;passed=$passed;nativeExit=$native.nativeExit;expectedExit=$case.expectedExit;terminal=(Get-AuditRecord "$directory/terminal.json");report=(Get-AuditRecord $report);applicationFixtureMethodsInvoked=$false}
    }
}
foreach($record in @($audit.auditorClasses)+@($audit.auditorSource)){Assert-AuditRecord $record}
Require-Audit ($results.Count -eq 21 -and @($results|Where-Object {!$_.passed}).Count -eq 0) 'Fresh scanner control matrix failed.'
Save-AuditJson "$output/result.json" @{schema='local-resolver-auditor-controls-v1';completed=$true;allPassed=$true;packageSha256=$package;auditResult=(Get-AuditRecord $AuditResult);original=15;exactOverloads=4;exactScalars=2;cases=$results;applicationFixtureMethodsInvoked=$false;existingMachineQualificationTransferred=$false}
@{result="$output/result.json";sha256=(Get-ToolHash "$output/result.json");freshControlsPassed=21;R70='PENDING_PROOF_AND_NATIVE70'}|ConvertTo-Json
