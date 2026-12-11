#requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Inputs,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedFreezeSha256,
    [Parameter(Mandatory)][string]$JdkHome,
    [ValidatePattern('^attempt-[0-9]{3}$')][string]$Attempt='attempt-001',
    [switch]$ExecuteJvm
)
. (Join-Path $PSScriptRoot 'Common.ps1')
$package=Assert-AuditPackage
Assert-AuditJdk $JdkHome
$root=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Inputs))
Require-Audit ((Get-ToolHash "$root/preexecution-freeze.json") -ceq $ExpectedFreezeSha256) 'Audit preparation freeze differs.'
$freeze=Read-AuditJson "$root/preexecution-freeze.json";$bound=Read-AuditJson $Inputs
Require-Audit ($bound.schema -ceq 'local-resolver-audit-inputs-v1' -and $bound.packageSha256 -ceq $package -and $freeze.packageSha256 -ceq $package) 'Local audit package/input contract differs.'
foreach($file in $freeze.files){Assert-AuditRecord $file}
$policy=Read-AuditTsv $bound.policy.path;$seeds=Read-AuditTsv $bound.seeds.path
Require-Audit (@($policy|Where-Object tag -CEQ 'METHOD').Count -eq 85 -and @($policy|Where-Object tag -CEQ 'TYPE').Count -eq 9 -and @($policy|Where-Object tag -CEQ 'BOOTSTRAP').Count -eq 2 -and @($policy|Where-Object tag -CEQ 'CHECKPOINT').Count -eq 7 -and $seeds.Count -eq 5) 'Finite policy/seed/checkpoint scope differs.'
if(!$ExecuteJvm){'LOCAL_RESOLVER_AUDIT_INPUTS_BOUND_PROOF_PENDING_NO_JVM';return}
Require-Audit (Test-Path -LiteralPath "$JdkHome/bin/javac.exe") 'Explicit JDK27 home required.'
$output="$root/execution/$Attempt"
Require-Audit (!(Test-Path -LiteralPath $output)) 'Preserve prior local audit execution.'
[IO.Directory]::CreateDirectory("$output/tool-classes")|Out-Null
$source=Join-Path $PSScriptRoot 'src/ResolverClosureAudit.java'
$compile=Invoke-DetektProcess 'resolver-auditor-javac' "$JdkHome/bin/javac.exe" @('-Xlint:all','-Werror','-encoding','UTF-8','--release','27','-d',"$output/tool-classes",$source) "$output/compile"
Require-Audit $compile.passed 'Auditor compiler failed or warned.'
$binaries=@(Get-ChildItem -LiteralPath "$output/tool-classes" -File -Filter '*.class')
Require-Audit ($binaries.Count -eq 4 -and @($binaries|Where-Object {$_.Name -cnotmatch '^ResolverClosureAudit(?:\$(?:Checkpoint|Member|Rule))?\.class$'}).Count -eq 0) 'Exact auditor four-class closure required.'
$runs=@();$closures=@()
foreach($pool in $bound.pools){
    foreach($mode in @('inventory','audit')){
        $name=$pool.label+'-'+$mode;$directory="$output/$name";$report="$directory/report.tsv"
        $manifest=if($mode -ceq 'audit'){$pool.manifest.path}else{'-'}
        $policyPath=if($mode -ceq 'audit'){$bound.policy.path}else{'-'}
        $seedsPath=if($mode -ceq 'audit'){$bound.seeds.path}else{'-'}
        $native=Invoke-DetektProcess $name "$JdkHome/bin/java.exe" @('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',"$output/tool-classes",'ResolverClosureAudit',$mode,$pool.root,$bound.sourceRoot,$bound.fixture.path,$manifest,$policyPath,$seedsPath,$report) $directory
        Require-Audit $native.passed 'Actual inventory/audit failed or warned.'
        $rows=Read-AuditTsv $report
        $runs+=@{name=$name;terminal=(Get-AuditRecord "$directory/terminal.json");report=(Get-AuditRecord $report);nativePid=$native.pid;nativeExit=$native.nativeExit}
        if($mode -ceq 'audit'){
            $counts=@($rows|Where-Object tag -CEQ 'COUNTS');$roots=@($rows|Where-Object tag -CEQ 'SEED');$sites=@($rows|Where-Object tag -CEQ 'CONTROLLED_CHECKPOINT')
            Require-Audit ($counts.Count -eq 1 -and $roots.Count -eq 5 -and $sites.Count -eq 7 -and @($rows|Where-Object tag -CEQ 'FAILURE').Count -eq 0 -and @($rows|Where-Object {$_.tag -ceq 'RESULT' -and $_.values[0] -ceq 'PASS'}).Count -eq 1) 'Actual finite closure failed.'
            $closures+=@{label=$pool.label;methods=@($rows|Where-Object tag -CEQ 'REACHABLE'|ForEach-Object {$_.values -join ' | '}|Sort-Object -CaseSensitive);checkpoints=@($sites|ForEach-Object {$_.values -join ' | '});counts=$counts[0].values;report=(Get-AuditRecord $report)}
        }
    }
}
Require-Audit ($closures.Count -eq 2 -and ($closures[0].methods -join "`n") -ceq ($closures[1].methods -join "`n") -and ($closures[0].checkpoints -join "`n") -ceq ($closures[1].checkpoints -join "`n")) 'Packaged and paired closures/checkpoint sites differ.'
$review=Invoke-DetektProcess 'compiled-checkpoint-review' "$JdkHome/bin/javap.exe" @('-J-Xmx128m','-J-XX:ActiveProcessorCount=1','-p','-c','-v',$bound.callbackClass.path) "$output/compiled-checkpoint-review"
Require-Audit $review.passed 'Actual checkpoint disassembly failed or warned.'
$text=$review.stdout
$body=[regex]::Match($text,'(?s)private static final kotlin\.Unit prepare\$lambda\$0\(kotlin\.coroutines\.CoroutineContext\);.*?Code:\s*(.*?)\s*LineNumberTable:')
Require-Audit $body.Success 'Exact owned checkpoint body missing.'
$instructions=@([regex]::Matches($body.Groups[1].Value,'(?m)^\s*\d+:\s*([a-z_0-9]+).*')|ForEach-Object {$_.Groups[1].Value})
Require-Audit (($instructions -join ',') -ceq 'aload_0,invokestatic,getstatic,areturn' -and $body.Value.Contains('kotlinx/coroutines/JobKt.ensureActive:(Lkotlin/coroutines/CoroutineContext;)V') -and $body.Value.Contains('kotlin/Unit.INSTANCE:Lkotlin/Unit;')) 'Checkpoint body has an unreviewed operation.'
Require-Audit ($text.Contains('REF_invokeStatic kotlinxmlsigner/verification/XmlReferenceProbeSessions.prepare$lambda$0:(Lkotlin/coroutines/CoroutineContext;)Lkotlin/Unit;') -and $text.Contains('invoke:(Lkotlin/coroutines/CoroutineContext;)Lkotlin/jvm/functions/Function0;')) 'Checkpoint bootstrap target/capture differs.'
Require-Audit ([regex]::IsMatch($text,'(?s)\d+: aload_2\s*\d+: invokedynamic[^\r\n]*\r?\n\s*\d+: invokevirtual[^\r\n]*Method work:') -and [regex]::IsMatch($text,'(?s)\d+: aload_2\s*\d+: invokespecial[^\r\n]*XmlSelectionWork\."<init>"[^\r\n]*Function0;\)V')) 'Owned context/checkpoint forwarding differs.'
$constructor=[regex]::Match($text,'(?s)private kotlinxmlsigner\.verification\.XmlReferenceProbeSessions\(\);.*?Code:\s*(.*?)\s*LineNumberTable:')
$initializer=[regex]::Match($text,'(?ms)^  static \{\};.*?Code:\s*(.*?)(?=^})')
Require-Audit ($constructor.Success -and $initializer.Success) 'Owned singleton construction review missing.'
$constructorInstructions=@([regex]::Matches($constructor.Groups[1].Value,'(?m)^\s*\d+:\s*([a-z_0-9]+).*')|ForEach-Object {$_.Groups[1].Value})
$initializerInstructions=@([regex]::Matches($initializer.Groups[1].Value,'(?m)^\s*\d+:\s*([a-z_0-9]+).*')|ForEach-Object {$_.Groups[1].Value})
Require-Audit (($constructorInstructions -join ',') -ceq 'aload_0,invokespecial,return' -and $constructor.Value.Contains('java/lang/Object."<init>":()V') -and ($initializerInstructions -join ',') -ceq 'new,dup,invokespecial,putstatic,return' -and $initializer.Value.Contains('Field INSTANCE:Lkotlinxmlsigner/verification/XmlReferenceProbeSessions;')) 'Unreviewed singleton initialization operation.'
foreach($file in $freeze.files){Assert-AuditRecord $file}
$result=@{schema='local-resolver-static-audit-result-v1';passed=$true;packageSha256=$package;inputFreeze=(Get-AuditRecord "$root/preexecution-freeze.json");inputs=(Get-AuditRecord $Inputs);auditorSource=(Get-AuditRecord $source);auditorClasses=@($binaries|ForEach-Object {Get-AuditRecord $_.FullName});jdkRelease=(Get-AuditRecord "$JdkHome/release");runs=$runs;closures=$closures;checkpointReview=@{nativePid=$review.pid;nativeExit=0;instructions=$instructions;constructorInstructions=$constructorInstructions;initializerInstructions=$initializerInstructions;objectInitializationReviewed=$true;forwarding='EXACT_OWNED_CONTEXT_TO_ENSURE_ACTIVE';stdout=(Get-AuditRecord "$output/compiled-checkpoint-review/stdout.log");terminal=(Get-AuditRecord "$output/compiled-checkpoint-review/terminal.json")};fingerprints=$bound.fingerprints;controls='SEPARATE_FRESH_REQUIRED';R70='PENDING_NATIVE70';releaseQualified=$false;scope='Five post-snapshot resolver/selection operations with the exact controlled checkpoint only; not creator/codec/JCA/OS purity.'}
Save-AuditJson "$output/result.json" $result
@{result="$output/result.json";sha256=(Get-ToolHash "$output/result.json");staticClosurePassed=$true;proof='PENDING_FRESH_SCANNER_CONTROLS_AND_LOCAL_ADMISSION';nativeR70='PENDING'}|ConvertTo-Json
