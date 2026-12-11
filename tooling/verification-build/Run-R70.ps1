param(
    [Parameter(Mandatory)][string]$CallerManifest,
    [Parameter(Mandatory)][string]$ArtifactManifest,
    [Parameter(Mandatory)][string]$OriginResult,
    [Parameter(Mandatory)][string]$Proof,
    [Parameter(Mandatory)][string]$OutputDirectory
)
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/../verification-audit/Common.ps1"
. "$PSScriptRoot/../verification-runner/ArgumentFile.ps1"
& "$PSScriptRoot/../verification-audit/Validate-R70Proof.ps1" -Proof $Proof -ArtifactManifest $ArtifactManifest | Write-Host
$callers = Get-Content -Raw -LiteralPath $CallerManifest | ConvertFrom-Json -AsHashtable
$artifacts = Get-Content -Raw -LiteralPath $ArtifactManifest | ConvertFrom-Json -AsHashtable
$origin = Get-Content -Raw -LiteralPath $OriginResult | ConvertFrom-Json -AsHashtable
$proofValue = Get-Content -Raw -LiteralPath $Proof | ConvertFrom-Json -AsHashtable
$internal = @($callers.pools | Where-Object name -CEQ 'internal')
if ($internal.Count -ne 1 -or $internal[0].kind -cne 'JAR' -or $callers.productJar.sha256 -cne $artifacts.artifacts.classesJar.sha256 -or
    $origin.schema -cne 'local-runtime-origin-construction-v1' -or !$origin.passed -or !$origin.positiveAndWrongHashNativeControlsPassed) { throw 'Admitted current caller/product/origin required.' }
foreach ($record in @($internal[0], $callers.productJar, $origin.originAgent, $origin.resourceManifest) + @($artifacts.runtimeLibraries.implementation)) {
    $actual = Get-BuildRecord $record.path
    if ($actual.sha256 -cne $record.sha256) { throw 'Current native R70 input changed.' }
}
$audit = Get-Content -Raw -LiteralPath $proofValue.auditResult.path | ConvertFrom-Json -AsHashtable
$reviewedInputs = Get-Content -Raw -LiteralPath $audit.inputs.path | ConvertFrom-Json -AsHashtable
$archive = [IO.Compression.ZipFile]::OpenRead($internal[0].path)
try {
    $callbacks = @($archive.Entries | Where-Object FullName -CEQ 'kotlinxmlsigner/verification/XmlReferenceProbeSessions.class')
    if ($callbacks.Count -ne 1) { throw 'The packaged R70 callback must occur exactly once.' }
    $stream = $callbacks[0].Open()
    try { $callbackHash = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($stream)) }
    finally { $stream.Dispose() }
    if ($callbackHash -cne $reviewedInputs.callbackClass.sha256) { throw 'The packaged R70 callback differs from the audited bytecode.' }
} finally { $archive.Dispose() }
$scope = Get-AuditProductScope ($reviewedInputs['productScope'] ?? 'Full37')
Assert-AuditRecord $origin.inputs
$originInputs = Read-AuditJson $origin.inputs.path
$producerRecord = Get-BuildRecord $ArtifactManifest
if ($originInputs.schema -cne 'local-runtime-origin-inputs-v1' -or
    ($originInputs['productScope'] ?? 'Full37') -cne $scope.name -or
    $originInputs.producer.path -ine $producerRecord.path -or $originInputs.producer.sha256 -cne $producerRecord.sha256) {
    throw 'Origin construction differs from the current R70 product scope.'
}
$parser = @($artifacts.runtimeLibraries | Where-Object coordinate -CEQ 'io.github.carloshbcabral.kotlinxmlsigner:xmlutil-core-jvm:1.0.2.1-kxs.1')
if ($parser.Count -ne 1) { throw 'The maintained parser implementation is required.' }
$protectedCount = $scope.resources
$productOrigins = @($origin.measuredClasses | Where-Object relativePath -CLike 'kotlinxmlsigner/*.class')
$parserOrigins = @($origin.measuredClasses | Where-Object relativePath -CMatch '^nl/adaptivity/xmlutil/core/KtXmlReader(?:\$.*)?\.class$')
if ($origin.nativeResourceRows -ne $protectedCount -or $origin.measuredClasses.Count -ne $protectedCount -or
    $productOrigins.Count -ne $scope.productClasses -or $parserOrigins.Count -ne $scope.parserClasses -or
    @($productOrigins | Where-Object jar -INE $artifacts.artifacts.classesJar.path).Count -ne 0 -or
    @($parserOrigins | Where-Object jar -INE $parser[0].implementation.path).Count -ne 0) {
    throw 'R70 product and parser origins differ from the selected runtime.'
}
$expectedOrigins = [IO.File]::ReadAllLines($origin.resourceManifest.path)
if ($expectedOrigins.Count -ne $protectedCount) { throw 'R70 origin manifest row count differs.' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Preserve the previous native R70 attempt.' }
[void][IO.Directory]::CreateDirectory($output)
$classpath = @($internal[0].path, $callers.productJar.path) + @($artifacts.runtimeLibraries.implementation.path)
$arguments = @('-Xmx256m', '-XX:ActiveProcessorCount=1', ('-javaagent:' + $origin.originAgent.path + '=' + $origin.resourceManifest.path + '|' + "$output/origin.tsv"), '-cp', ($classpath -join [IO.Path]::PathSeparator), 'kotlinxmlsigner.verification.XmlReferenceProbe')
$transport = Write-JdkArgumentFile $arguments "$output/java.args"
$native = Invoke-VerificationChild "$env:JAVA_HOME/bin/java.exe" @('@' + "$output/java.args") "$output/java" 120
[IO.File]::WriteAllText("$output/report.json", $native.stdout)
if (!$native.passed) { throw 'Current native R70 process failed or warned.' }
$report = $native.stdout | ConvertFrom-Json -AsHashtable
$expected = @(1..70 | ForEach-Object { 'R{0:D3}' -f $_ })
if (!$report.completed -or !$report.allPassed -or $report.cases.Count -ne 70 -or ($report.cases.id -join '|') -cne ($expected -join '|') -or @($report.cases | Where-Object status -CNE 'PASS').Count -ne 0 -or $report.matrixSha256 -cne 'bcd222f0e383132106730a91cb0966b0454cacf72ec6cae5eaf2b3edd1c34d15' -or $report.closedResolverAudit -cne 'HASH_BOUND') { throw 'Exact native R70 cases and reviewed binding required.' }
$fields = @{ closedResolverSourceSha256 = 'Source'; closedResolverAndroidClassesSha256 = 'AndroidClasses'; closedResolverHostClassesSha256 = 'HostClasses'; closedResolverDependenciesSha256 = 'Dependencies' }
foreach ($name in $fields.Keys) { if ($report[$name] -cne $proofValue.fingerprints[$fields[$name]]) { throw 'Native R70 report does not bind the current reviewed proof.' } }
if ($report.closedResolverAuditSha256 -cne (Get-BuildRecord $Proof).sha256) { throw 'Native R70 proof hash differs.' }
$actualOrigins = [IO.File]::ReadAllLines("$output/origin.tsv")
if ($actualOrigins.Count -ne $protectedCount -or ($expectedOrigins -join "`n") -cne ($actualOrigins -join "`n")) { throw 'Actual R70 product/parser origin tuples differ.' }
Write-BuildJson "$output/result.json" @{ schema = 'current-packaged-r70-behavior-v1'; passed = $true; nativeCases = 70; nativeExit = $native.nativeExit; warnings = $native.warnings; report = Get-BuildRecord "$output/report.json"; nativeProcess = Get-BuildRecord "$output/java/result.json"; originReceipt = Get-BuildRecord "$output/origin.tsv"; proof = Get-BuildRecord $Proof; callerManifest = Get-BuildRecord $CallerManifest; callbackSha256 = $callbackHash; argumentTransport = $transport; androidCredit = $false; coverageCredit = $false; releaseQualified = $false }
@{ passed = $true; nativeCases = 70; report = "$output/report.json"; result = "$output/result.json" } | ConvertTo-Json
