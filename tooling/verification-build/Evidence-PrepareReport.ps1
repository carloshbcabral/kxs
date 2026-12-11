param(
    [Parameter(Mandatory)][string]$Collection,
    [Parameter(Mandatory)][string]$ControllerDirectory,
    [Parameter(Mandatory)][string]$CoverageTools,
    [Parameter(Mandatory)][string]$VendorIdentity,
    [Parameter(Mandatory)][string]$VendorIntellijReceipt,
    [Parameter(Mandatory)][string]$VendorJacocoReceipt,
    [Parameter(Mandatory)][string]$JavaHome,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$ReuseSuccessfulPrefix
)
. (Join-Path $PSScriptRoot 'Evidence-Collection.ps1')
$admitted=Get-EvidenceCollection $Collection $ControllerDirectory
$reuse=$null
if($ReuseSuccessfulPrefix){
    $reuse=Get-Content -LiteralPath $ReuseSuccessfulPrefix -Raw|ConvertFrom-Json -AsHashtable
    if($reuse.schema -cne 'packaged-evidence-successful-reporter-prefix-v1' -or !$reuse.passed -or $reuse.nativeJobsReused -ne 2 -or $reuse.newNativeProcesses -ne 0 -or $reuse.originalParentExit -ne 1 -or $reuse.originalParentProcessReceiptPresent -or $reuse.nativeReporterResultRewritten -or $reuse.originalPreparationValue.collection.sha256 -cne (Get-BuildRecord $Collection).sha256){throw 'Explicit successful native-prefix admission differs.'}
    foreach($record in @($reuse.bindings)+@($reuse.qaResources)+@($reuse.originalPreparation,$reuse.qaCompile,$reuse.intellijNative,$reuse.intellijXml,$reuse.intellijSummary,$reuse.intellijLog,$reuse.intellijArgumentFile)){
        $actual=Get-Item -LiteralPath $record.path
        if($actual.PSIsContainer -or $actual.Length -ne $record.bytes -or (Get-FileHash -LiteralPath $actual.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $record.sha256){throw 'Reused native-prefix bytes changed.'}
    }
}
$tools=Get-Content -LiteralPath $CoverageTools -Raw|ConvertFrom-Json -AsHashtable
if($tools.schema -cne 'kxs-native-coverage-tools-v1' -or $tools.intellijVersion -cne '1.0.777' -or $tools.jacocoVersion -cne '0.8.16' -or $tools.intellijLibraries.Count -ne 3 -or $tools.nativeChecksResources.Count -ne 2){throw 'Selected qualified reporter tool scope differs.'}
foreach($record in @($tools.intellijLibraries)+@($tools.jacocoLibraries)+@($tools.nativeChecksResources)+@($tools.nativeChecksSource,$tools.reportingPackage)){Assert-EvidenceRecord $record}
$vendor=Read-EvidenceProperties $VendorIdentity
if($vendor.schema -cne 'coverage-identity-v1' -or $vendor.kind -cne 'vendor' -or @($vendor.Keys|Where-Object {$_.StartsWith('class.',[StringComparison]::Ordinal)}).Count -ne 8){throw 'Actual maintained-patch vendor identity is required.'}
foreach($engine in @('intellij','jacoco')){
    $path=if($engine -ceq 'intellij'){$VendorIntellijReceipt}else{$VendorJacocoReceipt}
    $receipt=Read-EvidenceProperties $path
    if($receipt.schema -cne 'coverage-receipt-v1' -or $receipt.identity -cne (Get-BuildRecord $VendorIdentity).sha256 -or $receipt.engine.ToUpperInvariant() -cne $engine.ToUpperInvariant() -or $receipt.nativeExit -cne '0'){throw 'Current vendor receipt outcome/engine/identity differs.'}
    foreach($key in @('data','log')){if((Get-BuildRecord $receipt[$key]).sha256 -cne $receipt[$key+'Sha256']){throw 'Current vendor receipt payload changed.'}}
}
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(Test-Path -LiteralPath $output){throw 'Preserve the previous evidence reporter preparation.'}
[void][IO.Directory]::CreateDirectory($output)
$original=[IO.File]::ReadAllText($tools.nativeChecksSource.path)
$old='changed(identity, "kind", "evidence")'
$replacement='changed(identity, "kind", "core")'
if($original.Split($old,[StringSplitOptions]::None).Count -ne 2 -or $original.Contains($replacement,[StringComparison]::Ordinal)){throw 'Native integrity scope adaptation is no longer unique.'}
$changed=$original.Replace($old,$replacement)
if($changed.Replace($replacement,$old) -cne $original){throw 'Native integrity scope adaptation changed another byte.'}
$source=Join-Path $output 'source/kxscoverageqa/NativeChecks.java'
[void][IO.Directory]::CreateDirectory((Split-Path -Parent $source))
[IO.File]::WriteAllText($source,$changed,[Text.UTF8Encoding]::new($false))
$init=@'
import java.io.File
import java.util.Properties
import org.gradle.testing.jacoco.tasks.JacocoReport
import org.gradle.kotlin.dsl.register

gradle.projectsEvaluated {
    val consumer = rootProject.project(":evidence-verification")
    val input = consumer.providers.gradleProperty("evidenceReadbackProperties").get()
    val fields = Properties().apply { File(input).reader(Charsets.UTF_8).use(::load) }
    check(fields.keys == setOf("classRoot", "sourceRoot", "xml", "html", "trace0", "trace1", "trace2", "trace3", "trace4", "trace5", "trace6", "trace7"))
    consumer.tasks.register<JacocoReport>("readPackagedEvidenceJacoco") {
        group = "verification"
        description = "Reports eight admitted packaged-evidence traces without replaying collectors."
        executionData.setFrom((0 until 8).map { File(fields.getProperty("trace$it")) })
        classDirectories.setFrom(File(fields.getProperty("classRoot")))
        sourceDirectories.setFrom(File(fields.getProperty("sourceRoot")))
        reports {
            xml.required.set(true)
            xml.outputLocation.set(File(fields.getProperty("xml")))
            csv.required.set(false)
            html.required.set(false)
            html.outputLocation.set(File(fields.getProperty("html")))
        }
        doFirst {
            check(!reports.xml.outputLocation.get().asFile.exists())
            check(classDirectories.asFileTree.matching { include("**/*.class") }.files.size == 92)
            check(sourceDirectories.asFileTree.matching { include("**/*.kt") }.files.size == 41)
            check(executionData.files.size == 8 && executionData.files.all { it.isFile && it.length() > 0 })
        }
    }
}
'@
$initPath=Join-Path $output 'evidence-report.init.gradle.kts'
[IO.File]::WriteAllText($initPath,$init+"`n",[Text.UTF8Encoding]::new($false))
$suffix=if($IsWindows){'.exe'}else{''}
$bindings=@((Get-BuildRecord $Collection),(Get-BuildRecord $CoverageTools),(Get-BuildRecord $VendorIdentity),(Get-BuildRecord $VendorIntellijReceipt),(Get-BuildRecord $VendorJacocoReceipt),(Get-BuildRecord "$ControllerDirectory/launch.json"),(Get-BuildRecord "$ControllerDirectory/result.json"),(Get-BuildRecord "$ControllerDirectory/stdout.log"),(Get-BuildRecord "$ControllerDirectory/stderr.log"))
foreach($file in @('Evidence-Collection.ps1','Evidence-Common.ps1','Evidence-PrepareReport.ps1','Evidence-Report.ps1','Evidence-ReporterGuard.ps1','Common.ps1','Gradle-Child.ps1')){$bindings+=Get-BuildRecord (Join-Path $PSScriptRoot $file)}
$freeze=@{schema='packaged-evidence-report-preparation-v1';passed=$true;collection=(Get-BuildRecord $Collection);collectionController=[IO.Path]::GetFullPath($ControllerDirectory);tools=(Get-BuildRecord $CoverageTools);vendorIdentity=(Get-BuildRecord $VendorIdentity);vendorIntellijReceipt=(Get-BuildRecord $VendorIntellijReceipt);vendorJacocoReceipt=(Get-BuildRecord $VendorJacocoReceipt);java=(Get-BuildRecord (Join-Path $JavaHome "bin/java$suffix"));javac=(Get-BuildRecord (Join-Path $JavaHome "bin/javac$suffix"));scopeAdaptation=@{source=(Get-BuildRecord $source);original=$tools.nativeChecksSource;old=$old;replacement=$replacement;changes=1;inverseRestoresOriginal=$true;algorithmChanged=$false};initScript=(Get-BuildRecord $initPath);bindings=$bindings;nativeProcessesStarted=0;workloadsReplayed=0;coverageCredit=0;reusedNativePrefix=if($reuse){Get-BuildRecord $ReuseSuccessfulPrefix}else{$null}}
if($reuse -and ($reuse.originalPreparationValue.scopeAdaptation.source.sha256 -cne $freeze.scopeAdaptation.source.sha256 -or $reuse.originalPreparationValue.java.sha256 -cne $freeze.java.sha256 -or $reuse.originalPreparationValue.tools.sha256 -cne $freeze.tools.sha256)){throw 'Successful native prefix source/runtime/tool bytes are not reusable.'}
Write-BuildJson (Join-Path $output 'preparation.json') $freeze
Write-Output 'PACKAGED_EVIDENCE_REPORT_PREPARATION_IO_PASS_NO_NATIVE_STARTED'
