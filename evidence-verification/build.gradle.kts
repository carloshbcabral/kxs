import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.time.Duration
import java.util.HexFormat
import java.util.zip.ZipFile
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.dsl.LockMode
import org.gradle.api.attributes.Category
import org.gradle.api.attributes.Usage
import org.gradle.api.attributes.java.TargetJvmEnvironment
import org.gradle.api.file.RegularFile
import org.gradle.api.provider.Provider
import org.gradle.api.tasks.TaskProvider
import org.gradle.testing.jacoco.plugins.JacocoTaskExtension
import org.gradle.testing.jacoco.tasks.JacocoReport
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.plugin.KotlinPlatformType
import org.jetbrains.kotlin.gradle.tasks.KotlinJvmCompile

plugins {
    alias(libs.plugins.kotlin.jvm)
    jacoco
}

// Development callers use the actual release AAR and its Android implementation variants.
// Product sources are read for source identity/coverage only and are never caller compiler inputs.
evaluationDependsOn(":evidence-core")

val evidenceProducer = project(":evidence-core")
val evidenceCoordinate =
    "${evidenceProducer.group}:kotlinxmlsigner-evidence:${evidenceProducer.version}"
val evidenceScopeFile = layout.projectDirectory.file("artifact-scopes.json")
val evidenceScopes = JsonSlurper().parse(evidenceScopeFile.asFile) as Map<*, *>

check(evidenceScopes["schema"] == "evidence-artifact-scopes-v1")

val evidenceScope =
    (evidenceScopes["versions"] as Map<*, *>)[evidenceProducer.version.toString()] as? Map<*, *>
        ?: error("The evidence version has no declared Android artifact scope.")
val evidenceClassCount = (evidenceScope["classCount"] as Number).toInt()
val evidenceSourceCount = (evidenceScope["sourceCount"] as Number).toInt()
val evidenceArtifactDirectory = evidenceScope["artifactDirectory"] as String
val evidenceCallerDirectory = evidenceScope["callerDirectory"] as String
val evidenceReportDirectory = evidenceScope["reportDirectory"] as String
val evidenceSourceArchive =
    evidenceProducer.tasks.named<Zip>("sourceReleaseJar").flatMap { it.archiveFile }
val evidenceAndroidRuntime =
    configurations.create("packagedEvidenceAndroidRuntime") {
        isCanBeConsumed = false
        isCanBeResolved = true
        attributes {
            attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
            attribute(Category.CATEGORY_ATTRIBUTE, objects.named(Category.LIBRARY))
            attribute(
                TargetJvmEnvironment.TARGET_JVM_ENVIRONMENT_ATTRIBUTE,
                objects.named(TargetJvmEnvironment.ANDROID),
            )
            attribute(KotlinPlatformType.attribute, KotlinPlatformType.androidJvm)
        }
    }
// AGP runtime variants expose implementation class artifacts. The complete release AAR is
// consumed from the normal packaging task's public declared outputs, with its task dependency.
val evidenceAarTask = evidenceProducer.tasks.named("bundleReleaseAar")
val evidenceAarFiles =
    files(evidenceAarTask.map { task -> task.outputs.files.filter { it.extension == "aar" } })
        .builtBy(evidenceAarTask)
val evidenceDependencyView =
    evidenceAndroidRuntime.incoming.artifactView {
        componentFilter { it is ModuleComponentIdentifier }
    }
val evidenceArtifactAttempt =
    providers.gradleProperty("evidenceArtifactAttempt").orElse("attempt-001")

check(Regex("attempt-[0-9]{3}").matches(evidenceArtifactAttempt.get()))

val packagedEvidenceRoot =
    layout.buildDirectory.dir(
        evidenceArtifactAttempt.map { "$evidenceArtifactDirectory/$it" },
    )
val packagedEvidenceJar = packagedEvidenceRoot.map { it.file("product/classes.jar") }
val packagedEvidenceClassRoot = packagedEvidenceRoot.map { it.dir("product-classes") }
val packagedEvidenceRuntime =
    files(fileTree(packagedEvidenceRoot.map { it.dir("runtime") }) { include("*.jar") })
        .builtBy("exportPackagedEvidenceArtifact")
val evidenceSourceManifestFile = layout.projectDirectory.file("test-inputs/source-manifest.json")
val evidenceRegistryFile = layout.projectDirectory.file("test-inputs/registry.json")
val evidenceInputManifestFile = layout.projectDirectory.file("test-inputs/input-manifest.json")
val evidenceSourceRecords =
    (JsonSlurper().parse(evidenceSourceManifestFile.asFile) as Map<*, *>)["sources"] as List<*>

check(evidenceSourceRecords.isNotEmpty()) { "The evidence caller source inventory is empty." }

val evidenceCoverageSourceRoot =
    rootProject.layout.projectDirectory.dir(
        "verification/src/main/kotlin/kotlinxmlsigner/verification/coverage",
    )
val evidenceSharedCoverageSources = fileTree(evidenceCoverageSourceRoot) { include("*.kt") }

check(evidenceSharedCoverageSources.files.size == 5) {
    "Exactly five shared coverage helpers are required."
}

val evidenceCallerSourceFiles =
    files(
        evidenceSourceRecords.map { rootProject.file((it as Map<*, *>)["path"] as String) },
        evidenceSharedCoverageSources,
    )
val evidenceCallerClasses =
    layout.buildDirectory.dir(
        evidenceArtifactAttempt.map { "classes/kotlin/$evidenceCallerDirectory/$it" },
    )

kotlin {
    jvmToolchain(27)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
        freeCompilerArgs.addAll("-Xjsr305=strict", "-Xexplicit-api=strict")
        freeCompilerArgs.add(packagedEvidenceJar.map { "-Xfriend-paths=${it.asFile.absolutePath}" })
    }
    sourceSets.main {
        kotlin.setSrcDirs(listOf("src/main/kotlin", evidenceCoverageSourceRoot.asFile))
        kotlin.setExcludes(listOf("raw/**"))
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

val intellijAgent =
    configurations.create("intellijAgent") {
        isCanBeConsumed = false
        isTransitive = false
    }
val intellijReporter =
    configurations.create("intellijReporter") {
        isCanBeConsumed = false
        isTransitive = false
    }

dependencies {
    add(
        evidenceAndroidRuntime.name,
        project(mapOf("path" to ":evidence-core", "configuration" to "releaseRuntimeElements")),
    )
    compileOnly(libs.intellij.coverage.agent)
    compileOnly(libs.intellij.coverage.reporter) { isTransitive = false }
    add(intellijAgent.name, libs.intellij.coverage.agent)
    add(intellijReporter.name, libs.intellij.coverage.agent)
    add(intellijReporter.name, libs.intellij.coverage.reporter)
    add(intellijReporter.name, libs.intellij.coverage.report.builder)
}

sourceSets.main {
    compileClasspath =
        files(
            packagedEvidenceJar,
            packagedEvidenceRuntime,
            configurations.compileClasspath.map { selected ->
                selected.filter { !it.name.startsWith("kotlin-stdlib-") }
            },
        )
    runtimeClasspath = files(evidenceCallerClasses, packagedEvidenceJar, packagedEvidenceRuntime)
}

tasks.named<KotlinJvmCompile>("compileKotlin") {
    destinationDirectory.set(evidenceCallerClasses)
    dependsOn("exportPackagedEvidenceArtifact")
    inputs.file(evidenceSourceManifestFile)
    inputs.files(evidenceCallerSourceFiles)
    doFirst {
        val actual = sources.files.map { it.canonicalFile }.toSet()
        check(
            actual == evidenceCallerSourceFiles.files.map { it.canonicalFile }.toSet() &&
                actual.size ==
                    evidenceSourceRecords.size + evidenceSharedCoverageSources.files.size,
        ) {
            "Caller compilation must contain the exact test and reporter source inventories."
        }
        evidenceSourceRecords.forEach { value ->
            val row = value as Map<*, *>
            check(evidenceSha(rootProject.file(row["path"] as String)) == row["sha256"]) {
                "Curated evidence caller source changed."
            }
        }
        check(packagedEvidenceRuntime.files.size == 6) {
            "Normal Android evidence runtime closure changed."
        }
    }
}

dependencyLocking {
    lockAllConfigurations()
    lockMode.set(LockMode.STRICT)
}

jacoco { toolVersion = libs.versions.jacoco.get() }

tasks.withType<JavaExec>().configureEach {
    maxHeapSize = "256m"
    timeout.set(Duration.ofSeconds(120))
}

val evidenceCollectionAttempt =
    providers.gradleProperty("evidenceCollectionAttempt").orElse("attempt-001")

check(Regex("attempt-[0-9]{3}").matches(evidenceCollectionAttempt.get()))

val evidenceRepositoryDirectory = rootProject.projectDir

val evidenceRunRoot =
    layout.buildDirectory.dir(evidenceCollectionAttempt.map { "packaged-coverage/$it" })
val evidenceCompileAdmission = providers.gradleProperty("evidenceCompileReceipt").map(::File)
val evidencePrimaryAdmission = providers.gradleProperty("evidencePrimaryReceipt").map(::File)
val evidenceOriginAdmission = providers.gradleProperty("evidenceOriginBinding").map(::File)
val evidenceReusedAdmission =
    providers.gradleProperty("evidenceReusedCollectorAdmission").map(::File)

fun evidenceObject(file: File): Map<*, *> = JsonSlurper().parse(file) as Map<*, *>

fun evidenceArtifactRecord(file: File): Map<String, Any> =
    mapOf("path" to file.absolutePath, "bytes" to file.length(), "sha256" to evidenceSha(file))

fun evidenceBoundRecord(value: Any?): File {
    val row = value as Map<*, *>
    val file = File(row["path"] as String)
    check(
        file.isFile &&
            file.length() == (row["bytes"] as Number).toLong() &&
            evidenceSha(file) == row["sha256"],
    ) {
        "Evidence admission artifact changed."
    }
    return file
}

fun evidenceAdmissions(): Triple<Map<*, *>, Map<*, *>, Map<*, *>> {
    val compile = evidenceObject(evidenceCompileAdmission.get())
    val primary = evidenceObject(evidencePrimaryAdmission.get())
    val origin = evidenceObject(evidenceOriginAdmission.get())
    check(
        compile["schema"] == "packaged-evidence-compile-receipt-v1" &&
            compile["passed"] == true &&
            compile["nativeExit"] == 0 &&
            compile["exited"] == true &&
            compile["timedOut"] == false &&
            (compile["warnings"] as List<*>).isEmpty(),
    )
    check(
        primary["schema"] == "packaged-evidence-primary-receipt-v1" &&
            primary["passed"] == true &&
            primary["nativeExit"] == 0 &&
            primary["ownFindings"] == 0 &&
            primary["resolutionDiagnostics"] == 0 &&
            (primary["warnings"] as List<*>).isEmpty(),
    )
    check(
        evidenceBoundRecord(compile["callerManifest"]).canonicalFile ==
            packagedEvidenceCallerManifest.get().asFile.canonicalFile &&
            evidenceBoundRecord(primary["callerManifest"]).canonicalFile ==
                packagedEvidenceCallerManifest.get().asFile.canonicalFile,
    )
    check(
        evidenceBoundRecord(primary["compileReceipt"]).canonicalFile ==
            evidenceCompileAdmission.get().canonicalFile,
    )
    val caller = evidenceObject(packagedEvidenceCallerManifest.get().asFile)
    (caller["sourceInputs"] as List<*>).forEach { evidenceBoundRecord(it) }
    (caller["resources"] as List<*>).forEach { evidenceBoundRecord(it) }
    evidenceBoundRecord(caller["registry"])
    evidenceBoundRecord(caller["testInputs"])
    val artifact = evidenceObject(packagedEvidenceManifest.get().asFile)
    check(
        (compile["productJar"] as Map<*, *>)["sha256"] ==
            (artifact["classesJar"] as Map<*, *>)["sha256"] &&
            (primary["productJar"] as Map<*, *>)["sha256"] ==
                (artifact["classesJar"] as Map<*, *>)["sha256"],
    )
    val measured = artifact["measuredClasses"] as List<*>
    check(
        (origin["schema"] == "evidence-origin-binding-v2" ||
            (origin["schema"] == "evidence-origin123-binding-v1" && measured.size == 123)) &&
            origin["passed"] == true &&
            origin["resources"] == measured.size &&
            origin["positiveAndWrongHashControlsPassed"] == true &&
            origin["productMethodsExecuted"] == false,
    ) {
        "Current packaged evidence origin binding is missing or inconsistent."
    }
    val jar = evidenceBoundRecord(artifact["classesJar"])
    check(
        evidenceBoundRecord(origin["productJar"]).canonicalFile == jar.canonicalFile &&
            evidenceBoundRecord(origin["artifact"]).canonicalFile ==
                packagedEvidenceManifest.get().asFile.canonicalFile,
    ) {
        "Evidence origin binding belongs to a different packaged artifact."
    }
    evidenceBoundRecord(origin["agent"])
    evidenceBoundRecord(origin["guardNative"])
    val jarUrl = jar.toURI().toURL().toExternalForm()
    val expectedOrigins =
        measured
            .map { entry ->
                val row = entry as Map<*, *>
                val path = row["relativePath"] as String
                "$path\t${row["sha256"]}\tjar:$jarUrl!/$path"
            }
            .toSet()
    val originRows = evidenceBoundRecord(origin["resourceManifest"]).readLines()
    check(
        expectedOrigins.size == measured.size &&
            originRows.size == measured.size &&
            originRows.toSet() == expectedOrigins,
    ) {
        "Evidence origin manifest differs from the owned packaged class inventory."
    }
    return Triple(compile, primary, origin)
}

// An explicit IO admission preserves a real native-success trace whose controller failed only
// because expected TSV used CRLF and the owned agent wrote LF. No workload is replayed.
fun evidenceReusedCollector(): Map<*, *>? {
    val file = evidenceReusedAdmission.orNull ?: return null
    val admission = evidenceObject(file)
    check(
        admission["schema"] == "evidence-collector-origin-lines-io-admission-v1" &&
            admission["passed"] == true &&
            admission["task"] == "runIntegrationContracts" &&
            admission["engine"] == "jacoco" &&
            admission["matrix"] == "timestamp-request-integration-v1" &&
            admission["cases"] == 27 &&
            admission["resources"] == 92 &&
            admission["orderedOrdinalTuplesEqual"] == true &&
            admission["trimsApplied"] == false &&
            admission["uriNormalizationApplied"] == false &&
            admission["newNativeProcesses"] == 0 &&
            admission["originalControllerExit"] == 1 &&
            admission["originalTaskReceiptExisted"] == false,
    )
    for (key in
        listOf(
            "originalController",
            "originalLaunch",
            "originalStdout",
            "originalStderr",
            "originalRecipe",
            "expectedOrigin",
            "observedOrigin",
            "trace",
            "report",
            "log",
            "derivedReceipt",
        )) evidenceBoundRecord(admission[key])
    check(
        evidenceBoundRecord(admission["expectedOrigin"]).readLines() ==
            evidenceBoundRecord(admission["observedOrigin"]).readLines(),
    )
    return admission
}

fun hasEvidenceWarning(text: String): Boolean =
    Regex("""(?i)(WARNING:|\bWARN\b|\berror:|compiler errors found during analysis)""")
        .containsMatchIn(text)

fun evidenceSha(file: File): String = evidenceTextSha(file.readBytes())

fun evidenceTextSha(bytes: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

fun writeEvidenceRecord(file: File, fields: Map<String, String>) {
    check(
        fields.isNotEmpty() &&
            fields.all { (key, value) ->
                key.isNotEmpty() &&
                    value.isNotEmpty() &&
                    '=' !in key &&
                    '\n' !in key &&
                    '\r' !in key &&
                    '\n' !in value &&
                    '\r' !in value
            },
    ) {
        "Invalid coverage record fields."
    }
    file.parentFile.mkdirs()
    file.writeText(
        fields.toSortedMap().entries.joinToString("\n", postfix = "\n") {
            "${it.key}=${it.value}"
        },
    )
}

fun readEvidenceRecord(file: File, schema: String): Map<String, String> {
    check(file.isFile && file.length() > 0) { "Coverage record is missing or empty." }
    val fields = linkedMapOf<String, String>()
    for (line in file.readLines(Charsets.UTF_8)) {
        val separator = line.indexOf('=')
        check(separator > 0 && separator < line.lastIndex) { "Malformed coverage record." }
        check(
            fields.putIfAbsent(line.substring(0, separator), line.substring(separator + 1)) == null,
        ) {
            "Duplicate coverage record field."
        }
    }
    check(fields["schema"] == schema) { "Wrong coverage record schema." }
    return fields
}

fun evidenceTree(root: File, files: Set<File>): Map<String, String> =
    files.associate { it.relativeTo(root).invariantSeparatorsPath to evidenceSha(it) }.toSortedMap()

fun evidenceTreeSha(entries: Map<String, String>): String =
    evidenceTextSha(
        entries.entries
            .joinToString("\n", postfix = "\n") {
                "${it.key}=${it.value}"
            }
            .toByteArray(Charsets.UTF_8),
    )

val evidenceInputs = layout.buildDirectory.dir("coverage-inputs/packaged-evidence")
val evidenceIdentity = layout.buildDirectory.file("coverage-inputs/packaged-evidence.identity")
val runtimeClasses = packagedEvidenceClassRoot
val runtimeSources = rootProject.layout.projectDirectory.dir("evidence-core/src/main/kotlin")
val stagedClasses = evidenceInputs.map { it.dir("classes") }
val stagedSources = evidenceInputs.map { it.dir("sources") }

val stageEvidenceClasses =
    tasks.register<Sync>("stageEvidenceCoverageClasses") {
        dependsOn("exportPackagedEvidenceArtifact")
        from(runtimeClasses) { include("kotlinxmlsigner/evidence/**/*.class") }
        into(stagedClasses)
    }
val stageEvidenceSources =
    tasks.register<Sync>("stageEvidenceCoverageSources") {
        from(runtimeSources) { include("**/*.kt") }
        into(stagedSources)
    }

fun evidenceRuntimeTrees(): Pair<Map<String, String>, Map<String, String>> {
    val classes =
        evidenceTree(
            runtimeClasses.get().asFile,
            fileTree(runtimeClasses) { include("kotlinxmlsigner/evidence/**/*.class") }.files,
        )
    val sources =
        evidenceTree(
            runtimeSources.asFile,
            fileTree(runtimeSources) { include("**/*.kt") }.files,
        )
    check(classes.isNotEmpty() && sources.isNotEmpty()) { "Evidence runtime scope is empty." }
    check((classes.keys + sources.keys).all { it.startsWith("kotlinxmlsigner/evidence/") }) {
        "Evidence source/class is outside the complete module scope."
    }
    check(
        fileTree(runtimeSources).files.all { source ->
            source.extension == "kt" &&
                Regex("(?m)^package kotlinxmlsigner\\.evidence(?:\\.[A-Za-z][A-Za-z0-9_]*)*\\s*$")
                    .containsMatchIn(source.readText())
        },
    ) {
        "Unexpected runtime source entered the measured module."
    }
    return classes to sources
}

val prepareEvidenceIdentity =
    tasks.register("prepareEvidenceCoverageIdentity") {
        dependsOn(stageEvidenceClasses, stageEvidenceSources)
        inputs.dir(stagedClasses)
        inputs.dir(stagedSources)
        inputs.property(
            "runtimeClassRoot",
            runtimeClasses.map { it.asFile.invariantSeparatorsPath },
        )
        outputs.file(evidenceIdentity)
        doLast {
            val (classes, sources) = evidenceRuntimeTrees()
            check(
                classes ==
                    evidenceTree(
                        stagedClasses.get().asFile,
                        fileTree(stagedClasses) { include("**/*.class") }.files,
                    ),
            ) {
                "Staged evidence classes differ from the complete runtime module."
            }
            check(
                sources ==
                    evidenceTree(
                        stagedSources.get().asFile,
                        fileTree(stagedSources) { include("**/*.kt") }.files,
                    ),
            ) {
                "Staged evidence sources differ from the complete runtime module."
            }
            val fields =
                mutableMapOf(
                    "schema" to "coverage-identity-v1",
                    "kind" to "evidence",
                    "classRoot" to stagedClasses.get().asFile.invariantSeparatorsPath,
                    "sourceRoot" to stagedSources.get().asFile.invariantSeparatorsPath,
                    "runtimeRoot" to runtimeClasses.get().asFile.invariantSeparatorsPath,
                    "runtimeSourceRoot" to runtimeSources.asFile.invariantSeparatorsPath,
                )
            classes.forEach { (path, hash) -> fields["class.$path"] = hash }
            sources.forEach { (path, hash) -> fields["source.$path"] = hash }
            writeEvidenceRecord(evidenceIdentity.get().asFile, fields)
        }
    }

fun evidenceState(): Map<String, String> {
    val fields = readEvidenceRecord(evidenceIdentity.get().asFile, "coverage-identity-v1")
    val base =
        setOf("schema", "kind", "classRoot", "sourceRoot", "runtimeRoot", "runtimeSourceRoot")
    check(fields.keys.all { it in base || it.startsWith("class.") || it.startsWith("source.") }) {
        "Unknown evidence identity field."
    }
    val (classes, sources) = evidenceRuntimeTrees()
    evidenceAdmissions()
    check(
        fields.keys.filter { it.startsWith("class.") }.toSet() ==
            classes.keys.map { "class.$it" }.toSet(),
    )
    check(
        fields.keys.filter { it.startsWith("source.") }.toSet() ==
            sources.keys.map { "source.$it" }.toSet(),
    )
    check(
        classes.all { (path, hash) -> fields["class.$path"] == hash } &&
            sources.all { (path, hash) -> fields["source.$path"] == hash },
    ) {
        "Evidence runtime source/class changed after identity preparation."
    }
    check(
        fields.keys.containsAll(base) &&
            fields["kind"] == "evidence" &&
            fields["classRoot"] == stagedClasses.get().asFile.invariantSeparatorsPath &&
            fields["sourceRoot"] == stagedSources.get().asFile.invariantSeparatorsPath &&
            fields["runtimeRoot"] == runtimeClasses.get().asFile.invariantSeparatorsPath &&
            fields["runtimeSourceRoot"] == runtimeSources.asFile.invariantSeparatorsPath,
    ) {
        "Evidence identity metadata is incomplete."
    }
    val harness = evidenceTree(rootProject.projectDir, evidenceCallerSourceFiles.files)
    return mapOf(
        "identity" to evidenceSha(evidenceIdentity.get().asFile),
        "classTreeSha256" to evidenceTreeSha(classes),
        "sourceTreeSha256" to evidenceTreeSha(sources),
        "harnessTreeSha256" to evidenceTreeSha(harness),
        "classCount" to classes.size.toString(),
        "sourceCount" to sources.size.toString(),
        "buildScriptSha256" to evidenceSha(buildFile),
        "artifactManifestSha256" to evidenceSha(packagedEvidenceManifest.get().asFile),
        "callerManifestSha256" to evidenceSha(packagedEvidenceCallerManifest.get().asFile),
        "compileReceiptSha256" to evidenceSha(evidenceCompileAdmission.get()),
        "primaryReceiptSha256" to evidenceSha(evidencePrimaryAdmission.get()),
        "originBindingSha256" to evidenceSha(evidenceOriginAdmission.get()),
        "callerClassTreeSha256" to
            evidenceTreeSha(
                evidenceTree(
                    evidenceCallerClasses.get().asFile,
                    fileTree(evidenceCallerClasses) { include("**/*.class") }.files,
                ),
            ),
        "executionClassTreeSha256" to
            evidenceTreeSha(
                evidenceTree(
                    runtimeClasses.get().asFile,
                    fileTree(runtimeClasses) { include("**/*.class") }.files,
                ),
            ),
    )
}

data class EvidenceCorpus(
    val task: String,
    val entry: String,
    val matrix: String,
    val prefix: String,
    val count: Int,
    val matrixSha256: String? = null,
    val ids: Set<String> = (1..count).map { prefix + it.toString().padStart(3, '0') }.toSet(),
    val reportFormat: String = "TIMESTAMP_JSON",
    val usesPublicCorpus: Boolean = false,
    val baseCorpusMatrix: String? = null,
    val publicCorpusMatrix: String = matrix,
)

val evidenceRegistry = evidenceObject(evidenceRegistryFile.asFile)
val evidenceGroups = (evidenceRegistry["groups"] as List<*>).map { it as Map<*, *> }

fun evidenceGroup(matrix: String): Map<*, *> = evidenceGroups.single { it["matrix"] == matrix }

fun pkixCorpus(
    task: String,
    entry: String,
    matrix: String,
    count: Int,
    format: String,
    usesPublicCorpus: Boolean = false,
    baseCorpusMatrix: String? = null,
    publicCorpusMatrix: String = matrix,
): EvidenceCorpus =
    EvidenceCorpus(
        task,
        entry,
        matrix,
        "P",
        count,
        ids = (evidenceGroup(matrix)["ids"] as List<*>).map { it as String }.toSet(),
        reportFormat = format,
        usesPublicCorpus = usesPublicCorpus,
        baseCorpusMatrix = baseCorpusMatrix,
        publicCorpusMatrix = publicCorpusMatrix,
    )

fun publicCorpusArguments(matrix: String, pin: Map<*, *>): List<String> {
    val path = "evidence-verification/test-inputs/fixtures/$matrix/PUBLIC-CORPUS.tsv"
    check(pin["path"] == path) { "Public corpus manifest path differs." }
    val manifest = File(evidenceRepositoryDirectory, path)
    check(manifest.isFile && manifest.length() == (pin["bytes"] as Number).toLong()) {
        "Public path fixture manifest size differs."
    }
    val hash = evidenceSha(manifest)
    check(hash == pin["sha256"]) { "Public path fixture manifest changed." }
    return listOf(manifest.parentFile.absolutePath, hash)
}

val evidenceCorpora =
    listOf(
        EvidenceCorpus(
            "runRequestContracts",
            "kotlinxmlsigner.verification.TimestampRequestProbe",
            "rfc3161-request-v1",
            "R",
            75,
            "6b5733c7dd370c9e4f0e1d0e989d976e80c73a19998111c904fc7e1cd34694e5",
        ),
        EvidenceCorpus(
            "runNativeFailureContracts",
            "kotlinxmlsigner.verification.TimestampNativeFailureProbe",
            "timestamp-native-failures-v1",
            "F",
            6,
        ),
        EvidenceCorpus(
            "runIntegrationContracts",
            "kotlinxmlsigner.verification.TimestampIntegrationProbe",
            "timestamp-request-integration-v1",
            "I",
            27,
            "8eb39593a8aa583a76b056684c3e8200e0c798fca1b2e90e98732aedf8f74965",
        ),
        EvidenceCorpus(
            "runResponseContracts",
            "kotlinxmlsigner.verification.TimestampResponseProbe",
            "timestamp-response-authentication-v3",
            "V",
            95,
            "1785d5679c7e426ae3aa2517fb855cd0816069290ca71bdbe255d53d8a34f9bd",
        ),
        EvidenceCorpus(
            "runResponseNativeFailureContracts",
            "kotlinxmlsigner.verification.ResponseNativeFailureProbe",
            "timestamp-response-native-failures-v1",
            "Q",
            8,
            "e7d8bbececea35fa2c38583e16a13e46ed4295083676fb4fe078e736f6b5ca23",
        ),
        EvidenceCorpus(
            "runResponseBoundaryContracts",
            "kotlinxmlsigner.verification.ResponseBoundaryProbe",
            "timestamp-response-boundaries-v2",
            "B",
            53,
            "658182005414bbac994d5c2d9f8da3b57ab33b013b3821cec3f471ea9d428507",
        ),
        EvidenceCorpus(
            "runResponseAlgorithmContracts",
            "kotlinxmlsigner.verification.TimestampAlgorithmProbe",
            "timestamp-response-algorithms-v2",
            "A",
            29,
            "bf1859f519cef084d4f516aa6d99700c1922a5bd66757ddfb3daafbcde4af306",
        ),
        EvidenceCorpus(
            "runResponseSchemaContracts",
            "kotlinxmlsigner.verification.TimestampSchemaProbe",
            "timestamp-response-schema-v1",
            "H",
            119,
            "a40408a75d2c7fd4ad9325012414ab9c6c37ac98ee60744faf1a678a26de85bf",
        ),
        pkixCorpus(
            "runExistingDerPathContracts",
            "kotlinxmlsigner.verification.certificate.OfflinePathExistingProbe",
            "pkix-existing-der",
            28,
            "PKIX_EXISTING_DER_JSON",
        ),
        pkixCorpus(
            "runSignedPathContracts",
            "kotlinxmlsigner.verification.certificate.RunSignedPathCorpus",
            "pkix-signed",
            32,
            "PKIX_SIGNED_JSON",
            usesPublicCorpus = true,
        ),
        pkixCorpus(
            "runHardeningPathContracts",
            "kotlinxmlsigner.verification.certificate.RunHardeningPathCorpus",
            "pkix-hardening",
            17,
            "PKIX_HARDENING_JSON",
            usesPublicCorpus = true,
        ),
        pkixCorpus(
            "runAlgorithmPathContracts",
            "kotlinxmlsigner.verification.certificate.RunAlgorithmPathCorpus",
            "pkix-algorithm",
            30,
            "PKIX_ALGORITHM_JSON",
            usesPublicCorpus = true,
        ),
        pkixCorpus(
            "runPublicPathBoundaryLifecycleContracts",
            "kotlinxmlsigner.verification.certificate.RunPublicPathBoundaryLifecycleCorpus",
            "pkix-public-boundaries-lifecycle",
            22,
            "PKIX_ORDERED_JSON",
            usesPublicCorpus = true,
            baseCorpusMatrix = "pkix-signed",
        ),
        pkixCorpus(
            "runPathRepresentationContracts",
            "kotlinxmlsigner.verification.certificate.RunPathRepresentationCorpus",
            "pkix-representation",
            8,
            "PKIX_ORDERED_JSON",
            usesPublicCorpus = true,
            baseCorpusMatrix = "pkix-signed",
        ),
        pkixCorpus(
            "runGenericOfflinePathContracts",
            "kotlinxmlsigner.verification.certificate.RunGenericOfflinePathCorpus",
            "pkix-generic-offline",
            13,
            "PKIX_ORDERED_JSON",
            usesPublicCorpus = true,
            publicCorpusMatrix = "pkix-signed",
        ),
        pkixCorpus(
            "runInternalEvidenceContracts",
            "qualification.evidence.RunInternalEvidenceCorpus",
            "pkix-internal-contracts",
            130,
            "PKIX_ORDERED_JSON",
            usesPublicCorpus = true,
            baseCorpusMatrix = "pkix-signed",
        ),
        EvidenceCorpus(
            "runOcspRequestContracts",
            "kotlinxmlsigner.verification.certificate.RunOcspRequestContracts",
            "ocsp-request-sha256",
            "O",
            (evidenceGroup("ocsp-request-sha256")["count"] as Number).toInt(),
            reportFormat = "OCSP_REQUEST_JSON",
            usesPublicCorpus = true,
        ),
        EvidenceCorpus(
            "runOfflineOcspResponseContracts",
            "kotlinxmlsigner.verification.certificate.RunOfflineOcspResponseContracts",
            "ocsp-response-offline",
            "C",
            38,
            ids =
                ((1..15) + (17..28) + (31..41))
                    .map { "C" + it.toString().padStart(3, '0') }
                    .toSet(),
            reportFormat = "OCSP_RESPONSE_JSON",
            usesPublicCorpus = true,
        ),
        EvidenceCorpus(
            "runOfflineCrlContracts",
            "kotlinxmlsigner.verification.certificate.RunOfflineCrlContracts",
            "crl-direct-offline",
            "CRL",
            43,
            reportFormat = "CRL_DIRECT_JSON",
            usesPublicCorpus = true,
        ),
        EvidenceCorpus(
            "runEmbeddedCrlChronologyContracts",
            "kotlinxmlsigner.verification.certificate.RunEmbeddedCrlChronologyContracts",
            "crl-embedded-chronology",
            "ECRL",
            21,
            reportFormat = "CRL_EMBEDDED_JSON",
            usesPublicCorpus = true,
            baseCorpusMatrix = "crl-direct-offline",
        ),
        EvidenceCorpus(
            "runEmbeddedRevocationContracts",
            "kotlinxmlsigner.verification.certificate.RunEmbeddedRevocationContracts",
            "embedded-revocation-offline",
            "ECRV",
            20,
            reportFormat = "EMBEDDED_REVOCATION_JSON",
            usesPublicCorpus = true,
        ),
        EvidenceCorpus(
            "runTimestampSignatureKeyProfilesContracts",
            "kotlinxmlsigner.verification.timestampkeys.RunTimestampSignatureKeyProfiles",
            "timestamp-signature-key-profiles-v1",
            "TSKC",
            5,
            reportFormat = "TIMESTAMP_SIGNATURE_KEYS_JSON",
            usesPublicCorpus = true,
        ),
        EvidenceCorpus(
            "runOcspIssuerProfileContracts",
            "kotlinxmlsigner.verification.certificate.RunOcspIssuerProfileContracts",
            "ocsp-issuer-profiles-v1",
            "OIC",
            11,
            reportFormat = "OCSP_ISSUER_PROFILES_JSON",
            usesPublicCorpus = true,
        ),
    )

fun validateEvidenceCorpus(text: String, spec: EvidenceCorpus, exit: Int): List<String> {
    val result =
        JsonSlurper().parseText(text) as? Map<*, *>
            ?: error("Evidence corpus did not return a JSON object.")
    check(exit == 0 && result["completed"] == true) {
        "Evidence corpus failed or changed matrix."
    }
    spec.matrixSha256?.let {
        check(result["matrixSha256"] == it) { "Wrong request matrix digest." }
    }
    val cases = result["cases"] as? List<*> ?: error("Evidence corpus cases are missing.")
    val ids = cases.map { value ->
        val row = value as? Map<*, *> ?: error("Evidence corpus row is malformed.")
        check(row["status"] == "PASS") { "Evidence corpus row failed." }
        row["id"] as? String ?: error("Evidence corpus row has no identifier.")
    }
    check(ids.size == spec.count && ids.toSet() == spec.ids) {
        "Evidence corpus IDs are duplicate, missing or unexpected."
    }
    check(
        evidenceGroups.size == evidenceCorpora.size &&
            evidenceRegistry["caseCountPerEngine"] == evidenceCorpora.sumOf { it.count },
    )
    val group = evidenceGroup(spec.matrix)
    val groupIds = group["ids"] as List<*>
    check(
        group["count"] == spec.count &&
            group["entrypoint"] == spec.entry &&
            group["reportedMatrixSha256"] == spec.matrixSha256 &&
            (group["reportFormat"] ?: "TIMESTAMP_JSON") == spec.reportFormat &&
            groupIds.size == spec.count &&
            groupIds.toSet() == spec.ids &&
            ids == groupIds,
    ) {
        "Evidence registry and collector contract differ."
    }
    val contractRow = group["contract"] as Map<*, *>
    val contractFile = File(evidenceRepositoryDirectory, contractRow["path"] as String)
    check(
        contractFile.isFile &&
            contractFile.length() == (contractRow["bytes"] as Number).toLong() &&
            evidenceSha(contractFile) == contractRow["sha256"],
    ) {
        "Public evidence corpus contract changed."
    }
    val contract = evidenceObject(contractFile)
    when (spec.reportFormat) {
        "OCSP_REQUEST_JSON",
        "OCSP_RESPONSE_JSON",
        "CRL_DIRECT_JSON",
        "CRL_EMBEDDED_JSON",
        "EMBEDDED_REVOCATION_JSON",
        "TIMESTAMP_SIGNATURE_KEYS_JSON",
        "OCSP_ISSUER_PROFILES_JSON" ->
            check(
                result.keys == setOf("completed", "allPassed", "matrix", "cases") &&
                    result["allPassed"] == true &&
                    result["matrix"] == spec.matrix &&
                    contract["schema"] == "evidence-json-case-contract-v1",
            ) {
                "Offline status results differ from the declared report contract."
            }
        "TIMESTAMP_JSON" ->
            check(result["allPassed"] == true && result["matrix"] == spec.matrix) {
                "Timestamp corpus failed or changed matrix."
            }
        "PKIX_EXISTING_DER_JSON",
        "PKIX_SIGNED_JSON",
        "PKIX_HARDENING_JSON",
        "PKIX_ALGORITHM_JSON",
        "PKIX_ORDERED_JSON" -> {
            check(
                result["allExecutedPassed"] == true &&
                    !result.containsKey("matrix") &&
                    result["matrixComplete"] == false &&
                    contract["expectedMatrixComplete"] == false &&
                    result["executedSubcases"] == spec.count &&
                    result["executedSubcases"] == contract["expectedExecutedSubcases"],
            ) {
                "PKIX cases differ from the partial path contract."
            }
            if (spec.reportFormat == "PKIX_ORDERED_JSON") {
                check(!result.containsKey("parents") && !contract.containsKey("expectedParents")) {
                    "Ordered PKIX cases require no parent states."
                }
            } else {
                check(result["parents"] == contract["expectedParents"]) {
                    "PKIX parent states differ from the partial path contract."
                }
            }
        }
        else -> error("Unknown evidence report format.")
    }
    val expectedRows = contract["expectedRows"] as List<*>
    check(cases.size == expectedRows.size)
    cases.zip(expectedRows).forEach { (actual, expected) ->
        check(actual == expected) {
            "Exact ordered evidence status/observation differs from the shared contract."
        }
    }
    return ids.sorted()
}

val evidencePrimaryReceipts = mutableListOf<File>()
val evidenceComparativeReceipts = mutableListOf<File>()
val evidencePrimaryCollectors = mutableListOf<TaskProvider<JavaExec>>()
val evidenceComparativeCollectors = mutableListOf<TaskProvider<JavaExec>>()
val evidenceComparativeData = mutableListOf<Provider<RegularFile>>()

fun registerEvidenceCollector(spec: EvidenceCorpus, isPrimary: Boolean): TaskProvider<JavaExec> {
    val name = spec.task + if (isPrimary) "IntelliJ" else ""
    val engine = if (isPrimary) "intellij" else "jacoco"
    val dataName =
        when {
            isPrimary -> "$name.ic"
            spec.prefix == "R" -> "request.exec"
            spec.prefix == "F" -> "native-failures.exec"
            else -> "$name.exec"
        }
    val data = evidenceRunRoot.map { it.file("$engine/$dataName") }
    val options = evidenceRunRoot.map { it.file("intellij/$name.args") }
    val log = evidenceRunRoot.map { it.file("reports/$engine/$name.log") }
    val reportName =
        when {
            isPrimary -> "$name.json"
            spec.prefix == "R" -> "timestamp-request.json"
            spec.prefix == "F" -> "timestamp-native-failures.json"
            else -> "$name.json"
        }
    val report = evidenceRunRoot.map { it.file("reports/contracts/$reportName") }
    val receipt = evidenceRunRoot.map { it.file("$engine/receipts/evidence-$name.properties") }
    val output = ByteArrayOutputStream()
    val errors = ByteArrayOutputStream()
    var before = emptyMap<String, String>()
    val collector =
        tasks.register<JavaExec>(name) {
            group = "verification"
            description = "Runs the exact ${spec.matrix} corpus using $engine instrumentation."
            dependsOn("exportPackagedEvidenceInputs")
            classpath = sourceSets.main.get().runtimeClasspath
            mainClass.set(spec.entry)
            standardOutput = output
            errorOutput = errors
            isIgnoreExitValue = true
            onlyIf {
                val admitted = evidenceReusedCollector()
                if (admitted != null && !isPrimary && spec.task == "runIntegrationContracts") {
                    check(
                        evidenceBoundRecord(admitted["derivedReceipt"]).canonicalFile ==
                            receipt.get().asFile.canonicalFile,
                    )
                    false
                } else true
            }
            doFirst {
                output.reset()
                errors.reset()
                listOf(data, log, report, receipt, options).forEach { artifact ->
                    val file = artifact.get().asFile
                    check(!file.exists()) {
                        "Preserve previous coverage artifacts; select a fresh evidenceCollectionAttempt."
                    }
                }
                data.get().asFile.parentFile.mkdirs()
                before = evidenceState()
                if (spec.usesPublicCorpus) {
                    val group = evidenceGroup(spec.matrix)
                    val expectedArgumentLabels =
                        listOf("PUBLIC_CORPUS_DIRECTORY", "PUBLIC_CORPUS_MANIFEST_SHA256") +
                            if (spec.baseCorpusMatrix != null) {
                                listOf("BASE_CORPUS_DIRECTORY", "BASE_CORPUS_MANIFEST_SHA256")
                            } else {
                                emptyList()
                            }
                    check(
                        group["arguments"] == expectedArgumentLabels,
                    ) {
                        "Public corpus argument contract differs."
                    }
                    val publicPin = group["publicCorpusManifest"] as Map<*, *>
                    check(
                        publicPin == evidenceGroup(spec.publicCorpusMatrix)["publicCorpusManifest"],
                    ) {
                        "Public corpus does not match its standalone registry pin."
                    }
                    val local = publicCorpusArguments(spec.publicCorpusMatrix, publicPin)
                    val base =
                        spec.baseCorpusMatrix
                            ?.let { matrix ->
                                val pin = group["baseCorpusManifest"] as Map<*, *>
                                check(pin == evidenceGroup(matrix)["publicCorpusManifest"]) {
                                    "Base corpus does not match its standalone registry pin."
                                }
                                publicCorpusArguments(matrix, pin)
                            }
                            .orEmpty()
                    setArgs(local + base)
                }
                val origin = evidenceAdmissions().third
                val agent = evidenceBoundRecord(origin["agent"])
                val expected = evidenceBoundRecord(origin["resourceManifest"])
                val observed = evidenceRunRoot.get().file("resources/$engine/$name.tsv").asFile
                check(!observed.exists()) { "Preserve the previous runtime-origin receipt." }
                observed.parentFile.mkdirs()
                jvmArgs(
                    "-javaagent:${agent.absolutePath}=${expected.absolutePath}|${observed.absolutePath}",
                )
                if (isPrimary) {
                    val target = options.get().asFile
                    target.parentFile.mkdirs()
                    target.writeText(
                        data.get().asFile.absolutePath +
                            "\nfalse\nfalse\nfalse\nfalse\nkotlinxmlsigner\\.evidence\\..*\n",
                    )
                    jvmArgs(
                        "-javaagent:${intellijAgent.singleFile.absolutePath}=${target.absolutePath}",
                    )
                }
            }
            doLast {
                val text = output.toString(Charsets.UTF_8)
                val stderr = errors.toString(Charsets.UTF_8)
                val nativeExit = executionResult.get().exitValue
                log.get().asFile.apply {
                    parentFile.mkdirs()
                    writeText("nativeExit=$nativeExit\n$text\n$stderr")
                }
                report.get().asFile.apply {
                    parentFile.mkdirs()
                    writeText(text)
                }
                check(!hasEvidenceWarning(text + stderr)) {
                    "Coverage corpus emitted a blocking warning."
                }
                val ids = validateEvidenceCorpus(text, spec, nativeExit)
                check(data.get().asFile.isFile && data.get().asFile.length() > 0) {
                    "Evidence coverage data is missing or empty."
                }
                val origin = evidenceAdmissions().third
                val originFile = evidenceRunRoot.get().file("resources/$engine/$name.tsv").asFile
                val expectedOrigin = evidenceBoundRecord(origin["resourceManifest"])
                check(originFile.isFile && originFile.readLines() == expectedOrigin.readLines()) {
                    "Packaged evidence class resources, hashes or origins differ."
                }
                val after = evidenceState()
                check(before == after) { "Evidence source/class/harness changed during execution." }
                val fields =
                    mutableMapOf(
                        "schema" to "coverage-receipt-v1",
                        "corpus" to spec.matrix,
                        "identity" to before.getValue("identity"),
                        "data" to data.get().asFile.invariantSeparatorsPath,
                        "dataSha256" to evidenceSha(data.get().asFile),
                        "log" to log.get().asFile.invariantSeparatorsPath,
                        "logSha256" to evidenceSha(log.get().asFile),
                        "report" to report.get().asFile.invariantSeparatorsPath,
                        "reportSha256" to evidenceSha(report.get().asFile),
                        "engine" to engine,
                        "nativeExit" to nativeExit.toString(),
                        "corpusIds" to ids.joinToString(","),
                        "runtimeResource" to originFile.absolutePath,
                        "runtimeResourceSha256" to evidenceSha(originFile),
                        "caseCount" to ids.size.toString(),
                        "expectedIdsSha256" to
                            evidenceTextSha(spec.ids.sorted().joinToString(",").toByteArray()),
                        "observedIdsSha256" to evidenceTextSha(ids.joinToString(",").toByteArray()),
                    )
                before.forEach { (key, value) -> fields["before.$key"] = value }
                after.forEach { (key, value) -> fields["after.$key"] = value }
                spec.matrixSha256?.let { fields["matrixSha256"] = it }
                writeEvidenceRecord(receipt.get().asFile, fields)
            }
        }
    if (isPrimary) {
        evidencePrimaryReceipts.add(receipt.get().asFile)
        evidencePrimaryCollectors.add(collector)
    } else {
        jacoco.applyTo(collector.get())
        collector.configure {
            extensions.configure<JacocoTaskExtension> {
                destinationFile = data.get().asFile
                includes = listOf("kotlinxmlsigner.evidence.*")
            }
        }
        evidenceComparativeReceipts.add(receipt.get().asFile)
        evidenceComparativeCollectors.add(collector)
        evidenceComparativeData.add(data)
    }
    return collector
}

evidenceCorpora.forEach {
    registerEvidenceCollector(it, isPrimary = true)
    registerEvidenceCollector(it, isPrimary = false)
}

fun verifyEvidenceReceipts(receipts: List<File>, engine: String) {
    check(receipts.size == evidenceCorpora.size && receipts.distinct().size == receipts.size) {
        "Missing or duplicate evidence execution receipts."
    }
    val current = evidenceState()
    val origin = evidenceAdmissions().third
    val expectedOrigins = evidenceBoundRecord(origin["resourceManifest"]).readLines()
    val seen = mutableSetOf<String>()
    receipts.forEach { file ->
        val record = readEvidenceRecord(file, "coverage-receipt-v1")
        val spec = evidenceCorpora.single { it.matrix == record.getValue("corpus") }
        val baseKeys =
            setOf(
                "schema",
                "corpus",
                "identity",
                "data",
                "dataSha256",
                "log",
                "logSha256",
                "report",
                "reportSha256",
                "engine",
                "nativeExit",
                "corpusIds",
                "caseCount",
                "expectedIdsSha256",
                "observedIdsSha256",
                "runtimeResource",
                "runtimeResourceSha256",
            )
        val stateKeys = current.keys.flatMap { listOf("before." + it, "after." + it) }.toSet()
        val expectedKeys =
            baseKeys +
                stateKeys +
                if (spec.matrixSha256 == null) emptySet() else setOf("matrixSha256")
        check(
            record.keys == expectedKeys &&
                record["engine"] == engine &&
                (spec.matrixSha256 == null || record["matrixSha256"] == spec.matrixSha256),
        ) {
            "Coverage receipt has unknown, missing or inconsistent metadata."
        }
        check(seen.add(spec.matrix) && record["identity"] == current["identity"])
        current.forEach { (key, value) ->
            val reused = evidenceReusedCollector()
            val expected =
                if (
                    key == "buildScriptSha256" &&
                        reused != null &&
                        engine == "jacoco" &&
                        spec.task == "runIntegrationContracts"
                ) {
                    (reused["originalRecipe"] as Map<*, *>)["sha256"]
                } else value
            check(record["before.$key"] == expected && record["after.$key"] == expected) {
                "Receipt is bound to changed evidence inputs."
            }
        }
        for (key in listOf("data", "log", "report", "runtimeResource")) {
            val artifact = File(record.getValue(key))
            check(
                artifact.isFile &&
                    artifact.length() > 0 &&
                    evidenceSha(artifact) == record[key + "Sha256"],
            ) {
                "Evidence receipt artifact changed."
            }
        }
        val text = File(record.getValue("report")).readText()
        check(File(record.getValue("runtimeResource")).readLines() == expectedOrigins) {
            "Evidence receipt runtime origin differs from the packaged class inventory."
        }
        val ids = validateEvidenceCorpus(text, spec, record.getValue("nativeExit").toInt())
        check(
            record["corpusIds"] == ids.joinToString(",") &&
                record["caseCount"] == ids.size.toString(),
        )
        val idHash = evidenceTextSha(ids.joinToString(",").toByteArray())
        check(record["expectedIdsSha256"] == idHash && record["observedIdsSha256"] == idHash)
        check(!hasEvidenceWarning(File(record.getValue("log")).readText())) {
            "Evidence receipt log contains a warning."
        }
    }
}

val evidenceNativeXml = evidenceRunRoot.map { it.file("reports/intellij/evidence.xml") }
val evidenceNativeSummary = evidenceRunRoot.map { it.file("reports/intellij/evidence.properties") }

// Report collection preserves native threshold failures; the separate verify task remains blocking.
fun checkedEvidenceSummary(): Map<String, String> {
    val fields = readEvidenceRecord(evidenceNativeSummary.get().asFile, "coverage-summary-v1")
    val expectedKeys =
        setOf(
            "schema",
            "kind",
            "identitySha256",
            "xmlSha256",
            "lineCovered",
            "lineTotal",
            "branchCovered",
            "branchTotal",
            "requiredLinePercent",
            "requiredBranchPercent",
            "linePass",
            "branchPass",
        )
    check(
        fields.keys == expectedKeys &&
            fields["kind"] == "evidence" &&
            fields["identitySha256"] == evidenceSha(evidenceIdentity.get().asFile) &&
            fields["xmlSha256"] == evidenceSha(evidenceNativeXml.get().asFile),
    ) {
        "Evidence coverage summary has changed scope, schema or bytes."
    }
    for ((prefix, percent) in listOf("line" to 95, "branch" to 90)) {
        val covered = fields.getValue(prefix + "Covered").toLong()
        val total = fields.getValue(prefix + "Total").toLong()
        check(total > 0 && covered in 0..total) {
            "Evidence coverage counters are empty or invalid."
        }
        val isPassing =
            covered.toBigInteger() * 100.toBigInteger() >=
                total.toBigInteger() * percent.toBigInteger()
        val required = "required" + prefix.replaceFirstChar { it.uppercaseChar() } + "Percent"
        check(
            fields[required] == percent.toString() &&
                fields[prefix + "Pass"] == isPassing.toString(),
        ) {
            "Evidence coverage threshold flags disagree with the native counters."
        }
    }
    return fields
}

fun classifyEvidenceReporter(exit: Int, text: String, fields: Map<String, String>): String {
    check(!hasEvidenceWarning(text)) { "Evidence reporter emitted a blocking warning." }
    val isPassing = fields.getValue("linePass") == "true" && fields.getValue("branchPass") == "true"
    if (exit == 0) {
        check(isPassing) { "Evidence reporter reported native success below its required gate." }
        return "PASS"
    }
    val message =
        "Exception in thread \"main\" java.lang.IllegalStateException: Coverage failed: lines " +
            fields.getValue("lineCovered") +
            "/" +
            fields.getValue("lineTotal") +
            ", branches " +
            fields.getValue("branchCovered") +
            "/" +
            fields.getValue("branchTotal") +
            "; require95%/90%."
    val exceptions = text.lineSequence().filter { it.startsWith("Exception in thread ") }.toList()
    check(exit == 1 && !isPassing && exceptions == listOf(message)) {
        "Evidence reporter failed for a reason other than its exact native threshold failure."
    }
    return "THRESHOLD_FAILURE"
}

val intellijEvidenceReport =
    tasks.register<JavaExec>("intellijEvidenceCoverageReport") {
        group = "verification"
        description =
            "Runs the qualified stock IntelliJ XML reporter over the complete evidence module."
        dependsOn(evidencePrimaryCollectors)
        classpath = sourceSets.main.get().runtimeClasspath + intellijReporter
        mainClass.set("kotlinxmlsigner.verification.coverage.CoverageReportMain")
        val output = ByteArrayOutputStream()
        standardOutput = output
        errorOutput = output
        isIgnoreExitValue = true
        doFirst {
            output.reset()
            for (artifact in listOf(evidenceNativeXml, evidenceNativeSummary)) {
                val file = artifact.get().asFile
                check(!file.exists()) {
                    "Preserve previous IntelliJ artifacts; select a fresh evidenceCollectionAttempt."
                }
            }
            verifyEvidenceReceipts(evidencePrimaryReceipts, "intellij")
            setArgs(
                listOf(
                    evidenceIdentity.get().asFile.absolutePath,
                    evidenceNativeXml.get().asFile.absolutePath,
                    evidenceNativeSummary.get().asFile.absolutePath,
                ) + evidencePrimaryReceipts.map { it.absolutePath },
            )
        }
        doLast {
            val text = output.toString(Charsets.UTF_8)
            val log =
                evidenceRunRoot.map { it.file("reports/intellij/evidence-report.log") }.get().asFile
            log.parentFile.mkdirs()
            log.writeText("nativeExit=${executionResult.get().exitValue}\n$text")
            check(
                evidenceNativeXml.get().asFile.isFile && evidenceNativeSummary.get().asFile.isFile,
            ) {
                "Evidence IntelliJ report or summary is missing."
            }
            val fields = checkedEvidenceSummary()
            val classification =
                classifyEvidenceReporter(executionResult.get().exitValue, text, fields)
            writeEvidenceRecord(
                evidenceRunRoot
                    .map { it.file("reports/intellij/evidence-report-status.properties") }
                    .get()
                    .asFile,
                mapOf(
                    "schema" to "coverage-reporter-result-v1",
                    "kind" to "evidence",
                    "nativeExit" to executionResult.get().exitValue.toString(),
                    "classification" to classification,
                    "identitySha256" to evidenceSha(evidenceIdentity.get().asFile),
                    "xmlSha256" to evidenceSha(evidenceNativeXml.get().asFile),
                    "summarySha256" to evidenceSha(evidenceNativeSummary.get().asFile),
                    "logSha256" to evidenceSha(log),
                ),
            )
            verifyEvidenceReceipts(evidencePrimaryReceipts, "intellij")
        }
    }

val intellijEvidenceVerify =
    tasks.register("intellijEvidenceCoverageVerify") {
        group = "verification"
        dependsOn(intellijEvidenceReport)
        doLast {
            val fields = checkedEvidenceSummary()
            check(
                fields.getValue("linePass") == "true" && fields.getValue("branchPass") == "true",
            ) {
                "Evidence primary coverage failed95%/90%."
            }
            verifyEvidenceReceipts(evidencePrimaryReceipts, "intellij")
        }
    }

val jacocoEvidenceReport =
    tasks.register<JacocoReport>("jacocoEvidenceCoverageReport") {
        group = "verification"
        description =
            "Retains stock JaCoCo counters from the identical frozen corpora and complete module."
        dependsOn(evidenceComparativeCollectors)
        executionData.from(evidenceComparativeData)
        classDirectories.setFrom(stagedClasses)
        sourceDirectories.setFrom(stagedSources)
        reports {
            xml.required.set(true)
            xml.outputLocation.set(evidenceRunRoot.map { it.file("reports/jacoco/evidence.xml") })
            html.required.set(false)
            csv.required.set(false)
        }
        doFirst {
            verifyEvidenceReceipts(evidenceComparativeReceipts, "jacoco")
            val target = reports.xml.outputLocation.get().asFile
            check(!target.exists()) {
                "Preserve previous JaCoCo XML; select a fresh evidenceCollectionAttempt."
            }
        }
        doLast { verifyEvidenceReceipts(evidenceComparativeReceipts, "jacoco") }
    }

val coverageEngineComparison =
    tasks.register("coverageEngineComparison") {
        group = "verification"
        description =
            "Records unadjusted native engine differences for identical evidence scope/corpora."
        dependsOn(intellijEvidenceReport, jacocoEvidenceReport)
        doLast {
            verifyEvidenceReceipts(evidencePrimaryReceipts, "intellij")
            verifyEvidenceReceipts(evidenceComparativeReceipts, "jacoco")
            val xml = jacocoEvidenceReport.get().reports.xml.outputLocation.get().asFile
            check(xml.isFile && xml.length() > 0) { "JaCoCo comparison XML is missing." }
            val factory = javax.xml.parsers.DocumentBuilderFactory.newInstance()
            factory.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true)
            factory.setFeature(
                "http://apache.org/xml/features/nonvalidating/load-external-dtd",
                false,
            )
            factory.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, "")
            factory.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
            factory.isXIncludeAware = false
            factory.isExpandEntityReferences = false
            val document = factory.newDocumentBuilder().parse(xml)
            check(document.documentElement.tagName == "report") { "Unexpected JaCoCo report." }
            val children = document.documentElement.childNodes
            val counters =
                (0 until children.length)
                    .map { children.item(it) }
                    .filter { it.nodeName == "counter" }
            val counterKinds = counters.map { it.attributes.getNamedItem("type").nodeValue }
            check(
                counterKinds.distinct().size == counterKinds.size &&
                    counterKinds.containsAll(listOf("LINE", "BRANCH")),
            ) {
                "JaCoCo counters are missing/duplicate."
            }
            val legacy = counters.associate { node ->
                val covered = node.attributes.getNamedItem("covered").nodeValue.toLong()
                val missed = node.attributes.getNamedItem("missed").nodeValue.toLong()
                check(covered >= 0 && missed >= 0 && Math.addExact(covered, missed) > 0) {
                    "JaCoCo native counters are empty or invalid."
                }
                node.attributes.getNamedItem("type").nodeValue to
                    mapOf("covered" to covered, "missed" to missed)
            }
            val primary = checkedEvidenceSummary()
            val result =
                mapOf(
                    "completed" to true,
                    "schema" to "coverage-engine-comparison-v1",
                    "kind" to "evidence",
                    "identitySha256" to evidenceSha(evidenceIdentity.get().asFile),
                    "intellijVersion" to libs.versions.intellij.coverage.get(),
                    "jacocoVersion" to libs.versions.jacoco.get(),
                    "intellij" to primary,
                    "jacoco" to legacy,
                    "jacocoXmlSha256" to evidenceSha(xml),
                    "corpora" to
                        evidenceCorpora.map {
                            mapOf("matrix" to it.matrix, "ids" to it.ids.sorted())
                        },
                    "interpretation" to
                        "Native intrinsic filters/counters remain unadjusted; IntelliJ95%/90% is primary. No denominator equalization or performance ranking.",
                )
            val target =
                evidenceRunRoot
                    .map { it.file("reports/intellij/engine-comparison.json") }
                    .get()
                    .asFile
            target.parentFile.mkdirs()
            target.writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)) + "\n")
        }
    }

val baselineVendorIdentity = providers.gradleProperty("evidenceVendorIdentity").map(::File)
val baselineVendorReceipt = providers.gradleProperty("evidenceVendorReceipt").map(::File)
val evidenceIntegrity =
    tasks.register<JavaExec>("coverageIntegrityCheck") {
        group = "verification"
        description =
            "Replays16 shared integrity controls with evidence and the preserved dev6 vendor baseline."
        dependsOn(evidencePrimaryCollectors)
        classpath = sourceSets.main.get().runtimeClasspath + intellijReporter
        mainClass.set("kotlinxmlsigner.verification.coverage.CoverageIntegrityControls")
        val output = ByteArrayOutputStream()
        val baseline = mutableMapOf<String, String>()
        standardOutput = output
        errorOutput = output
        isIgnoreExitValue = true
        doFirst {
            output.reset()
            verifyEvidenceReceipts(evidencePrimaryReceipts, "intellij")
            check(baselineVendorIdentity.get().isFile && baselineVendorReceipt.get().isFile) {
                "Qualified vendor baseline identity/receipt must exist before evidence integrity controls."
            }
            baseline.clear()
            baseline["identity"] = evidenceSha(baselineVendorIdentity.get())
            baseline["receipt"] = evidenceSha(baselineVendorReceipt.get())
            setArgs(
                listOf(
                    evidenceIdentity.get().asFile.absolutePath,
                    baselineVendorIdentity.get().absolutePath,
                    evidencePrimaryReceipts.first().absolutePath,
                    baselineVendorReceipt.get().absolutePath,
                    evidenceRunRoot
                        .map { it.dir("coverage-integrity-controls") }
                        .get()
                        .asFile
                        .absolutePath,
                ),
            )
        }
        doLast {
            val text = output.toString(Charsets.UTF_8)
            val target =
                evidenceRunRoot
                    .map { it.file("reports/intellij/integrity-controls.log") }
                    .get()
                    .asFile
            target.parentFile.mkdirs()
            target.writeText("nativeExit=${executionResult.get().exitValue}\n$text")
            check(executionResult.get().exitValue == 0 && !hasEvidenceWarning(text)) {
                "Evidence integrity controls failed or emitted an unclassified warning."
            }
            val reports = text.lineSequence().filter { it.startsWith("{") }.toList()
            check(reports.size == 1) { "Integrity report is missing or duplicated." }
            val result =
                JsonSlurper().parseText(reports.single()) as? Map<*, *>
                    ?: error("Integrity report is not a JSON object.")
            check(
                result["completed"] == true &&
                    result["allPassed"] == true &&
                    result["matrix"] == "coverage-integrity-v2" &&
                    result["total"] == 16,
            ) {
                "Evidence integrity controls are incomplete."
            }
            val ids =
                evidenceRunRoot
                    .map { it.file("coverage-integrity-controls/controls.txt") }
                    .get()
                    .asFile
                    .readLines()
            val expectedIds =
                setOf(
                    "missing-identity",
                    "wrong-owned-module-scope",
                    "duplicate-identity-key",
                    "duplicate-receipt",
                    "wrong-identity-binding",
                    "empty-data",
                    "wrong-data-hash",
                    "missing-data",
                    "warning-with-native-success",
                    "corrupt-native-data",
                    "wrong-class-bytes",
                    "wrong-source-bytes",
                    "wrong-vendor-class-payload",
                    "missing-xml",
                    "duplicate-native-counter",
                    "empty-native-counter",
                )
            check(ids.size == 16 && ids.toSet() == expectedIds) { "Integrity control IDs changed." }
            check(
                baseline["identity"] == evidenceSha(baselineVendorIdentity.get()) &&
                    baseline["receipt"] == evidenceSha(baselineVendorReceipt.get()),
            ) {
                "Preserved vendor baseline changed during integrity controls."
            }
            val receipt =
                mapOf(
                    "schema" to "evidence-integrity-inputs-v1",
                    "evidenceIdentitySha256" to evidenceSha(evidenceIdentity.get().asFile),
                    "vendorIdentity" to baselineVendorIdentity.get().invariantSeparatorsPath,
                    "vendorIdentitySha256" to baseline.getValue("identity"),
                    "vendorReceipt" to baselineVendorReceipt.get().invariantSeparatorsPath,
                    "vendorReceiptSha256" to baseline.getValue("receipt"),
                    "nativeExit" to "0",
                    "controlCount" to "16",
                    "logSha256" to evidenceSha(target),
                )
            writeEvidenceRecord(
                evidenceRunRoot
                    .map { it.file("reports/intellij/integrity-inputs.properties") }
                    .get()
                    .asFile,
                receipt,
            )
            verifyEvidenceReceipts(evidencePrimaryReceipts, "intellij")
        }
    }

tasks.register("evidenceCoverageVerify") {
    group = "verification"
    description =
        "Requires primary evidence95%/90%, all frozen corpora,16 integrity controls and engine comparison."
    dependsOn(intellijEvidenceVerify, evidenceIntegrity, coverageEngineComparison)
}

// Comparison artifacts and shared integrity controls must be retained before a failing primary
// gate.
intellijEvidenceVerify.configure {
    dependsOn(coverageEngineComparison)
    mustRunAfter(evidenceIntegrity)
}

val packagedEvidenceManifest =
    layout.buildDirectory.file(
        evidenceArtifactAttempt.map { "reports/$evidenceReportDirectory/$it/artifact.json" },
    )
val evidenceProductSourceDirectory =
    rootProject.layout.projectDirectory.dir("evidence-core/src/main/kotlin")
val evidenceProjectLicense = rootProject.layout.projectDirectory.file("LICENSE")
val exportPackagedEvidenceArtifact =
    tasks.register("exportPackagedEvidenceArtifact") {
        group = "verification"
        description =
            "Exports the actual release AAR, its exact classes.jar, source archive and normal Android runtime closure."
        dependsOn(evidenceAarFiles, evidenceSourceArchive)
        inputs.files(evidenceAarFiles, evidenceDependencyView.files)
        inputs.file(evidenceSourceArchive)
        inputs.dir(evidenceProductSourceDirectory)
        inputs.file(evidenceProjectLicense)
        inputs.file(evidenceScopeFile)
        outputs.dir(packagedEvidenceRoot)
        outputs.file(packagedEvidenceManifest)
        doLast {
            fun record(file: File): Map<String, Any> =
                mapOf(
                    "path" to file.absolutePath,
                    "bytes" to file.length(),
                    "sha256" to evidenceSha(file),
                )
            fun retainExact(file: File, bytes: ByteArray) {
                check(!file.exists() || file.readBytes().contentEquals(bytes)) {
                    "A previous artifact stage has different bytes; preserve it before an explicit successor build."
                }
                if (!file.exists()) {
                    file.parentFile.mkdirs()
                    file.writeBytes(bytes)
                }
            }
            val selected = evidenceAarFiles.files.toList()
            check(selected.size == 1 && selected.single().extension == "aar") {
                "Exactly one normal evidence release AAR must be selected: ${selected.map { it.absolutePath }}"
            }
            val aar = selected.single()
            val stage = packagedEvidenceRoot.get().asFile
            val jar = packagedEvidenceJar.get().asFile
            ZipFile(aar).use { archive ->
                val entries = archive.entries().asSequence().toList()
                check(entries.map { it.name }.distinct().size == entries.size)
                val classes = entries.single { it.name == "classes.jar" }
                retainExact(jar, archive.getInputStream(classes).use { it.readAllBytes() })
            }
            val owned =
                ZipFile(jar).use { archive ->
                    val entries = archive.entries().asSequence().filter { !it.isDirectory }.toList()
                    check(entries.map { it.name }.distinct().size == entries.size)
                    val classes = entries.filter { it.name.endsWith(".class") }
                    check(
                        classes.size == evidenceClassCount &&
                            classes.all { it.name.startsWith("kotlinxmlsigner/evidence/") },
                    ) {
                        "Evidence AAR classes differ from the declared release scope."
                    }
                    val license = entries.single {
                        it.name == "META-INF/LICENSE.kotlinxmlsigner-evidence"
                    }
                    check(
                        archive
                            .getInputStream(license)
                            .use { it.readAllBytes() }
                            .contentEquals(evidenceProjectLicense.asFile.readBytes()),
                    )
                    classes.map { entry ->
                        check('\\' !in entry.name && ".." !in entry.name.split('/'))
                        val bytes = archive.getInputStream(entry).use { it.readAllBytes() }
                        retainExact(
                            packagedEvidenceClassRoot.get().asFile.resolve(entry.name),
                            bytes,
                        )
                        mapOf(
                            "relativePath" to entry.name,
                            "bytes" to bytes.size,
                            "sha256" to evidenceTextSha(bytes),
                        )
                    }
                }
            val currentSources =
                evidenceProductSourceDirectory.asFile.walkTopDown().filter { it.isFile }.toList()
            check(
                currentSources.size == evidenceSourceCount &&
                    currentSources.all { it.extension == "kt" },
            ) {
                "Evidence sources differ from the declared release scope."
            }
            val sourceArchive = evidenceSourceArchive.get().asFile
            ZipFile(sourceArchive).use { archive ->
                val entries = archive.entries().asSequence().toList()
                check(entries.map { it.name }.distinct().size == entries.size)
                val kotlin = entries.filter { it.name.endsWith(".kt") }
                check(kotlin.size == evidenceSourceCount)
                currentSources.forEach { source ->
                    val relative =
                        source
                            .relativeTo(evidenceProductSourceDirectory.asFile)
                            .invariantSeparatorsPath
                    val entry = kotlin.single { it.name == relative }
                    check(
                        archive
                            .getInputStream(entry)
                            .use { it.readAllBytes() }
                            .contentEquals(source.readBytes()),
                    ) {
                        "AAR source archive differs from the current owned source bytes."
                    }
                }
                val license = entries.single {
                    it.name == "META-INF/LICENSE.kotlinxmlsigner-evidence"
                }
                check(
                    archive
                        .getInputStream(license)
                        .use { it.readAllBytes() }
                        .contentEquals(evidenceProjectLicense.asFile.readBytes()),
                )
            }
            val runtime =
                evidenceDependencyView.artifacts.artifacts
                    .map { artifact ->
                        val identity = artifact.id.componentIdentifier
                        check(identity is ModuleComponentIdentifier)
                        val coordinate = "${identity.group}:${identity.module}:${identity.version}"
                        check(
                            !coordinate.startsWith("org.bouncycastle:") &&
                                !coordinate.startsWith("com.madgag.spongycastle:"),
                        )
                        val source = artifact.file
                        val bytes =
                            if (source.extension == "aar")
                                ZipFile(source).use { zip ->
                                    zip.getInputStream(zip.getEntry("classes.jar")).use {
                                        it.readAllBytes()
                                    }
                                }
                            else {
                                check(source.extension == "jar")
                                source.readBytes()
                            }
                        val target =
                            stage.resolve(
                                "runtime/${identity.group}-${identity.module}-${identity.version}.jar",
                            )
                        retainExact(target, bytes)
                        mapOf(
                            "coordinate" to coordinate,
                            "original" to record(source),
                            "implementation" to record(target),
                        )
                    }
                    .sortedBy { it["coordinate"] as String }
            check(runtime.size == 6 && runtime.map { it["coordinate"] }.distinct().size == 6) {
                "Normal evidence Android runtime must contain exactly six implementation libraries."
            }
            check(
                stage.resolve("runtime").listFiles()?.toSet() ==
                    runtime
                        .map { File((it["implementation"] as Map<*, *>)["path"] as String) }
                        .toSet(),
            ) {
                "Stale or extra implementation library in artifact stage."
            }
            val productSources =
                currentSources
                    .map { source ->
                        record(source) +
                            ("relativePath" to
                                source
                                    .relativeTo(evidenceProductSourceDirectory.asFile)
                                    .invariantSeparatorsPath)
                    }
                    .sortedBy { it["relativePath"] as String }
            val result =
                mapOf(
                    "schema" to "packaged-evidence-artifact-v1",
                    "coordinate" to evidenceCoordinate,
                    "aar" to record(aar),
                    "classesJar" to record(jar),
                    "sourcesJar" to record(sourceArchive),
                    "sourceInputs" to productSources,
                    "measuredClasses" to owned.sortedBy { it["relativePath"] as String },
                    "runtimeLibraries" to runtime,
                    "productSourcesCompiledIntoCallers" to false,
                    "runtimeUsesActualAarPayload" to true,
                    "qualification" to "INPUT_IDENTITY_ONLY",
                )
            val target = packagedEvidenceManifest.get().asFile
            target.parentFile.mkdirs()
            target.writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)) + "\n")
        }
    }

val packagedEvidenceCallerManifest =
    layout.buildDirectory.file(
        evidenceArtifactAttempt.map { "reports/$evidenceReportDirectory/$it/inputs.json" },
    )
val evidenceCallerCompiler = tasks.named<KotlinJvmCompile>("compileKotlin")

tasks.register("exportPackagedEvidenceInputs") {
    group = "verification"
    description =
        "Exports the exact caller inputs and compiler outputs against the packaged evidence AAR."
    dependsOn(tasks.classes, prepareEvidenceIdentity)
    inputs.files(evidenceCallerSourceFiles)
    inputs.file(packagedEvidenceManifest)
    inputs.file(evidenceRegistryFile)
    inputs.file(evidenceInputManifestFile)
    inputs.files(sourceSets.main.get().compileClasspath)
    inputs.dir(evidenceCallerClasses)
    outputs.file(packagedEvidenceCallerManifest)
    doLast {
        fun record(file: File): Map<String, Any> =
            mapOf(
                "path" to file.absolutePath,
                "bytes" to file.length(),
                "sha256" to evidenceSha(file),
            )
        val artifact = JsonSlurper().parse(packagedEvidenceManifest.get().asFile) as Map<*, *>
        val sources = evidenceCallerSourceFiles.files.sortedBy { it.absolutePath }
        check(sources.size == evidenceSourceRecords.size + evidenceSharedCoverageSources.files.size)
        val destination = evidenceCallerClasses.get().asFile
        val resources =
            destination
                .walkTopDown()
                .filter { it.isFile }
                .map { file ->
                    record(file) +
                        ("resource" to file.relativeTo(destination).invariantSeparatorsPath)
                }
                .toList()
        check(resources.count { (it["resource"] as String).endsWith(".kotlin_module") } == 1)
        check(
            resources.none {
                (it["resource"] as String).startsWith("kotlinxmlsigner/evidence/") ||
                    (it["resource"] as String).contains("/coverage/raw/")
            },
        ) {
            "Caller output shadows the actual product or includes excluded RAW code."
        }
        val compiler = evidenceCallerCompiler.get()
        val result =
            mapOf(
                "schema" to "packaged-evidence-caller-inputs-v1",
                "sourceInputs" to sources.map(::record),
                "callerClasses" to destination.absolutePath,
                "resources" to resources.sortedBy { it["resource"] as String },
                "productArtifact" to record(packagedEvidenceManifest.get().asFile),
                "artifact" to artifact,
                "registry" to record(evidenceRegistryFile.asFile),
                "testInputs" to record(evidenceInputManifestFile.asFile),
                "identity" to record(evidenceIdentity.get().asFile),
                "analysisClasspath" to compiler.libraries.files.map(::record),
                "runtimeClasspath" to
                    listOf(
                        destination.absolutePath,
                        packagedEvidenceJar.get().asFile.absolutePath,
                    ) + packagedEvidenceRuntime.files.map { it.absolutePath },
                "compiler" to
                    mapOf(
                        "jvmTarget" to compiler.compilerOptions.jvmTarget.get().target,
                        "warningsAsErrors" to compiler.compilerOptions.allWarningsAsErrors.get(),
                        "arguments" to compiler.compilerOptions.freeCompilerArgs.get(),
                    ),
                "productSourcesCompiledIntoCallers" to false,
                "androidExecution" to "NEX",
                "behaviorExecuted" to false,
            )
        val target = packagedEvidenceCallerManifest.get().asFile
        target.parentFile.mkdirs()
        target.writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)) + "\n")
    }
}

tasks.register("collectPackagedEvidence") {
    group = "verification"
    description =
        "Collects all registered corpora with both coverage engines against the packaged evidence AAR."
    dependsOn(evidencePrimaryCollectors, evidenceComparativeCollectors)
    val collection = evidenceRunRoot.map { it.file("collection.json") }
    doLast {
        check(!collection.get().asFile.exists()) {
            "Preserve an earlier evidence collection assessment."
        }
        verifyEvidenceReceipts(evidencePrimaryReceipts, "intellij")
        verifyEvidenceReceipts(evidenceComparativeReceipts, "jacoco")
        val inputs = evidenceAdmissions()
        fun rows(files: List<File>): List<Map<String, Any>> = files.map { file ->
            val values = readEvidenceRecord(file, "coverage-receipt-v1")
            mapOf(
                "receipt" to evidenceArtifactRecord(file),
                "matrix" to values.getValue("corpus"),
                "cases" to values.getValue("caseCount").toInt(),
                "trace" to evidenceArtifactRecord(File(values.getValue("data"))),
                "report" to evidenceArtifactRecord(File(values.getValue("report"))),
                "origin" to evidenceArtifactRecord(File(values.getValue("runtimeResource"))),
            )
        }
        val primary = rows(evidencePrimaryReceipts)
        val comparative = rows(evidenceComparativeReceipts)
        val casesPerEngine = evidenceCorpora.sumOf { it.count }
        val executions = 2 * evidenceCorpora.size
        check(
            primary.sumOf { it["cases"] as Int } == casesPerEngine &&
                comparative.sumOf { it["cases"] as Int } == casesPerEngine,
        )
        check(
            (primary + comparative).map { (it["trace"] as Map<*, *>)["path"] }.distinct().size ==
                executions,
        )
        val artifact = evidenceObject(packagedEvidenceManifest.get().asFile)
        val caller = evidenceObject(packagedEvidenceCallerManifest.get().asFile)
        val classes = (artifact["measuredClasses"] as List<*>).size
        val result =
            mapOf(
                "schema" to "packaged-evidence-matched-collection-v1",
                "passed" to true,
                "artifact" to evidenceArtifactRecord(packagedEvidenceManifest.get().asFile),
                "callerManifest" to
                    evidenceArtifactRecord(packagedEvidenceCallerManifest.get().asFile),
                "identity" to evidenceArtifactRecord(evidenceIdentity.get().asFile),
                "compileReceipt" to evidenceArtifactRecord(evidenceCompileAdmission.get()),
                "primaryReceipt" to evidenceArtifactRecord(evidencePrimaryAdmission.get()),
                "originBinding" to evidenceArtifactRecord(evidenceOriginAdmission.get()),
                "classes" to classes,
                "sourceFiles" to (artifact["sourceInputs"] as List<*>).size,
                "callerSources" to (caller["sourceInputs"] as List<*>).size,
                "groupsPerEngine" to evidenceCorpora.size,
                "casesPerEngine" to casesPerEngine,
                "nativeCollectorExecutions" to executions,
                "collectorExecutionsInCurrentController" to
                    if (evidenceReusedCollector() == null) executions else executions - 1,
                "reusedCollectorAdmission" to
                    evidenceReusedAdmission.orNull?.let(::evidenceArtifactRecord),
                "intellij" to primary,
                "jacoco" to comparative,
                "runtimeLibraries" to artifact["runtimeLibraries"],
                "originResourcesPerProcess" to classes,
                "originPositiveAndWrongHashControlsPassed" to
                    inputs.third["positiveAndWrongHashControlsPassed"],
                "reportersExecuted" to false,
                "thresholdsEvaluated" to false,
                "androidExecution" to "NEX",
                "privateCoverageResultsTransferred" to false,
                "releaseQualified" to false,
            )
        collection.get().asFile.writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)) + "\n")
    }
}
