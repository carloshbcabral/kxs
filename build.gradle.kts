import com.android.build.api.variant.LibraryAndroidComponentsExtension
import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.HexFormat
import org.gradle.api.attributes.Bundling
import org.gradle.api.attributes.Category
import org.gradle.api.attributes.LibraryElements
import org.gradle.api.attributes.Usage
import org.gradle.api.attributes.java.TargetJvmEnvironment

plugins {
    base
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.android.library) apply false
}

apply(from = "gradle/crypto-policy.gradle.kts")

val coreVerificationAttempt = providers.gradleProperty("coreVerificationAttempt").orNull

require(
    coreVerificationAttempt == null || Regex("attempt-[0-9]{3}").matches(coreVerificationAttempt),
) {
    "coreVerificationAttempt must have the form attempt-NNN."
}

val coreVerificationPrefix = coreVerificationAttempt?.let { "core-verification/$it/" }.orEmpty()

extra["coreVerificationPrefix"] = coreVerificationPrefix

val formatter =
    configurations.create("formatter") {
        isCanBeConsumed = false
        attributes {
            attribute(Category.CATEGORY_ATTRIBUTE, objects.named(Category.LIBRARY))
            attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
            attribute(
                LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE,
                objects.named(LibraryElements.JAR),
            )
            attribute(Bundling.BUNDLING_ATTRIBUTE, objects.named(Bundling.EXTERNAL))
            attribute(
                TargetJvmEnvironment.TARGET_JVM_ENVIRONMENT_ATTRIBUTE,
                objects.named(TargetJvmEnvironment.STANDARD_JVM),
            )
        }
    }
val analyzer =
    configurations.create("analyzer") {
        isCanBeConsumed = false
        attributes {
            attribute(Category.CATEGORY_ATTRIBUTE, objects.named(Category.LIBRARY))
            attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
            attribute(
                LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE,
                objects.named(LibraryElements.JAR),
            )
            attribute(Bundling.BUNDLING_ATTRIBUTE, objects.named(Bundling.EXTERNAL))
            attribute(
                TargetJvmEnvironment.TARGET_JVM_ENVIRONMENT_ATTRIBUTE,
                objects.named(TargetJvmEnvironment.STANDARD_JVM),
            )
        }
    }
val libraryRules =
    configurations.create("libraryRules") {
        isCanBeConsumed = false
        isTransitive = false
    }

dependencies {
    add(formatter.name, libs.ktfmt)
    add(analyzer.name, libs.detekt.cli)
    add(analyzer.name, libs.caffeine)
    add(libraryRules.name, libs.detekt.libraries)
}

dependencyLocking {
    lockAllConfigurations()
}

// The selected analyzer is a source-maintained development tool; stock alpha.6 remains comparative.
val derivedDetektHome = layout.projectDirectory.dir(".tools/detekt-source-v2")

fun derivedDetektManifest(): Map<*, *> =
    JsonSlurper().parse(file("tooling/detekt-source/runtime-lock.json")) as? Map<*, *>
        ?: error("Derived analyzer runtime manifest is not an object.")

fun derivedDetektArtifacts(): List<File> {
    val records =
        derivedDetektManifest()["runtime"] as? List<*>
            ?: error("Derived analyzer runtime list is absent.")
    check(records.size == 68) { "Derived analyzer runtime scope changed." }
    return records.map { record ->
        val entry = record as? Map<*, *> ?: error("Invalid analyzer artifact record.")
        val path = entry["file"] as? String ?: error("Analyzer artifact path absent.")
        check(path.matches(Regex("lib/[A-Za-z0-9_.-]+\\.jar"))) {
            "Unexpected analyzer artifact path."
        }
        derivedDetektHome.file("install/$path").asFile
    }
}

val derivedAnalyzer = files(providers.provider { derivedDetektArtifacts() })
val derivedLibraryRules =
    files(
        providers.provider {
            val plugin =
                derivedDetektManifest()["librariesPlugin"] as? Map<*, *>
                    ?: error("Derived library plugin record absent.")
            val path = plugin["file"] as? String ?: error("Derived library plugin path absent.")
            check(path.matches(Regex("plugins/[A-Za-z0-9_.-]+\\.jar"))) {
                "Unexpected library plugin path."
            }
            derivedDetektHome.file("install/$path").asFile
        },
    )

val generateDerivedDetektConfigs =
    tasks.register<Exec>("generateDerivedDetektConfigs") {
        group = "verification"
        description =
            "Preserves configured rule values while mapping the selected tool's canonical groups."
        inputs.files("config/detekt/production.yml", "config/detekt/harness.yml")
        inputs.files(
            fileTree("tooling/detekt-source") {
                include("*.ps1", "canonical-rule-group-mapping.json")
            },
        )
        outputs.dir(derivedDetektHome.dir("config"))
        commandLine(
            "pwsh",
            "-NoLogo",
            "-NoProfile",
            "-File",
            file("tooling/detekt-source/Generate-Configs.ps1"),
        )
    }

val verifyDerivedDetekt =
    tasks.register<Exec>("verifyDerivedDetekt") {
        group = "verification"
        description = "Rejects missing, changed or unqualified maintained analyzer artifacts."
        dependsOn(generateDerivedDetektConfigs)
        commandLine(
            "pwsh",
            "-NoLogo",
            "-NoProfile",
            "-File",
            file("tooling/detekt-source/Verify.ps1"),
        )
    }

// Bound isolated development tools independently of the Gradle daemon heap.
tasks.withType<JavaExec>().configureEach { maxHeapSize = "512m" }

val authoredKotlin =
    fileTree(rootDir) {
        include("**/*.kt", "**/*.kts")
        exclude(
            "**/build/**",
            ".gradle/**",
            ".kotlin/**",
            ".tools/**",
            "tooling/detekt-source/source-overrides/**",
            "tooling/detekt-source/build-overrides/**",
            "tooling/detekt-source/fixtures/**",
        )
    }

fun registerNativeFormatting(name: String, checkOnly: Boolean) =
    tasks.register<Exec>(name) {
        group = if (checkOnly) "verification" else "formatting"
        val captured = ByteArrayOutputStream()
        val argumentFile = layout.buildDirectory.file("format/$name.args")
        val log = layout.buildDirectory.file("reports/format/$name.log")
        val selectedExecutable = providers.gradleProperty("ktfmtExecutable")
        val defaultExecutable = layout.projectDirectory.file(".tools/ktfmt-0.65/ktfmt.exe")
        inputs.files(authoredKotlin)
        inputs.files(fileTree("tooling/formatter"))
        inputs.file(selectedExecutable.map { file(it) }.orElse(defaultExecutable.asFile))
        isIgnoreExitValue = true
        standardOutput = captured
        errorOutput = captured
        doFirst {
            captured.reset()
            val sources = authoredKotlin.files.sortedBy { it.invariantSeparatorsPath }
            check(sources.isNotEmpty()) { "Authored Kotlin scope is empty." }
            val paths = sources.map { it.absolutePath }
            check(paths.all { path -> path.none { it in "\r\n" } && !path.startsWith("@") }) {
                "Formatter input path cannot be represented in its argument-file protocol."
            }
            val arguments =
                listOf("--kotlinlang-style") +
                    (if (checkOnly) listOf("--dry-run", "--set-exit-if-changed") else emptyList()) +
                    paths
            val argumentTarget = argumentFile.get().asFile
            argumentTarget.parentFile.mkdirs()
            argumentTarget.writeText(arguments.joinToString("\n", postfix = "\n"))
            commandLine(
                "pwsh",
                "-NoLogo",
                "-NoProfile",
                "-File",
                file("tooling/formatter/Run.ps1"),
                "-ArgumentsFile",
                argumentTarget,
                "-Executable",
                selectedExecutable.orNull ?: defaultExecutable.asFile.absolutePath,
            )
        }
        doLast {
            val output = captured.toString(Charsets.UTF_8)
            val target = log.get().asFile
            target.parentFile.mkdirs()
            target.writeText(output)
            logger.lifecycle(output)
            check(executionResult.get().exitValue == 0) {
                "Formatting failed; inspect the formatter log."
            }
            check(!Regex("(?i)(WARNING:|\\bWARN\\b|warning:)").containsMatchIn(output)) {
                "Formatter runtime warning remains blocking."
            }
        }
    }

registerNativeFormatting("formatApply", false)

registerNativeFormatting("formatCheck", true)

fun androidAnalysisBootClasspath(runtimeProject: String) = providers.provider {
    project(runtimeProject)
        .extensions
        .getByType<LibraryAndroidComponentsExtension>()
        .sdkComponents
        .bootClasspath
        .get()
}

val coreKotlinRoots = listOf(file("core/src/main/kotlin"), file("core/src/xmlFoundation/kotlin"))

val verificationKotlinRoots =
    listOf(
        file("verification/src/main/kotlin"),
        file("verification/src/signatureConsumer/kotlin"),
        file("verification/src/xmlVerificationEngine/kotlin"),
    )

fun registerAnalysis(
    name: String,
    analysisRoots: List<File>,
    config: File,
    isLibrary: Boolean,
    verificationProject: String = ":verification",
    runtimeProject: String = ":core",
    stockProfile: Boolean = false,
    libraryProjects: List<String> = emptyList(),
) =
    tasks.register<JavaExec>(name) {
        group = "verification"
        classpath = if (stockProfile) analyzer else derivedAnalyzer
        mainClass.set("dev.detekt.cli.Main")
        isIgnoreExitValue = true
        val captured = ByteArrayOutputStream()
        standardOutput = captured
        errorOutput = captured
        val effectiveConfig =
            if (stockProfile) config else derivedDetektHome.file("config/${config.name}").asFile
        val selectedLibraryRules: org.gradle.api.file.FileCollection =
            if (stockProfile) libraryRules else derivedLibraryRules
        val androidBootClasspath = androidAnalysisBootClasspath(runtimeProject)
        if (!stockProfile) dependsOn(verifyDerivedDetekt)
        val report = layout.buildDirectory.file("reports/detekt/$name.xml")
        val log = layout.buildDirectory.file("reports/detekt/$name.log")
        val sourceTrees = analysisRoots.map { dir -> fileTree(dir) { include("**/*.kt") } }
        inputs.files(sourceTrees)
        inputs.file(effectiveConfig)
        inputs.files(androidBootClasspath).withPropertyName("androidBootClasspath")
        val additionalLibraries = libraryProjects.map { dependency ->
            project(dependency).tasks.named("bundleLibCompileToJarRelease")
        }
        inputs.files(additionalLibraries)
        dependsOn(additionalLibraries)
        if (verificationProject == ":verification") {
            val coreExportProject = if (runtimeProject == ":xades-t") ":core" else runtimeProject
            dependsOn("$coreExportProject:exportVerificationArtifacts")
        } else if (verificationProject == ":evidence-verification") {
            dependsOn("$verificationProject:exportPackagedEvidenceArtifact")
        }
        if (!isLibrary) dependsOn("$runtimeProject:bundleLibCompileToJarRelease")
        doFirst {
            check(sourceTrees.isNotEmpty() && sourceTrees.all { !it.isEmpty }) {
                "Analysis source scope is empty."
            }
            report.get().asFile.parentFile.mkdirs()
            check(!report.get().asFile.exists() || report.get().asFile.delete()) {
                "Cannot remove stale analysis report."
            }
            captured.reset()
            if (providers.gradleProperty("analysisDebug").orNull == "true") args("--debug")
            args(
                "--input",
                analysisRoots.joinToString(File.pathSeparator) { it.absolutePath },
                "--config",
                effectiveConfig.absolutePath,
                "--analysis-mode",
                "full",
                "--language-version",
                "2.4",
                "--api-version",
                "2.4",
                "--jvm-target",
                "17",
                "--classpath",
                files(
                        project(verificationProject)
                            .extensions
                            .getByType<JavaPluginExtension>()
                            .sourceSets
                            .getByName("main")
                            .compileClasspath,
                        androidBootClasspath,
                        additionalLibraries,
                        if (isLibrary) emptyList<File>()
                        else
                            project(runtimeProject)
                                .tasks
                                .named("bundleLibCompileToJarRelease")
                                .get()
                                .outputs
                                .files,
                    )
                    .asPath,
                "--jdk-home",
                System.getProperty("java.home"),
                "--fail-on-severity",
                "Info",
                "--report",
                "checkstyle:${report.get().asFile.absolutePath}",
            )
            if (isLibrary) {
                args("--plugins", selectedLibraryRules.asPath)
                args("--", "-Xexplicit-api=strict")
            } else {
                val runtimeJars =
                    project(runtimeProject)
                        .tasks
                        .named("bundleLibCompileToJarRelease")
                        .get()
                        .outputs
                        .files
                        .filter { it.isFile && it.extension == "jar" }
                check(runtimeJars.files.size == 1) { "Analysis friend runtime JAR is ambiguous." }
                // Internal development callers borrow the runtime module friend; public callers
                // compile separately.
                if (verificationProject == ":verification") {
                    args("--", "-Xexplicit-api=strict", "-Xfriend-paths=${runtimeJars.asPath}")
                } else {
                    args("--", "-Xfriend-paths=${runtimeJars.asPath}")
                }
            }
        }
        doLast {
            val output = captured.toString(Charsets.UTF_8)
            log.get().asFile.writeText(output, Charsets.UTF_8)
            val rawExit = executionResult.get().exitValue
            logger.lifecycle("Analyzer native exit: $rawExit; report: ${report.get().asFile}")
            check(report.get().asFile.isFile && report.get().asFile.length() > 0) {
                "Analysis report missing or empty."
            }
            val factory = javax.xml.parsers.DocumentBuilderFactory.newInstance()
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            factory.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, "")
            factory.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
            factory.isXIncludeAware = false
            factory.isExpandEntityReferences = false
            val document = factory.newDocumentBuilder().parse(report.get().asFile)
            check(document.documentElement.tagName == "checkstyle") {
                "Unexpected analysis report."
            }
            val warningPattern =
                file("tooling/detekt-source/warnings-regex.txt").readText().trimEnd()
            check(!Regex(warningPattern, RegexOption.MULTILINE).containsMatchIn(output)) {
                "Analyzer runtime/compiler warning remains blocking; inspect the log."
            }
            check(!output.contains("compiler errors found during analysis")) {
                "Compiler resolution errors invalidate analysis; inspect the log."
            }
            check(rawExit == 0 && document.getElementsByTagName("error").length == 0) {
                "Blocking analysis diagnostics remain; inspect the report."
            }
        }
    }

registerAnalysis(
    "analyzeRuntime",
    coreKotlinRoots,
    file("config/detekt/production.yml"),
    true,
)

registerAnalysis(
    "analyzeVerification",
    verificationKotlinRoots,
    file("config/detekt/harness.yml"),
    false,
)

registerAnalysis(
    name = "analyzeEvidenceRuntime",
    analysisRoots = listOf(file("evidence-core/src/main/kotlin")),
    config = file("config/detekt/production.yml"),
    isLibrary = true,
    verificationProject = ":evidence-verification",
    runtimeProject = ":evidence-core",
)

registerAnalysis(
    name = "analyzeEvidenceVerification",
    analysisRoots = listOf(file("evidence-verification/src/main/kotlin")),
    config = file("config/detekt/harness.yml"),
    isLibrary = false,
    verificationProject = ":evidence-verification",
    runtimeProject = ":evidence-core",
)

registerAnalysis(
    name = "analyzeXadesTimestampRuntime",
    analysisRoots = listOf(file("xades-t/src/main/kotlin")),
    config = file("config/detekt/production.yml"),
    isLibrary = true,
    runtimeProject = ":xades-t",
    libraryProjects = listOf(":evidence-core"),
)

// The comparison tasks retain identical source scopes, runtime friends and strict warning gates.
registerAnalysis(
    "analyzeRuntimeStock",
    coreKotlinRoots,
    file("config/detekt/production.yml"),
    true,
    stockProfile = true,
)

registerAnalysis(
    "analyzeVerificationStock",
    verificationKotlinRoots,
    file("config/detekt/harness.yml"),
    false,
    stockProfile = true,
)

registerAnalysis(
    "analyzeEvidenceRuntimeStock",
    listOf(file("evidence-core/src/main/kotlin")),
    file("config/detekt/production.yml"),
    true,
    verificationProject = ":evidence-verification",
    runtimeProject = ":evidence-core",
    stockProfile = true,
)

registerAnalysis(
    "analyzeEvidenceVerificationStock",
    listOf(file("evidence-verification/src/main/kotlin")),
    file("config/detekt/harness.yml"),
    false,
    verificationProject = ":evidence-verification",
    runtimeProject = ":evidence-core",
    stockProfile = true,
)

// The locked analyzer comparison protocol accepts one package-relative tree per module.
val stageCoreAnalysisSources =
    tasks.register<Sync>("stageCoreAnalysisSources") {
        from(coreKotlinRoots) { include("**/*.kt") }
        into(layout.buildDirectory.dir("detekt-analysis-inputs/core"))
        duplicatesStrategy = DuplicatesStrategy.FAIL
    }

// Captures actual resolved inputs for matched developer-tool requalification, without compiling
// tools.
tasks.register("exportDetektAnalysisInputs") {
    group = "verification"
    dependsOn(
        generateDerivedDetektConfigs,
        stageCoreAnalysisSources,
        ":core:bundleLibCompileToJarRelease",
        ":core:exportVerificationArtifacts",
        ":evidence-core:bundleLibCompileToJarRelease",
        ":evidence-verification:exportPackagedEvidenceInputs",
        ":xmlutil-core-jvm:jar",
    )
    doLast {
        fun records(input: Collection<File>): List<Map<String, Any>> = input.map { path ->
            check(path.isFile && path.length() > 0) { "Analysis input missing: $path" }
            mapOf(
                "file" to path.absolutePath,
                "bytes" to path.length(),
                "sha256" to aggregateCoverageHash(path),
            )
        }
        fun friend(module: String): Set<File> =
            project(module)
                .tasks
                .named("bundleLibCompileToJarRelease")
                .get()
                .outputs
                .files
                .files
                .filter { it.isFile && it.extension == "jar" }
                .toSet()
                .also { check(it.size == 1) { "Ambiguous analysis friend: $module" } }
        val groups =
            listOf("core", "verification", "evidence-core", "evidence-verification").map { module ->
                val source =
                    if (module == "core") stageCoreAnalysisSources.get().destinationDir
                    else file("$module/src/main/kotlin")
                val files =
                    fileTree(source) { include("**/*.kt") }
                        .files
                        .sortedBy { it.invariantSeparatorsPath }
                check(files.isNotEmpty()) { "Empty matched project source scope: $module" }
                mapOf(
                    "module" to module,
                    "sourceRoot" to source.absolutePath,
                    "sources" to records(files),
                )
            }
        val selected =
            mapOf(
                "analyzer" to records(analyzer.files),
                "libraryRules" to records(libraryRules.files),
                ":verification" to
                    records(
                        files(
                                project(":verification")
                                    .extensions
                                    .getByType<JavaPluginExtension>()
                                    .sourceSets
                                    .getByName("main")
                                    .compileClasspath,
                                androidAnalysisBootClasspath(":core"),
                            )
                            .files,
                    ),
                ":evidence-verification" to
                    records(
                        files(
                                project(":evidence-verification")
                                    .extensions
                                    .getByType<JavaPluginExtension>()
                                    .sourceSets
                                    .getByName("main")
                                    .compileClasspath,
                                androidAnalysisBootClasspath(":evidence-core"),
                            )
                            .files,
                    ),
                ":core" to records(friend(":core")),
                ":evidence-core" to records(friend(":evidence-core")),
            )
        val output =
            layout.buildDirectory.file("reports/tooling/detekt-analysis-inputs.json").get().asFile
        output.parentFile.mkdirs()
        output.writeText(
            JsonOutput.prettyPrint(
                JsonOutput.toJson(
                    mapOf(
                        "schema" to "detekt-integrated-analysis-inputs-v1",
                        "projectRoot" to projectDir.absolutePath,
                        "inputs" to selected,
                        "projectGroups" to groups,
                        "runtimeDependencyOrSourceChange" to false,
                    ),
                ),
            ),
            Charsets.UTF_8,
        )
    }
}

fun aggregateCoverageHash(file: File): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(file.readBytes()))

fun aggregateCoverageRecord(file: File, schema: String): Map<String, String> {
    check(file.isFile && file.length() > 0) { "Coverage aggregate input is missing or empty." }
    val record = linkedMapOf<String, String>()
    for (line in file.readLines(Charsets.UTF_8)) {
        val at = line.indexOf('=')
        check(at > 0 && at < line.lastIndex) { "Malformed aggregate input record." }
        check(record.putIfAbsent(line.substring(0, at), line.substring(at + 1)) == null) {
            "Duplicate aggregate input field."
        }
    }
    check(record["schema"] == schema) { "Unexpected aggregate input schema." }
    return record
}

val runtimeCoverageAggregate =
    tasks.register("runtimeCoverageAggregateVerify") {
        group = "verification"
        description = "Requires95%/90% for every owned module and their nonoverlapping aggregate."
        val evidenceAttempt =
            providers.gradleProperty("evidenceCollectionAttempt").orElse("attempt-001")
        dependsOn(
            ":verification:intellijCoreCoverageVerify",
            ":verification:intellijVendorCoverageVerify",
            ":evidence-verification:intellijEvidenceCoverageVerify",
        )
        doLast {
            val scopes =
                listOf(
                    ":verification" to "core",
                    ":verification" to "vendor",
                    ":evidence-verification" to "evidence",
                )
            val totals =
                mutableMapOf(
                    "lineCovered" to 0L,
                    "lineTotal" to 0L,
                    "branchCovered" to 0L,
                    "branchTotal" to 0L,
                )
            val seenClasses = mutableSetOf<String>()
            val seenSources = mutableSetOf<String>()
            val inputs = mutableListOf<String>()
            for ((projectPath, kind) in scopes) {
                val module = project(projectPath)
                val build = module.layout.buildDirectory.get()
                val reportRoot =
                    if (kind == "evidence") {
                        val attempt = evidenceAttempt.get()
                        check(Regex("attempt-[0-9]{3}").matches(attempt)) {
                            "Invalid evidence collection attempt."
                        }
                        build.dir("packaged-coverage/$attempt/reports/intellij")
                    } else {
                        build.dir("reports/intellij")
                    }
                val identityName = if (kind == "evidence") "packaged-evidence" else kind
                val summary = reportRoot.file("$kind.properties").asFile
                val xml = reportRoot.file("$kind.xml").asFile
                val identityPrefix = if (kind == "evidence") "" else coreVerificationPrefix
                val identity =
                    build.file("${identityPrefix}coverage-inputs/$identityName.identity").asFile
                val values = aggregateCoverageRecord(summary, "coverage-summary-v1")
                val ownership = aggregateCoverageRecord(identity, "coverage-identity-v1")
                check(
                    values["kind"] == kind &&
                        ownership["kind"] == kind &&
                        values["identitySha256"] == aggregateCoverageHash(identity) &&
                        values["xmlSha256"] == aggregateCoverageHash(xml),
                ) {
                    "Aggregate source/report identity differs from its qualified module."
                }
                for ((prefix, seen) in listOf("class." to seenClasses, "source." to seenSources)) {
                    val names =
                        ownership.keys
                            .filter { it.startsWith(prefix) }
                            .map { it.removePrefix(prefix) }
                    check(names.isNotEmpty() && names.all { seen.add(it) }) {
                        "An owned class/source is empty or counted in multiple modules."
                    }
                }
                val counters = totals.keys.associateWith { key -> values.getValue(key).toLong() }
                for (unit in listOf("line", "branch")) {
                    val covered = counters.getValue(unit + "Covered")
                    val total = counters.getValue(unit + "Total")
                    val required = if (unit == "line") 95 else 90
                    check(
                        total > 0 &&
                            covered in 0..total &&
                            covered.toBigInteger() * 100.toBigInteger() >=
                                total.toBigInteger() * required.toBigInteger() &&
                            values[unit + "Pass"] == "true" &&
                            values[
                                "required" +
                                    unit.replaceFirstChar { it.uppercaseChar() } +
                                    "Percent"] == required.toString(),
                    ) {
                        "An owned module does not meet its unchanged coverage requirement."
                    }
                }
                counters.forEach { (key, value) ->
                    totals[key] = Math.addExact(totals.getValue(key), value)
                }
                inputs.add("input.$kind=" + aggregateCoverageHash(summary))
            }
            for (unit in listOf("line", "branch")) {
                val required = if (unit == "line") 95 else 90
                check(
                    totals.getValue(unit + "Covered").toBigInteger() * 100.toBigInteger() >=
                        totals.getValue(unit + "Total").toBigInteger() * required.toBigInteger(),
                ) {
                    "Complete owned-runtime aggregate coverage failed."
                }
            }
            val target =
                layout.buildDirectory.file("reports/coverage/aggregate.properties").get().asFile
            target.parentFile.mkdirs()
            val fields =
                listOf(
                    "schema=all-owned-runtime-coverage-v1",
                    "components=core,evidence,vendor-modified-lines",
                    "requiredLinePercent=95",
                    "requiredBranchPercent=90",
                    "linePass=true",
                    "branchPass=true",
                ) + totals.toSortedMap().map { (key, value) -> "$key=$value" } + inputs.sorted()
            target.writeText(fields.joinToString("\n", postfix = "\n"))
        }
    }

tasks.register<Exec>("runtimeCoverageAggregateReadbackVerify") {
    group = "verification"
    description = "Verifies the aggregate from pinned, normally collected coverage readbacks."
    val coreReadback = providers.gradleProperty("runtimeCoverageCoreReadback")
    val coreReadbackSha = providers.gradleProperty("runtimeCoverageCoreReadbackSha256")
    val evidenceReadback = providers.gradleProperty("runtimeCoverageEvidenceReadback")
    val evidenceReadbackSha = providers.gradleProperty("runtimeCoverageEvidenceReadbackSha256")
    val evidenceControls = providers.gradleProperty("runtimeCoverageEvidenceControls")
    val evidenceControlsSha = providers.gradleProperty("runtimeCoverageEvidenceControlsSha256")
    val attempt = providers.gradleProperty("runtimeCoverageReadbackAttempt")
    val reader =
        layout.projectDirectory.file(
            "tooling/verification-build/Verify-NormalCoverageAggregate.ps1",
        )
    doFirst {
        val attemptName = attempt.get()
        check(Regex("attempt-[0-9]{3}").matches(attemptName)) {
            "Invalid coverage readback attempt."
        }
        val output = layout.buildDirectory.dir("reports/coverage/readback/$attemptName").get()
        commandLine(
            "pwsh",
            "-NoLogo",
            "-NoProfile",
            "-File",
            reader.asFile.absolutePath,
            "-CoreReadback",
            file(coreReadback.get()).absolutePath,
            "-ExpectedCoreReadbackSha256",
            coreReadbackSha.get(),
            "-EvidenceReadback",
            file(evidenceReadback.get()).absolutePath,
            "-ExpectedEvidenceReadbackSha256",
            evidenceReadbackSha.get(),
            "-EvidenceControls",
            file(evidenceControls.get()).absolutePath,
            "-ExpectedEvidenceControlsSha256",
            evidenceControlsSha.get(),
            "-OutputDirectory",
            output.asFile.absolutePath,
        )
    }
}

val checkNormalCoverage =
    tasks.register<Exec>("checkNormalCoverage") {
        group = "verification"
        description =
            "Checks the paired coverage produced by the current checkout's normal workflow."
        val receipt = providers.gradleProperty("normalCoverageWorkflowReceipt")
        val receiptSha = providers.gradleProperty("normalCoverageWorkflowReceiptSha256")
        val attempt = providers.gradleProperty("normalCoverageCheckAttempt")
        doFirst {
            val attemptName = attempt.orNull
            check(receipt.isPresent && receiptSha.isPresent && attemptName != null) {
                "Run the normal verification workflow first. See tooling/verification-build/README.md."
            }
            check(Regex("attempt-[0-9]{3}").matches(attemptName)) {
                "Invalid coverage check attempt."
            }
            val output = layout.buildDirectory.dir("reports/coverage/check/$attemptName").get()
            commandLine(
                "pwsh",
                "-NoLogo",
                "-NoProfile",
                "-File",
                file("tooling/verification-build/Check-NormalCoverage.ps1").absolutePath,
                "-WorkflowReceipt",
                file(receipt.get()).absolutePath,
                "-ExpectedWorkflowReceiptSha256",
                receiptSha.get(),
                "-OutputDirectory",
                output.asFile.absolutePath,
            )
        }
    }

tasks.register("qualityCheck") {
    group = "verification"
    dependsOn(
        "formatCheck",
        "analyzeRuntime",
        "analyzeVerification",
        "analyzeEvidenceRuntime",
        "analyzeEvidenceVerification",
        ":core:lintDebug",
        ":core:lintRelease",
        ":evidence-core:lintDebug",
        ":evidence-core:lintRelease",
        "analyzeXadesTimestampRuntime",
        ":xades-t:lintDebug",
        ":xades-t:lintRelease",
        ":xmlutil-core-jvm:lint",
        checkNormalCoverage,
    )
}

tasks.named("check") { dependsOn("qualityCheck") }
