import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.security.MessageDigest
import java.util.HexFormat
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins { alias(libs.plugins.kotlin.jvm) }

// This development tool only sees the reporter and the independently built JVM product.
kotlin {
    jvmToolchain(27)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
    sourceSets.main {
        kotlin.srcDir("src/kmpCoverage/kotlin")
        kotlin.include(
            "kotlinxmlsigner/verification/coverage/CheckedCoverageEngine.kt",
            "kotlinxmlsigner/verification/coverage/CoverageIdentity.kt",
            "kotlinxmlsigner/verification/coverage/CoverageReportMain.kt",
            "kotlinxmlsigner/verification/coverage/CoverageXml.kt",
            "kotlinxmlsigner/verification/coverage/Kmp*.kt",
        )
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    implementation(libs.intellij.coverage.agent) { isTransitive = false }
    implementation(libs.intellij.coverage.reporter) { isTransitive = false }
    runtimeOnly(libs.intellij.coverage.report.builder) { isTransitive = false }
}

val product = evaluationDependsOn(":core")
val compileProduct = product.tasks.named<KotlinCompile>("compileKotlinJvm")
val portable = product.tasks.named<Sync>("stagePortableSources")
val packagedProduct = product.tasks.named<Jar>("jvmJar").flatMap { it.archiveFile }
val runtime = product.configurations.named("jvmRuntimeClasspath")
val coverageRoot =
    providers
        .gradleProperty("kxsCoverageRun")
        .map { run ->
            require(run.matches(Regex("[a-z][a-z0-9-]{0,47}"))) { "Invalid coverage run name." }
            "coverage/run-$run"
        }
        .orElse("coverage")
val capture = layout.buildDirectory.file(coverageRoot.map { "$it/inputs.txt" })
val preparedScope = layout.buildDirectory.dir(coverageRoot.map { "$it/verified" })

val capturedSha256 = objects.property<String>()

fun digest(bytes: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

fun checkOrigins(classes: File, sources: FileCollection) {
    val compiled = sources.map { it.invariantSeparatorsPath.substringAfterLast("/kotlin/") }.toSet()
    check(compiled.size == sources.files.size)
    val reader = ClassFile.of()
    val unmatched = mutableListOf<String>()
    for (file in classes.walkTopDown().filter { it.isFile && it.extension == "class" }) {
        val model = reader.parse(file.toPath())
        val owner = model.thisClass().asInternalName()
        check(file.relativeTo(classes).invariantSeparatorsPath == "$owner.class") {
            "Unexpected coverage class origin for $owner."
        }
        val source =
            model.findAttribute(Attributes.sourceFile()).orElse(null)?.sourceFile()?.stringValue()
        val path = owner.substringBeforeLast('/') + "/" + source
        if (path !in compiled) unmatched.add("$owner -> $source")
    }
    check(unmatched.isEmpty()) { "Classes without a compiled production source: $unmatched" }
}

val captureKmpCoverage =
    tasks.register("captureKmpCoverage") {
        group = "verification"
        dependsOn(product.tasks.named("verifyKmpBinaries"))
        val compiled = compileProduct.map { it.sources }
        val originals = portable.map { it.source }
        val classes = compileProduct.flatMap { it.destinationDirectory }
        val repo = rootProject.layout.projectDirectory
        inputs.files(compiled, originals, classes, packagedProduct, runtime)
        outputs.file(capture)
        outputs.upToDateWhen { false }
        doLast {
            val entries = mutableListOf("schema=kmp-coverage-inputs-v1")
            fun add(name: String, file: File) {
                val path = file.absoluteFile.invariantSeparatorsPath
                check(path.none { it == '\r' || it == '\n' })
                entries.add("$name=$path")
            }
            fun collect(tag: String, files: FileCollection) {
                val sorted = files.sortedBy { it.absoluteFile.invariantSeparatorsPath }
                check(sorted.isNotEmpty()) { "Missing $tag inputs." }
                sorted.forEachIndexed { index, file -> add("$tag.$index", file) }
            }
            add("repo", repo.asFile)
            add("classRoot", classes.get().asFile)
            add("runtimeJar", packagedProduct.get().asFile)
            collect("source", compiled.get())
            collect("original", originals.get())
            collect("dependency", runtime.get())
            val target = capture.get().asFile
            target.parentFile.mkdirs()
            checkOrigins(classes.get().asFile, compiled.get())
            val bytes = entries.joinToString("\n", postfix = "\n").encodeToByteArray()
            capturedSha256.set(digest(bytes))
            capturedSha256.finalizeValue()
            target.writeBytes(bytes)
        }
    }

fun JavaExec.kmpCoverage(mode: String, selection: List<Provider<String>> = emptyList()) {
    group = "verification"
    dependsOn(captureKmpCoverage)
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("kotlinxmlsigner.verification.coverage.KmpCoverageMain")
    javaLauncher.set(javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(27)) })
    maxHeapSize = "384m"
    jvmArgs("--sun-misc-unsafe-memory-access=deny")
    inputs.file(capture)
    doFirst {
        val inventory = capture.get().asFile
        val expected = capturedSha256.get()
        check(digest(inventory.readBytes()) == expected) { "Captured compiler inventory changed." }
        val requested = selection.map { it.get() }
        if (requested.isNotEmpty()) {
            check(File(requested.last()).isAbsolute) {
                "Use a new absolute report output directory."
            }
        }
        setArgs(
            listOf(
                mode,
                inventory.absolutePath,
                expected,
                preparedScope.get().asFile.absolutePath,
            ) + requested,
        )
    }
}

tasks.register<JavaExec>("prepareKmpCoverage") {
    description = "Create or verify the JVM product identity before instrumentation."
    kmpCoverage("prepare")
    outputs.dir(preparedScope)
    outputs.upToDateWhen { false }
}

tasks.register<JavaExec>("reportKmpCoverage") {
    description = "Check the pinned workload and report both JVM coverage thresholds."
    val selected =
        listOf(
                "IdentitySha256",
                "Corpora",
                "CorporaSha256",
                "Receipts",
                "ReceiptsSha256",
                "Workload",
                "Output",
            )
            .map { providers.gradleProperty("kxsCoverage" + it) }
    inputs.dir(preparedScope)
    kmpCoverage("report", selected)
}
