import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Properties
import java.util.zip.ZipFile
import javax.inject.Inject
import org.gradle.api.attributes.Usage
import org.jetbrains.kotlin.gradle.dsl.KotlinVersion
import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.kotlin.serialization)
}

val provenance =
    Properties().apply {
        file("../provenance.properties").inputStream().use { load(it) }
        file("provenance.properties").inputStream().use { load(it) }
    }

fun pin(name: String): String = requireNotNull(provenance.getProperty(name))

group = pin("modified.group")

version = pin("modified.version")

// All five upstream Native source variants contain the same archive.
val upstreamSources =
    configurations.create("upstreamSources") {
        isCanBeConsumed = false
        isTransitive = false
    }

dependencies {
    add(
        upstreamSources.name,
        "io.github.pdvrieze.xmlutil:core-linuxx64:${pin("upstream.version")}:sources@jar",
    )
}

fun digest(bytes: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

val sourceRoot = layout.buildDirectory.dir("generated/xmlutil")
val prepareNativeSource =
    tasks.register<Sync>("prepareNativeSource") {
        dependsOn(":xmlutil-core-jvm:preparePatchedSource")
        val patched =
            rootProject.layout.projectDirectory.dir(
                "build/kmp/xmlutil-core-jvm/generated/patched-source",
            )
        val entry = pin("upstream.source.entry")
        val originalSha = pin("upstream.source.sha256")
        val archiveSha = pin("upstream.native.sources.sha256")
        val patchedSha = pin("modified.source.sha256")
        val archive = upstreamSources.elements.map { it.single().asFile }
        inputs.file(archive)
        inputs.file(layout.projectDirectory.file("../provenance.properties"))
        inputs.file(layout.projectDirectory.file("provenance.properties"))
        doFirst {
            val file = archive.get()
            check(digest(file.readBytes()) == archiveSha) { "Unexpected Native sources." }
            ZipFile(file).use { zip ->
                val original = zip.getInputStream(zip.getEntry(entry)).use { it.readBytes() }
                check(digest(original) == originalSha) {
                    "Native reader differs from the patch base."
                }
            }
            val corrected = patched.file(entry.removePrefix("commonMain/")).asFile
            check(digest(corrected.readBytes()) == patchedSha) { "Unexpected patched reader." }
        }
        duplicatesStrategy = DuplicatesStrategy.FAIL
        from(archive.map { zipTree(it) }) {
            include("commonMain/**/*.kt", "nativeOrWasmMain/**/*.kt", "nativeMain/**/*.kt")
            exclude(entry)
        }
        from(patched) { into("commonMain") }
        into(sourceRoot)
        // Kotlin 2.5 diagnoses the fallback on this final, non-null String getter.
        // Keep warnings fatal and constrain this source-only edit to the pinned upstream file.
        val elementSha = pin("upstream.element.sha256")
        val fixedElementSha = pin("modified.element.sha256")
        doLast {
            val element =
                destinationDir.resolve(
                    "commonMain/nl/adaptivity/xmlutil/dom2/impl/AbstractElement.kt",
                )
            check(digest(element.readBytes()) == elementSha)
            val corrected = element.readText().replace("getLocalName() ?: \"\"", "getLocalName()")
            check(digest(corrected.toByteArray()) == fixedElementSha)
            element.writeText(corrected)
        }
    }

kotlin {
    iosArm64()
    iosSimulatorArm64()
    macosArm64()
    linuxX64()
    mingwX64()
    compilerOptions {
        languageVersion.set(KotlinVersion.KOTLIN_2_4)
        apiVersion.set(KotlinVersion.KOTLIN_2_4)
        allWarningsAsErrors.set(true)
        optIn.addAll(
            "nl.adaptivity.xmlutil.ExperimentalXmlUtilApi",
            "nl.adaptivity.xmlutil.XmlUtilInternal",
            "nl.adaptivity.xmlutil.XmlUtilDeprecatedInternal",
        )
        freeCompilerArgs.addAll("-Xexpect-actual-classes", "-Xreturn-value-checker=full")
    }
    sourceSets {
        commonMain {
            kotlin.srcDir(prepareNativeSource.map { it.destinationDir.resolve("commonMain") })
            dependencies { implementation(libs.serialization.core) }
        }
        nativeMain {
            kotlin.srcDir(prepareNativeSource.map { it.destinationDir.resolve("nativeOrWasmMain") })
            kotlin.srcDir(prepareNativeSource.map { it.destinationDir.resolve("nativeMain") })
        }
    }
}

// Expose just the corrected common KLIB to the metadata compiler in Core.
val commonReaderElements =
    configurations.create("commonReaderElements") {
        isCanBeResolved = false
    }

kotlin.targets.named("metadata") {
    compilations.configureEach {
        if (name == "commonMain") {
            val producer = compileTaskProvider
            val classes = output.classesDirs
            commonReaderElements.outgoing.artifact(providers.provider { classes.singleFile }) {
                builtBy(producer)
            }
        }
    }
}

abstract class VerifyNativeReader : DefaultTask() {
    @get:Inject abstract val runner: ExecOperations
    @get:InputFile abstract val upstream: RegularFileProperty
    @get:InputFile abstract val corrected: RegularFileProperty
    @get:Input abstract val tool: Property<String>
    @get:Input abstract val libraryName: Property<String>
    @get:OutputFile abstract val report: RegularFileProperty

    private fun dump(archive: File, name: String): List<String> {
        val output = ByteArrayOutputStream()
        runner.exec {
            commandLine(tool.get(), "dump-abi", archive.absolutePath)
            standardOutput = output
        }
        val lines = output.toString(Charsets.UTF_8).lines()
        // The corrected KLIB deliberately has its own group and module identity.
        val identity = "// Library unique name: <$name>"
        check(lines.count { it == identity } == 1) { "Unexpected KLIB identity for $archive" }
        check(lines.any { "nl.adaptivity.xmlutil.core/KtXmlReader" in it }) {
            "Missing XML reader ABI in $archive"
        }
        return lines.filterNot { it == identity }
    }

    @TaskAction
    fun verify() {
        val original = dump(upstream.get().asFile, "io.github.pdvrieze.xmlutil:core")
        val actual = dump(corrected.get().asFile, libraryName.get())
        check(original == actual) { "Native XML reader ABI differs from upstream." }
        val bytes = actual.joinToString("\n").toByteArray()
        val hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
        report.get().asFile.writeText("abi.sha256=$hash\nabi.lines=${actual.size}\n")
    }
}

val verifyNativeReaders = tasks.register("verifyNativeReaders")

kotlin.targets.withType<KotlinNativeTarget>().configureEach {
    val targetName = name
    val suffix = targetName.replaceFirstChar(Char::uppercase)
    val originalKlib =
        configurations.create("original${suffix}Klib") {
            isCanBeConsumed = false
            isTransitive = false
            attributes {
                attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage::class.java, "kotlin-api"))
            }
        }
    val artifactName = "core-${targetName.lowercase()}"
    project.dependencies.add(
        originalKlib.name,
        "io.github.pdvrieze.xmlutil:$artifactName:${pin("upstream.version")}@klib",
    )
    val binary =
        tasks.register<Zip>("package${suffix}Reader") {
            dependsOn("compileKotlin$suffix")
            from(layout.buildDirectory.dir("classes/kotlin/$targetName/main/klib/${project.name}"))
            destinationDirectory.set(layout.buildDirectory.dir("libs"))
            archiveFileName.set("${project.name}-$targetName-${project.version}.klib")
            isPreserveFileTimestamps = false
            isReproducibleFileOrder = true
            duplicatesStrategy = DuplicatesStrategy.FAIL
        }
    val verify =
        tasks.register<VerifyNativeReader>("verify${suffix}Reader") {
            upstream.set(layout.file(originalKlib.elements.map { it.single().asFile }))
            corrected.set(binary.flatMap { it.archiveFile })
            libraryName.set("${project.group}:${project.name}")
            tool.set(providers.gradleProperty("kxsKlibTool").orElse("klib"))
            report.set(layout.buildDirectory.file("reports/$targetName-abi.properties"))
        }
    verifyNativeReaders.configure { dependsOn(verify) }
}

tasks.named("check") { dependsOn(verifyNativeReaders) }
