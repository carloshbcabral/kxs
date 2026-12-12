import groovy.json.JsonOutput
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.LocalDateTime
import java.util.HexFormat
import java.util.Properties
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import org.jetbrains.kotlin.gradle.dsl.JvmDefaultMode
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinVersion

plugins {
    id("com.android.lint")
    alias(libs.plugins.kotlin.jvm)
    `java-library`
    `maven-publish`
}

val provenance =
    Properties().apply {
        file("provenance.properties").reader(Charsets.UTF_8).use { load(it) }
    }

fun provenanceValue(name: String): String =
    provenance.getProperty(name) ?: error("Missing provenance property: $name")

group = provenanceValue("modified.group")

version = provenanceValue("modified.version")

status = "integration"

lint {
    abortOnError = true
    warningsAsErrors = true
    checkDependencies = true
}

object XmlutilBuildSupport {
    const val CLASS_PREFIX: String = "nl/adaptivity/xmlutil/core/KtXmlReader"
    val closurePattern: Regex = Regex("^${Regex.escape(CLASS_PREFIX)}(?:\\$[^/]+)?\\.class$")

    fun sha256(bytes: ByteArray): String =
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

    fun sha256(file: File): String = sha256(file.readBytes())

    fun checkedEntries(file: File): Map<String, ByteArray> =
        ZipFile(file).use { zip ->
            val entries = linkedMapOf<String, ByteArray>()
            for (entry in zip.entries()) {
                check(!entries.containsKey(entry.name)) { "Duplicate ZIP entry: ${entry.name}" }
                entries[entry.name] = zip.getInputStream(entry).use { it.readBytes() }
            }
            entries
        }

    fun writeArchive(file: File, entries: Map<String, ByteArray>) {
        file.parentFile.mkdirs()
        ZipOutputStream(file.outputStream(), StandardCharsets.UTF_8).use { output ->
            output.setLevel(9)
            for ((name, bytes) in entries.toSortedMap()) {
                val entry = ZipEntry(name)
                entry.setTimeLocal(LocalDateTime.of(1980, 1, 1, 0, 0))
                output.putNextEntry(entry)
                output.write(bytes)
                output.closeEntry()
            }
        }
    }
}

@CacheableTask
abstract class PrepareXmlutilSource : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val upstreamSources: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val patch: RegularFileProperty
    @get:Input abstract val archiveHash: Property<String>
    @get:Input abstract val sourceHash: Property<String>
    @get:Input abstract val patchHash: Property<String>
    @get:Input abstract val patchedHash: Property<String>
    @get:Input abstract val sourceEntry: Property<String>
    @get:OutputDirectory abstract val sourceDirectory: DirectoryProperty
    @get:OutputDirectory abstract val originalDirectory: DirectoryProperty
    @get:OutputFile abstract val applicationReport: RegularFileProperty

    @TaskAction
    fun prepare() {
        check(XmlutilBuildSupport.sha256(upstreamSources.get().asFile) == archiveHash.get()) {
            "Upstream source archive checksum mismatch."
        }
        check(XmlutilBuildSupport.sha256(patch.get().asFile) == patchHash.get()) {
            "Reviewed patch checksum mismatch."
        }
        val source =
            XmlutilBuildSupport.checkedEntries(upstreamSources.get().asFile)[sourceEntry.get()]
                ?: error("Upstream source entry missing.")
        check(XmlutilBuildSupport.sha256(source) == sourceHash.get()) {
            "Upstream source bytes differ."
        }
        val original = source.toString(Charsets.UTF_8).replace("\r\n", "\n").split('\n')
        val lines = patch.get().asFile.readLines()
        check(lines.size > 2 && lines[0].startsWith("--- a/") && lines[1].startsWith("+++ b/")) {
            "Unexpected unified patch header."
        }
        val result = mutableListOf<String>()
        val addedLines = mutableListOf<Int>()
        val originalLineMap = linkedMapOf<Int, Int>()
        val header = Regex("@@ -(\\d+)(?:,(\\d+))? \\+(\\d+)(?:,(\\d+))? @@.*")
        var sourceIndex = 0
        var patchIndex = 2
        var hunks = 0
        while (patchIndex < lines.size) {
            val match = header.matchEntire(lines[patchIndex]) ?: error("Malformed patch hunk.")
            val oldStart = match.groupValues[1].toInt() - 1
            val newStart = match.groupValues[3].toInt() - 1
            val oldCount = match.groupValues[2].ifEmpty { "1" }.toInt()
            val newCount = match.groupValues[4].ifEmpty { "1" }.toInt()
            check(oldStart >= sourceIndex && oldStart <= original.size) {
                "Overlapping patch hunk."
            }
            while (sourceIndex < oldStart) {
                originalLineMap[sourceIndex + 1] = result.size + 1
                result.add(original[sourceIndex++])
            }
            check(newStart == result.size) {
                "Patch new-line position differs from the applied hunk."
            }
            patchIndex++
            var oldSeen = 0
            var newSeen = 0
            while (patchIndex < lines.size && !lines[patchIndex].startsWith("@@ ")) {
                val line = lines[patchIndex++]
                check(line.isNotEmpty()) { "Unprefixed patch line." }
                when (line[0]) {
                    ' ',
                    '-' -> {
                        check(
                            sourceIndex < original.size && original[sourceIndex] == line.drop(1),
                        ) {
                            "Patch context mismatch at original line ${sourceIndex + 1}."
                        }
                        if (line[0] == ' ') {
                            originalLineMap[sourceIndex + 1] = result.size + 1
                            result.add(line.drop(1))
                            newSeen++
                        }
                        sourceIndex++
                        oldSeen++
                    }
                    '+' -> {
                        addedLines.add(result.size + 1)
                        result.add(line.drop(1))
                        newSeen++
                    }
                    else -> error("Unsupported patch operation.")
                }
            }
            check(oldSeen == oldCount && newSeen == newCount) { "Patch hunk counts differ." }
            hunks++
        }
        while (sourceIndex < original.size) {
            originalLineMap[sourceIndex + 1] = result.size + 1
            result.add(original[sourceIndex++])
        }
        check(hunks > 0 && addedLines.isNotEmpty()) { "Patch is empty." }
        val patched = result.joinToString("\n").toByteArray(Charsets.UTF_8)
        check(XmlutilBuildSupport.sha256(patched) == patchedHash.get()) {
            "Patched source checksum differs."
        }
        val relative = "nl/adaptivity/xmlutil/core/KtXmlReader.kt"
        sourceDirectory.file(relative).get().asFile.apply {
            parentFile.mkdirs()
            writeBytes(patched)
        }
        originalDirectory.file(relative).get().asFile.apply {
            parentFile.mkdirs()
            writeBytes(source)
        }
        applicationReport.get().asFile.apply {
            parentFile.mkdirs()
            writeText(
                JsonOutput.prettyPrint(
                    JsonOutput.toJson(
                        mapOf(
                            "completed" to true,
                            "hunks" to hunks,
                            "addedLines" to addedLines,
                            "originalToPatchedLines" to originalLineMap,
                            "patchedSha256" to patchedHash.get(),
                        ),
                    ),
                ),
            )
        }
    }
}

@CacheableTask
abstract class RepackXmlutil : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val upstreamArchive: RegularFileProperty
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val modifiedSource: RegularFileProperty
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val license: RegularFileProperty
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val provenanceFile: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val patch: RegularFileProperty
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val compiledClasses: DirectoryProperty
    @get:Input abstract val archiveHash: Property<String>
    @get:Input abstract val sourceEntry: Property<String>
    @get:Input abstract val sourcesArchive: Property<Boolean>
    @get:OutputFile abstract val archiveFile: RegularFileProperty
    @get:OutputFile abstract val verificationReport: RegularFileProperty

    @TaskAction
    fun assemble() {
        check(XmlutilBuildSupport.sha256(upstreamArchive.get().asFile) == archiveHash.get()) {
            "Upstream archive checksum mismatch."
        }
        val originals = XmlutilBuildSupport.checkedEntries(upstreamArchive.get().asFile)
        val replacements = linkedMapOf<String, ByteArray>()
        if (sourcesArchive.get()) {
            check(originals.containsKey(sourceEntry.get())) { "Original source entry missing." }
            replacements[sourceEntry.get()] = modifiedSource.get().asFile.readBytes()
        } else {
            for (file in
                compiledClasses.get().asFile.walkTopDown().filter {
                    it.isFile && it.extension == "class"
                }) {
                val name = file.relativeTo(compiledClasses.get().asFile).invariantSeparatorsPath
                check(XmlutilBuildSupport.closurePattern.matches(name)) {
                    "Unexpected compiled replacement class: $name"
                }
                val bytes = file.readBytes()
                check(bytes.size >= 8 && bytes[6].toInt() == 0 && bytes[7].toInt() == 52) {
                    "Replacement bytecode does not match upstream class major version 52."
                }
                replacements[name] = bytes
            }
            val expected =
                originals.keys.filter { XmlutilBuildSupport.closurePattern.matches(it) }.toSet()
            check(expected.size == 8 && replacements.keys == expected) {
                "Replacement closure differs from eight original classes."
            }
        }
        val result = originals.toMutableMap().apply { putAll(replacements) }
        val additions =
            mapOf(
                "META-INF/LICENSE.xmlutil" to license.get().asFile.readBytes(),
                "META-INF/kotlinxmlsigner-xmlutil-provenance.properties" to
                    provenanceFile.get().asFile.readBytes(),
                "META-INF/kotlinxmlsigner-xmlutil.patch" to patch.get().asFile.readBytes(),
            )
        check(
            additions.values.all { it.isNotEmpty() } &&
                additions.keys.none { result.containsKey(it) },
        ) {
            "Redistribution provenance is empty or collides with upstream entries."
        }
        result.putAll(additions)
        XmlutilBuildSupport.writeArchive(archiveFile.get().asFile, result)
        val actual = XmlutilBuildSupport.checkedEntries(archiveFile.get().asFile)
        val preserved = originals.filterKeys { !replacements.containsKey(it) }
        check(preserved.all { (name, bytes) -> actual[name]?.contentEquals(bytes) == true }) {
            "An unchanged upstream entry was modified."
        }
        check(actual.keys == result.keys) { "Unexpected output archive entries." }
        verificationReport.get().asFile.apply {
            parentFile.mkdirs()
            writeText(
                JsonOutput.prettyPrint(
                    JsonOutput.toJson(
                        mapOf(
                            "completed" to true,
                            "sha256" to XmlutilBuildSupport.sha256(archiveFile.get().asFile),
                            "replaced" to replacements.keys.sorted(),
                            "preservedEntries" to preserved.size,
                            "added" to additions.keys.sorted(),
                            "preservedEntryHashesMatch" to true,
                        ),
                    ),
                ),
            )
        }
    }
}

@CacheableTask
abstract class VerifyXmlutilAbi : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val upstreamJar: RegularFileProperty
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val modifiedJar: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val javap: RegularFileProperty
    @get:OutputFile abstract val report: RegularFileProperty

    private fun signatures(archive: File, className: String): List<String> {
        val process =
            ProcessBuilder(
                    javap.get().asFile.absolutePath,
                    "-classpath",
                    archive.absolutePath,
                    "-public",
                    className,
                )
                .redirectErrorStream(true)
                .start()
        val text = process.inputStream.bufferedReader().use { it.readText() }
        check(process.waitFor() == 0) { "Class signature inspection failed: $text" }
        return text
            .lineSequence()
            .filter { it.isNotBlank() && !it.startsWith("Compiled from") }
            .toList()
    }

    @TaskAction
    fun verify() {
        val entries = XmlutilBuildSupport.checkedEntries(upstreamJar.get().asFile)
        val closure =
            entries.keys.filter { XmlutilBuildSupport.closurePattern.matches(it) }.sorted()
        check(closure.size == 8) { "Upstream class closure is empty or unexpected." }
        val results = closure.map { name ->
            val className = name.removeSuffix(".class").replace('/', '.')
            val before = signatures(upstreamJar.get().asFile, className)
            val after = signatures(modifiedJar.get().asFile, className)
            check(before == after) { "Public ABI differs for replacement class: $className" }
            mapOf("class" to className, "publicSignaturesIdentical" to true, "signatures" to before)
        }
        report.get().asFile.apply {
            parentFile.mkdirs()
            writeText(
                JsonOutput.prettyPrint(
                    JsonOutput.toJson(
                        mapOf(
                            "completed" to true,
                            "classes" to results,
                            "classCount" to closure.size,
                        ),
                    ),
                ),
            )
        }
    }
}

val upstreamBinaryFiles =
    configurations.create("upstreamBinary") {
        isCanBeConsumed = false
        isTransitive = false
    }
val upstreamSourceFiles =
    configurations.create("upstreamSources") {
        isCanBeConsumed = false
        isTransitive = false
    }

dependencies {
    add(upstreamBinaryFiles.name, "io.github.pdvrieze.xmlutil:core-jvm:1.0.2.1@jar")
    add(upstreamSourceFiles.name, "io.github.pdvrieze.xmlutil:core-jvm:1.0.2.1:sources@jar")
    compileOnly(files(upstreamBinaryFiles))
    api(libs.kotlin.stdlib)
    runtimeOnly(libs.serialization.core)
}

dependencyLocking { lockAllConfigurations() }

val preparePatchedSource =
    tasks.register<PrepareXmlutilSource>("preparePatchedSource") {
        upstreamSources.set(layout.file(provider { upstreamSourceFiles.singleFile }))
        patch.set(layout.projectDirectory.file("patches/KtXmlReader.patch"))
        archiveHash.set(provenanceValue("upstream.sources.sha256"))
        sourceHash.set(provenanceValue("upstream.source.sha256"))
        patchHash.set(provenanceValue("modified.patch.sha256"))
        patchedHash.set(provenanceValue("modified.source.sha256"))
        sourceEntry.set(provenanceValue("upstream.source.entry"))
        sourceDirectory.set(layout.buildDirectory.dir("generated/patched-source"))
        originalDirectory.set(layout.buildDirectory.dir("upstream-source"))
        applicationReport.set(layout.buildDirectory.file("reports/patch-application.json"))
    }

kotlin {
    jvmToolchain(27)
    sourceSets.main { kotlin.srcDir(preparePatchedSource.flatMap { it.sourceDirectory }) }
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_1_8)
        jvmDefault.set(JvmDefaultMode.NO_COMPATIBILITY)
        languageVersion.set(KotlinVersion.KOTLIN_2_4)
        apiVersion.set(KotlinVersion.KOTLIN_2_3)
        // The patched archive retains its recorded 2.4 language and 2.3 API levels.
        // Progressive mode only applies if the compiler also targets its latest language level.
        progressiveMode.set(libs.versions.kotlin.get().startsWith("2.4."))
        allWarningsAsErrors.set(true)
        moduleName.set(provenanceValue("upstream.module"))
        optIn.addAll(
            "nl.adaptivity.xmlutil.ExperimentalXmlUtilApi",
            "nl.adaptivity.xmlutil.XmlUtilInternal",
            "nl.adaptivity.xmlutil.XmlUtilDeprecatedInternal",
        )
        freeCompilerArgs.add("-Xreturn-value-checker=full")
        freeCompilerArgs.add(
            upstreamBinaryFiles.elements.map {
                "-Xfriend-paths=" + it.single().asFile.absolutePath
            },
        )
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_1_8
    targetCompatibility = JavaVersion.VERSION_1_8
    withSourcesJar()
}

tasks.jar { enabled = false }

tasks.named("sourcesJar") { enabled = false }

fun registerRepack(taskName: String, isSources: Boolean) =
    tasks.register<RepackXmlutil>(taskName) {
        dependsOn(tasks.compileKotlin)
        upstreamArchive.set(
            layout.file(
                provider {
                    if (isSources) upstreamSourceFiles.singleFile
                    else upstreamBinaryFiles.singleFile
                },
            ),
        )
        archiveHash.set(
            provenanceValue(if (isSources) "upstream.sources.sha256" else "upstream.jar.sha256"),
        )
        modifiedSource.set(
            preparePatchedSource.flatMap {
                it.sourceDirectory.file("nl/adaptivity/xmlutil/core/KtXmlReader.kt")
            },
        )
        compiledClasses.set(layout.buildDirectory.dir("classes/kotlin/main"))
        sourceEntry.set(provenanceValue("upstream.source.entry"))
        sourcesArchive.set(isSources)
        license.set(layout.projectDirectory.file("LICENSE"))
        provenanceFile.set(layout.projectDirectory.file("provenance.properties"))
        patch.set(layout.projectDirectory.file("patches/KtXmlReader.patch"))
        archiveFile.set(
            layout.buildDirectory.file(
                "libs/${provenanceValue("modified.artifact")}-${project.version}${if (isSources) "-sources" else ""}.jar",
            ),
        )
        verificationReport.set(layout.buildDirectory.file("reports/$taskName.json"))
    }

val correctedJar = registerRepack("correctedJar", false)
val correctedSourcesJar = registerRepack("correctedSourcesJar", true)

val verifyClosureAbi =
    tasks.register<VerifyXmlutilAbi>("verifyClosureAbi") {
        dependsOn(correctedJar)
        upstreamJar.set(layout.file(provider { upstreamBinaryFiles.singleFile }))
        modifiedJar.set(correctedJar.flatMap { it.archiveFile })
        val launcher = javaToolchains.launcherFor {
            languageVersion.set(JavaLanguageVersion.of(27))
        }
        javap.set(
            launcher.map {
                it.metadata.installationPath.file(
                    "bin/" +
                        if (System.getProperty("os.name").startsWith("Windows")) "javap.exe"
                        else "javap",
                )
            },
        )
        report.set(layout.buildDirectory.file("reports/closure-abi.json"))
    }

tasks.check {
    dependsOn(verifyClosureAbi)
    // The Android qualification build owns the separate maintained-line coverage gate.
    if (!providers.gradleProperty("kxsKmp").isPresent) {
        dependsOn(":verification:intellijVendorCoverageVerify")
    }
}

// Standalone lint's test classpath consumes the complete reconstructed archive.
tasks
    .matching { it.name in setOf("generateJvmTestLintModel", "lintAnalyzeJvmTest") }
    .configureEach { dependsOn(correctedJar) }

tasks.matching { it.name.startsWith("publish") }.configureEach { dependsOn(verifyClosureAbi) }

for (configurationName in listOf("apiElements", "runtimeElements", "sourcesElements")) {
    configurations.named(configurationName) {
        outgoing.artifacts.clear()
        outgoing.variants.clear()
        val producer =
            if (configurationName == "sourcesElements") correctedSourcesJar else correctedJar
        outgoing.artifact(producer.flatMap { it.archiveFile }) { builtBy(producer) }
        if (configurationName != "sourcesElements") {
            outgoing.capability(
                "${project.group}:${provenanceValue("modified.artifact")}:${project.version}",
            )
            outgoing.capability("io.github.pdvrieze.xmlutil:core-jvm:1.0.2.1")
            outgoing.capability("io.github.pdvrieze.xmlutil:core:1.0.2.1")
        }
    }
}

tasks.assemble { dependsOn(correctedJar, correctedSourcesJar) }

val coreVerificationPrefix = rootProject.extra["coreVerificationPrefix"] as String

publishing {
    repositories {
        maven {
            name = "Verification"
            url =
                uri(
                    rootProject.layout.buildDirectory.dir(
                        "${coreVerificationPrefix}verification-repository",
                    ),
                )
        }
    }
    publications {
        register<MavenPublication>("corrected") {
            from(components["java"])
            artifactId = provenanceValue("modified.artifact")
            // POM cannot encode conflict capabilities. The local publication metadata gate
            // checks both exact capability sets and all POM/module dependency mappings.
            suppressPomMetadataWarningsFor("apiElements")
            suppressPomMetadataWarningsFor("runtimeElements")
            pom {
                name.set("xmlutil core - KotlinXmlSigner maintained correction")
                description.set(
                    "Unreleased, distinctly identified derivative of xmlutil core 1.0.2.1 with bounded Unicode name corrections. Not an official xmlutil release.",
                )
                licenses {
                    license {
                        name.set("Apache License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                        distribution.set("repo")
                    }
                }
                properties.put("upstream.commit", provenanceValue("upstream.commit"))
                properties.put("upstream.coordinate", "io.github.pdvrieze.xmlutil:core-jvm:1.0.2.1")
            }
        }
    }
}
