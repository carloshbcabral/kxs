import com.android.build.api.artifact.SingleArtifact
import groovy.json.JsonOutput
import java.security.MessageDigest
import java.util.HexFormat
import java.util.zip.ZipFile
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.library)
    `maven-publish`
}

group = "io.github.carloshbcabral.kotlinxmlsigner"

version = "0.1.0-dev.31"

@CacheableTask
abstract class StageArtifactLicense : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val license: RegularFileProperty

    @get:OutputDirectory abstract val outputDirectory: DirectoryProperty

    @TaskAction
    fun stage() {
        val source = license.get().asFile
        check(source.isFile && source.length() > 0) {
            "Project artifact license is missing or empty."
        }
        val target = outputDirectory.get().file("META-INF/LICENSE.kotlinxmlsigner").asFile
        target.parentFile.mkdirs()
        source.copyTo(target, overwrite = true)
    }
}

val stageArtifactLicense =
    tasks.register<StageArtifactLicense>("stageArtifactLicense") {
        license.set(rootProject.layout.projectDirectory.file("LICENSE"))
        outputDirectory.set(layout.buildDirectory.dir("generated/artifact-license"))
    }

val foundationPath = "src/xmlFoundation/kotlin"
val productionPaths = listOf("src/main/kotlin", foundationPath)

android {
    sourceSets.named("main") { kotlin.directories += foundationPath }

    namespace = "io.github.carloshbcabral.kotlinxmlsigner"
    compileSdk = 37

    defaultConfig {
        minSdk = 30
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        abortOnError = true
        warningsAsErrors = true
        checkDependencies = true
        checkReleaseBuilds = true
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

androidComponents.onVariants { variant ->
    variant.sources.resources?.addGeneratedSourceDirectory(stageArtifactLicense) {
        it.outputDirectory
    }
}

tasks
    .withType<Zip>()
    .matching { it.name == "sourceReleaseJar" }
    .configureEach {
        from(rootProject.file("LICENSE")) {
            into("META-INF")
            rename { "LICENSE.kotlinxmlsigner" }
        }
    }

kotlin {
    explicitApi()
    jvmToolchain(27)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
        freeCompilerArgs.add("-Xjsr305=strict")
    }
}

dependencies {
    implementation(project(":xmlutil-core-jvm"))
    implementation(libs.awesn1.core)
    api(libs.coroutines.core)
}

dependencyLocking {
    lockAllConfigurations()
}

val coreVerificationPrefix = rootProject.extra["coreVerificationPrefix"] as String
val verificationRepository =
    rootProject.layout.buildDirectory.dir("${coreVerificationPrefix}verification-repository")

publishing {
    repositories {
        maven {
            name = "Verification"
            url = uri(verificationRepository)
        }
    }
    publications {
        register<MavenPublication>("release") {
            groupId = project.group.toString()
            artifactId = "kotlinxmlsigner-core"
            version = project.version.toString()
            pom {
                name.set("kxs")
                description.set(
                    "Unreleased Android XML signature integrity and canonicalization development artifact.",
                )
                licenses {
                    license {
                        name.set("Apache License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                        distribution.set("repo")
                    }
                }
            }
        }
    }
}

afterEvaluate {
    publishing.publications.named<MavenPublication>("release") {
        from(components["release"])
    }
}

abstract class ExportVerificationArtifacts : DefaultTask() {
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val aar: RegularFileProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val publications: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val runtimeArtifacts: ConfigurableFileCollection

    @get:Input abstract val runtimeCoordinates: ListProperty<String>
    @get:Input abstract val coordinate: Property<String>
    @get:Input abstract val parserCoordinate: Property<String>

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sourceFiles: ConfigurableFileCollection

    @get:Internal abstract val sourceRoots: ListProperty<Directory>
    @get:Internal abstract val repository: DirectoryProperty
    @get:OutputDirectory abstract val hostArtifacts: DirectoryProperty
    @get:OutputFile abstract val manifest: RegularFileProperty

    private fun sha(file: File): String =
        file.inputStream().use {
            HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(it.readAllBytes()))
        }

    private fun record(file: File): Map<String, Any> {
        check(file.isFile && file.length() > 0) { "Verification artifact is absent or empty." }
        return mapOf("path" to file.absolutePath, "bytes" to file.length(), "sha256" to sha(file))
    }

    private fun embeddedClasses(archive: File, output: File) {
        ZipFile(archive).use { zip ->
            val entries = zip.entries().asSequence().filter { it.name == "classes.jar" }.toList()
            check(entries.size == 1) { "Android archive must contain exactly one classes.jar." }
            output.parentFile.mkdirs()
            zip.getInputStream(entries.single()).use { input ->
                output.outputStream().use { input.copyTo(it) }
            }
        }
    }

    @TaskAction
    fun export() {
        val product = aar.get().asFile
        val publicationFiles = publications.files.sortedBy { it.name }
        check(publicationFiles.size == 8) { "Expected four explicit artifacts per publication." }
        val productFiles = publicationFiles.filter { it.name.startsWith("kotlinxmlsigner-core-") }
        val parserFiles = publicationFiles - productFiles.toSet()
        check(productFiles.size == 4 && parserFiles.size == 4)
        val publishedAar = productFiles.single { it.extension == "aar" }
        check(sha(product) == sha(publishedAar)) {
            "Published AAR differs from the packaged artifact."
        }
        val root = hostArtifacts.get().asFile
        val classes = root.resolve("core/classes.jar")
        embeddedClasses(publishedAar, classes)
        val runtime = runtimeArtifacts.files.sortedBy { it.name }
        val coordinates = runtimeCoordinates.get()
        check(runtime.size == 7 && coordinates.size == runtime.size)
        val libraries =
            runtime.zip(coordinates).map { (input, identity) ->
                val output = root.resolve("runtime/${identity.replace(':', '-')}.jar")
                val original = record(input)
                if (input.extension == "aar") embeddedClasses(input, output)
                else {
                    check(input.extension == "jar") { "Unexpected runtime artifact format." }
                    // Parallel consumers can hold an identical runtime JAR open on Windows.
                    if (!output.isFile || sha(output) != original.getValue("sha256")) {
                        output.parentFile.mkdirs()
                        input.copyTo(output, overwrite = true)
                    }
                }
                val implementation = record(output)
                if (input.extension == "jar") {
                    check(implementation.getValue("sha256") == original.getValue("sha256")) {
                        "Exported runtime JAR differs from its input."
                    }
                }
                mapOf(
                    "coordinate" to identity,
                    "original" to original,
                    "implementation" to implementation,
                )
            }
        check(
            root.resolve("runtime").listFiles()?.toSet() ==
                libraries
                    .map {
                        File((it.getValue("implementation") as Map<*, *>)["path"] as String)
                    }
                    .toSet(),
        ) {
            "Unexpected old or unbound runtime implementation file."
        }
        val roots = sourceRoots.get().map { it.asFile }
        val sources = sortedMapOf<String, File>()
        for (source in sourceFiles.files) {
            val owner = roots.single { source.startsWith(it) }
            val path = source.relativeTo(owner).invariantSeparatorsPath
            check(sources.put(path, source) == null) { "Duplicate production source: $path" }
        }
        for (directory in roots) {
            check(sources.values.any { it.startsWith(directory) }) {
                "Empty production source root: $directory"
            }
        }
        val sourceHashes = sources.mapValues { (_, file) -> sha(file) }
        val sourcesJar = productFiles.single { it.name.endsWith("-sources.jar") }
        ZipFile(sourcesJar).use { archive ->
            val entries = archive.entries().asSequence().filter { it.name.endsWith(".kt") }.toList()
            check(entries.size == sources.size && entries.map { it.name }.toSet() == sources.keys) {
                "Published Kotlin source inventory differs from production."
            }
            for (entry in entries) {
                val hash =
                    archive.getInputStream(entry).use {
                        HexFormat.of()
                            .formatHex(
                                MessageDigest.getInstance("SHA-256").digest(it.readAllBytes()),
                            )
                    }
                check(hash == sourceHashes.getValue(entry.name)) {
                    "Published source differs from production: ${entry.name}"
                }
            }
        }
        val sourceRecords = sourceHashes.map { (path, hash) ->
            mapOf("path" to path, "sha256" to hash)
        }
        val published =
            productFiles.map { record(it) + ("coordinate" to coordinate.get()) } +
                parserFiles.map { record(it) + ("coordinate" to parserCoordinate.get()) }
        val artifacts =
            mapOf(
                "aar" to record(publishedAar),
                "classesJar" to record(classes),
                "module" to record(productFiles.single { it.extension == "module" }),
                "pom" to record(productFiles.single { it.extension == "pom" }),
                "sourcesJar" to record(sourcesJar),
            )
        val result =
            mapOf(
                "schema" to "kxs-android-consumer-artifacts-v1",
                "coordinate" to coordinate.get(),
                "repository" to repository.get().asFile.absolutePath,
                "repositoryArtifacts" to published,
                "artifacts" to artifacts,
                "runtimeLibraries" to libraries,
                "sourceIdentity" to sourceRecords,
                "qualification" to "NOT_ASSESSED_BY_ARTIFACT_EXPORT",
            )
        manifest.get().asFile.apply {
            parentFile.mkdirs()
            writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)) + "\n")
        }
    }
}

val coreCoordinate = "${project.group}:kotlinxmlsigner-core:${project.version}"
val parserProject = project(":xmlutil-core-jvm")
val maintainedParserCoordinate = "${project.group}:xmlutil-core-jvm:1.0.2.1-kxs.1"
val validateVerificationPublicationMetadata =
    tasks.register<Exec>("validateVerificationPublicationMetadata") {
        group = "verification"
        description =
            "Checks the maintained parser's exact Gradle capabilities and Maven dependency mapping."
        dependsOn(":xmlutil-core-jvm:publishCorrectedPublicationToVerificationRepository")
        val artifactDirectory = verificationRepository.map {
            it.dir("io/github/carloshbcabral/kotlinxmlsigner/xmlutil-core-jvm/1.0.2.1-kxs.1")
        }
        val module = artifactDirectory.map { it.file("xmlutil-core-jvm-1.0.2.1-kxs.1.module") }
        val pom = artifactDirectory.map { it.file("xmlutil-core-jvm-1.0.2.1-kxs.1.pom") }
        inputs.files(module, pom)
        inputs.files(artifactDirectory.map { it.file("xmlutil-core-jvm-1.0.2.1-kxs.1.jar") })
        inputs.files(
            artifactDirectory.map { it.file("xmlutil-core-jvm-1.0.2.1-kxs.1-sources.jar") },
        )
        inputs.file(rootProject.file("tooling/detekt-source/Warning-Policy.ps1"))
        inputs.files(rootProject.fileTree("tooling/artifacts") { exclude("build/**") })
        doFirst {
            commandLine(
                "pwsh",
                "-NoLogo",
                "-NoProfile",
                "-File",
                rootProject.file("tooling/artifacts/Validate-Publication.ps1"),
                "-ModulePath",
                module.get().asFile,
                "-PomPath",
                pom.get().asFile,
            )
        }
    }

val exportVerificationArtifacts =
    tasks.register<ExportVerificationArtifacts>("exportVerificationArtifacts") {
        dependsOn(validateVerificationPublicationMetadata)
        group = "verification"
        description =
            "Exports exact normal Android publications and real implementation JARs for development consumers."
        dependsOn(
            "publishReleasePublicationToVerificationRepository",
            ":xmlutil-core-jvm:publishCorrectedPublicationToVerificationRepository",
        )
        coordinate.set(coreCoordinate)
        parserCoordinate.set(maintainedParserCoordinate)
        repository.set(verificationRepository)
        sourceRoots.set(productionPaths.map { layout.projectDirectory.dir(it) })
        sourceFiles.from(
            fileTree("src") {
                productionPaths.forEach { include(it.removePrefix("src/") + "/**/*.kt") }
            },
        )
        for ((artifact, artifactVersion) in
            listOf(
                "kotlinxmlsigner-core" to project.version.toString(),
                "xmlutil-core-jvm" to "1.0.2.1-kxs.1",
            )) {
            val extension = if (artifact == "kotlinxmlsigner-core") "aar" else "jar"
            val relative =
                "io/github/carloshbcabral/kotlinxmlsigner/$artifact/$artifactVersion/$artifact-$artifactVersion"
            for (suffix in listOf(".$extension", ".module", ".pom", "-sources.jar")) {
                publications.from(verificationRepository.map { it.file(relative + suffix) })
            }
        }
        hostArtifacts.set(
            rootProject.layout.buildDirectory.dir(
                "${coreVerificationPrefix}verification-artifacts",
            ),
        )
        manifest.set(
            rootProject.layout.buildDirectory.file(
                "${coreVerificationPrefix}reports/verification/android-consumer-artifacts.json",
            ),
        )
    }

androidComponents.onVariants(androidComponents.selector().withBuildType("release")) { variant ->
    val external =
        variant.runtimeConfiguration.incoming
            .artifactView {
                componentFilter { it is ModuleComponentIdentifier }
            }
            .artifacts
    exportVerificationArtifacts.configure {
        aar.set(variant.artifacts.get(SingleArtifact.AAR))
        runtimeArtifacts.from(external.artifactFiles)
        runtimeArtifacts.from(
            parserProject.layout.buildDirectory.file("libs/xmlutil-core-jvm-1.0.2.1-kxs.1.jar"),
        )
        runtimeCoordinates.set(
            provider {
                val rows =
                    external.artifacts.map {
                        val component = it.id.componentIdentifier as ModuleComponentIdentifier
                        it.file.name to
                            "${component.group}:${component.module}:${component.version}"
                    } +
                        ("xmlutil-core-jvm-1.0.2.1-kxs.1.jar" to
                            "${project.group}:xmlutil-core-jvm:1.0.2.1-kxs.1")
                rows.sortedBy { it.first }.map { it.second }
            },
        )
    }
}
