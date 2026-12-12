import java.lang.classfile.ClassFile
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.multiplatform)
}

group = "io.github.carloshbcabral.kotlinxmlsigner"

version = "0.1.0-dev.31"

// Android's KMP compiler takes whole source roots and can ignore SourceDirectorySet filters.
// Stage only the already portable production files, with a single owner for each source.
val stagePortableSources =
    tasks.register<Sync>("stagePortableSources") {
        from("src/main/kotlin") {
            include(
                "kotlinxmlsigner/CanonicalXmlVersion.kt",
                "kotlinxmlsigner/XmlCanonicalizer.kt",
                "kotlinxmlsigner/XmlEnvelopedSignatureOptions.kt",
                "kotlinxmlsigner/XmlExternalSigner.kt",
                "kotlinxmlsigner/XmlSignatureManifestPolicy.kt",
                "kotlinxmlsigner/XmlSignatureRsaPolicy.kt",
                "kotlinxmlsigner/XmlXadesProfile.kt",
                "kotlinxmlsigner/internal/c14n/**/*.kt",
                "kotlinxmlsigner/internal/collections/**/*.kt",
                "kotlinxmlsigner/internal/reference/**/*.kt",
                "kotlinxmlsigner/internal/signature/BooleanXPathParameters.kt",
                "kotlinxmlsigner/internal/signature/SignatureCanonicalWork.kt",
                "kotlinxmlsigner/internal/signature/SignatureCanonicalizationParser.kt",
                "kotlinxmlsigner/internal/signature/SignatureEngineResult.kt",
                "kotlinxmlsigner/internal/signature/SignatureManifestVerification.kt",
                "kotlinxmlsigner/internal/signature/SignatureProjectionRequest.kt",
                "kotlinxmlsigner/internal/signature/SignatureReferenceCheck.kt",
                "kotlinxmlsigner/internal/signature/SignatureReferenceParser.kt",
                "kotlinxmlsigner/internal/signature/SignatureReferenceValidator.kt",
                "kotlinxmlsigner/internal/signature/SignatureShape.kt",
                "kotlinxmlsigner/internal/signature/SignatureShapeParser.kt",
                "kotlinxmlsigner/internal/signature/SignatureTransformParser.kt",
                "kotlinxmlsigner/internal/signature/SignatureTree.kt",
                "kotlinxmlsigner/internal/signature/SignatureValueVerification.kt",
                "kotlinxmlsigner/internal/signature/SignatureVerificationEngine.kt",
                "kotlinxmlsigner/internal/signature/XPathFilter2Parameters.kt",
                "kotlinxmlsigner/internal/time/**/*.kt",
                "kotlinxmlsigner/internal/transform/**/*.kt",
                "kotlinxmlsigner/internal/xades/ProfileReferences.kt",
                "kotlinxmlsigner/internal/xades/ProfileSemanticBinding.kt",
                "kotlinxmlsigner/internal/xades/ProfileSemanticTree.kt",
                "kotlinxmlsigner/internal/xades/ClassicEpesPolicy.kt",
                "kotlinxmlsigner/internal/xades/IssuerNameRules.kt",
                "kotlinxmlsigner/internal/xades/ProfileIssuerName.kt",
                "kotlinxmlsigner/internal/xades/ProfileIssuerSerialV2.kt",
                "kotlinxmlsigner/internal/xades/ProfileSemanticCertificate.kt",
                "kotlinxmlsigner/internal/xades/ProfileSemanticDescription.kt",
                "kotlinxmlsigner/internal/xades/ProfileSemanticProperties.kt",
                "kotlinxmlsigner/internal/xades/XadesProfileInspection.kt",
                "kotlinxmlsigner/internal/xades/XadesSigningTime.kt",
                "kotlinxmlsigner/internal/xades/policy/PolicyUriRules.kt",
                "kotlinxmlsigner/internal/mime/BoundedMimeLexical.kt",
                "kotlinxmlsigner/internal/signature/CreationOperations.kt",
                "kotlinxmlsigner/internal/signature/VerificationOperations.kt",
                "kotlinxmlsigner/internal/signature/SignatureEcdsaFormat.kt",
                "kotlinxmlsigner/internal/signature/SignatureOperationLimits.kt",
                "kotlinxmlsigner/internal/signature/CauseHistory.kt",
                "kotlinxmlsigner/internal/signature/Ecdsa*.kt",
                "kotlinxmlsigner/internal/signature/ReferenceDigestMatcher.kt",
                "kotlinxmlsigner/internal/signature/SignatureAlgorithms.kt",
                "kotlinxmlsigner/internal/signature/SignatureBase64.kt",
                "kotlinxmlsigner/internal/signature/SignatureMethod.kt",
                "kotlinxmlsigner/internal/signature/SignatureRejection.kt",
                "kotlinxmlsigner/internal/signature/SignatureProviderFailure.kt",
            )
        }
        // Share the portable Evidence sources without including the legacy Android build.
        from("../evidence-core/src/main/kotlin") {
            include(
                "kotlinxmlsigner/evidence/certificate/DirectCrlIssuerUsage.kt",
                "kotlinxmlsigner/evidence/certificate/OcspStatusData.kt",
                "kotlinxmlsigner/evidence/timestamp/RequestFieldValues.kt",
                "kotlinxmlsigner/evidence/timestamp/RequestOptionalFields.kt",
                "kotlinxmlsigner/evidence/timestamp/response/CmsEnvelopeSchema.kt",
                "kotlinxmlsigner/evidence/timestamp/response/CmsOptionalAttributes.kt",
                "kotlinxmlsigner/evidence/timestamp/response/EssBindingSchema.kt",
                "kotlinxmlsigner/evidence/timestamp/response/ResponseWireGuard.kt",
                "kotlinxmlsigner/evidence/timestamp/response/TstInfoSchema.kt",
                "kotlinxmlsigner/evidence/timestamp/response/TstOptionalSchema.kt",
                "kotlinxmlsigner/evidence/timestamp/response/TstTimeSchema.kt",
                "kotlinxmlsigner/evidence/timestamp/response/ResponseStatusSchema.kt",
                "kotlinxmlsigner/evidence/timestamp/response/ResponseStrings.kt",
            )
        }
        into(layout.buildDirectory.dir("generated/portable/kotlin"))
    }

kotlin {
    explicitApi()
    jvmToolchain(27)
    compilerOptions { allWarningsAsErrors.set(true) }
    jvm { compilerOptions { jvmTarget.set(JvmTarget.JVM_17) } }
    android {
        namespace = "io.github.carloshbcabral.kotlinxmlsigner"
        compileSdk = 37
        withHostTest {}
        minSdk = 30
        compilerOptions { jvmTarget.set(JvmTarget.JVM_17) }
    }
    iosArm64()
    iosSimulatorArm64()
    macosArm64()
    linuxX64()
    mingwX64()

    sourceSets {
        val sharedPlatform = "src/jvmAndAndroidMain/kotlin"
        jvmMain {
            kotlin.srcDir(sharedPlatform)
            dependencies { implementation(project(":xmlutil-core-jvm")) }
        }
        getByName("androidMain").apply {
            kotlin.srcDir(sharedPlatform)
            dependencies { implementation(project(":xmlutil-core-jvm")) }
        }
        nativeMain.dependencies { implementation(project(":xmlutil-core-native")) }
        commonMain {
            kotlin.srcDir("src/xmlFoundation/kotlin")
            kotlin.srcDir(stagePortableSources)
            dependencies {
                api(libs.coroutines.core)
                implementation(libs.awesn1.core)
                implementation(libs.cryptography.core)
                implementation(libs.cryptography.provider.optimal)
            }
        }
        commonTest.dependencies { implementation(kotlin("test")) }
    }
}

// Vendor projects own the upstream source and ABI inputs. Core consumes only corrected projects.
configurations.configureEach {
    resolutionStrategy.eachDependency {
        if (requested.group == "io.github.pdvrieze.xmlutil") {
            throw GradleException("Unexpected upstream XML dependency: $requested")
        }
    }
}

// Only the metadata compiler needs the common KLIB shared by the corrected readers.
val readerMetadata =
    configurations.create("readerMetadata") {
        isCanBeConsumed = false
        isTransitive = false
    }

dependencies {
    add(
        readerMetadata.name,
        project(mapOf("path" to ":xmlutil-core-native", "configuration" to "commonReaderElements")),
    )
}

tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompileCommon>().configureEach {
    if (name == "compileCommonMainKotlinMetadata") libraries.from(readerMetadata)
}

// Bind the actual runtime files, including the corrected reader and the service provider.
val verifyKmpRuntime =
    tasks.register("verifyKmpRuntime") {
        dependsOn(":xmlutil-core-jvm:verifyClosureAbi")
        val corrected =
            rootProject.layout.projectDirectory.file(
                "build/kmp/xmlutil-core-jvm/libs/xmlutil-core-jvm-${libs.versions.xmlutil.get()}-kxs.1.jar",
            )
        val version = libs.versions.cryptography.get()
        val runtimes =
            listOf("jvmRuntimeClasspath", "androidRuntimeClasspath").associateWith { name ->
                configurations.getByName(name).incoming.artifacts.resolvedArtifacts
            }
        inputs.files(runtimes.keys.map { configurations.named(it) })
        doLast {
            for ((name, artifacts) in runtimes) {
                val entries = artifacts.get()
                val readers =
                    entries
                        .filter { artifact ->
                            val id = artifact.id.componentIdentifier
                            id is ProjectComponentIdentifier &&
                                id.projectPath == ":xmlutil-core-jvm"
                        }
                        .map { it.file }
                check(readers == listOf(corrected.asFile)) {
                    "Unexpected XML reader on $name: $readers"
                }
                val modules = entries.mapNotNull {
                    it.id.componentIdentifier as? ModuleComponentIdentifier
                }
                check(modules.none { it.group == "io.github.pdvrieze.xmlutil" }) {
                    "Unexpected upstream reader on $name"
                }
                for (module in listOf("core", "provider-optimal", "provider-jdk")) {
                    val expected = "dev.whyoleg.cryptography:cryptography-$module-jvm:$version"
                    check(modules.count { it.displayName == expected } == 1) {
                        "Missing $expected on $name"
                    }
                }
                val service =
                    "META-INF/services/dev.whyoleg.cryptography.CryptographyProviderContainer"
                val providers = entries.flatMap { artifact ->
                    ZipFile(artifact.file).use { archive ->
                        val descriptor = archive.getEntry(service)
                        if (descriptor == null) {
                            emptyList()
                        } else {
                            archive.getInputStream(descriptor).bufferedReader().useLines { lines ->
                                lines
                                    .map { it.substringBefore('#').trim() }
                                    .filter { it.isNotEmpty() }
                                    .toList()
                            }
                        }
                    }
                }
                check(
                    providers ==
                        listOf(
                            "dev.whyoleg.cryptography.providers.jdk.JdkCryptographyProviderContainer",
                        ),
                ) {
                    "Unexpected provider services on $name"
                }
                logger.lifecycle(
                    "$name uses ${readers.single().name} and the JDK provider $version",
                )
            }
        }
    }

tasks.named("check") { dependsOn(verifyKmpRuntime) }

// Examine class definitions, including versioned entries. A constant-pool reference to an
// optional type (for example in the JDK provider bridge) does not define that type.
abstract class VerifyKmpBinaries : DefaultTask() {
    @get:InputFiles abstract val runtimeArchives: ConfigurableFileCollection
    @get:InputFile abstract val jvmArchive: RegularFileProperty
    @get:InputFile abstract val androidArchive: RegularFileProperty

    private val deniedPackages =
        listOf(
            "org/bouncycastle/",
            "at/asitplus/signum/",
            "dev/whyoleg/cryptography/providers/jdk/bc/",
        )

    @TaskAction
    fun verify() {
        val runtime = runtimeArchives.files
        check(runtime.isNotEmpty()) { "Missing KMP runtime artifacts." }
        for (file in runtime) {
            check(file.extension in setOf("jar", "aar")) { "Unexpected runtime artifact: $file" }
            inspect(file, file.name, file.extension == "aar")
        }
        val jvm = jvmArchive.get().asFile
        val android = androidArchive.get().asFile
        check(inspect(jvm, jvm.name, false)) { "Missing Core classes in $jvm" }
        check(inspect(android, android.name, true)) { "Missing Core classes in $android" }
        logger.lifecycle(
            "Checked ${runtime.size} runtime archives and the Core JVM and Android binaries.",
        )
    }

    private fun inspect(file: File, location: String, aar: Boolean): Boolean {
        var core = false
        val names = mutableSetOf<String>()
        ZipFile(file).use { zip ->
            for (entry in zip.entries().asSequence()) {
                if (entry.isDirectory) continue
                val name = entry.name
                check(names.add(name)) { "Duplicate entry in $location: $name" }
                if (name.endsWith(".class")) {
                    val bytes = readBounded(zip, entry, 8 * 1024 * 1024)
                    val owner = ClassFile.of().parse(bytes).thisClass().asInternalName()
                    check(deniedPackages.none { owner.startsWith(it) }) {
                        "Disallowed cryptography class in $location: $owner"
                    }
                    check(name == "$owner.class" || name.endsWith("/$owner.class")) {
                        "Class name differs from its entry in $location: $name"
                    }
                    if (!aar && name == "kotlinxmlsigner/XmlCanonicalizer.class") core = true
                } else if (aar && name.endsWith(".jar", ignoreCase = true)) {
                    // Use the nested central directory so malformed JARs fail the same way as
                    // top-level archives. Never use an archive entry name as a filesystem path.
                    val nested = Files.createTempFile(temporaryDir.toPath(), "nested-", ".jar")
                    try {
                        Files.write(nested, readBounded(zip, entry, 32 * 1024 * 1024))
                        val hasCore = inspect(nested.toFile(), "$location!/$name", false)
                        if (name == "classes.jar") core = hasCore
                    } finally {
                        Files.deleteIfExists(nested)
                    }
                }
            }
        }
        return core
    }

    private fun readBounded(zip: ZipFile, entry: ZipEntry, limit: Int): ByteArray {
        check(entry.size in 1L..limit.toLong()) { "Invalid entry size: ${entry.name}" }
        val bytes = zip.getInputStream(entry).use { it.readNBytes(limit + 1) }
        check(bytes.size.toLong() == entry.size) { "Unexpected entry length: ${entry.name}" }
        return bytes
    }
}

val verifyKmpBinaries =
    tasks.register<VerifyKmpBinaries>("verifyKmpBinaries") {
        group = "verification"
        dependsOn(verifyKmpRuntime, "bundleAndroidMainAar")
        runtimeArchives.from(
            configurations.named("jvmRuntimeClasspath"),
            configurations.named("androidRuntimeClasspath"),
        )
        jvmArchive.set(tasks.named<Jar>("jvmJar").flatMap { it.archiveFile })
        androidArchive.set(layout.buildDirectory.file("outputs/aar/${project.name}.aar"))
    }

tasks
    .matching { it.name == "check" || it.name.startsWith("publish") }
    .configureEach {
        dependsOn(verifyKmpBinaries)
    }
