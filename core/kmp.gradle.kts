import java.util.zip.ZipFile
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.plugin.KotlinPlatformType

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
                "kotlinxmlsigner/XmlSignatureRsaPolicy.kt",
                "kotlinxmlsigner/internal/c14n/**/*.kt",
                "kotlinxmlsigner/internal/collections/**/*.kt",
                "kotlinxmlsigner/internal/reference/**/*.kt",
                "kotlinxmlsigner/internal/time/**/*.kt",
                "kotlinxmlsigner/internal/transform/**/*.kt",
                "kotlinxmlsigner/internal/mime/BoundedMimeLexical.kt",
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
        jvmMain { kotlin.srcDir(sharedPlatform) }
        getByName("androidMain").kotlin.srcDir(sharedPlatform)
        commonMain {
            kotlin.srcDir("src/xmlFoundation/kotlin")
            kotlin.srcDir(stagePortableSources)
            dependencies {
                api(libs.coroutines.core)
                implementation(libs.xmlutil.core)
                implementation(libs.awesn1.core)
                implementation(libs.cryptography.core)
                implementation(libs.cryptography.provider.optimal)
            }
        }
        commonTest.dependencies { implementation(kotlin("test")) }
    }
}

configurations.configureEach {
    val platform = attributes.getAttribute(KotlinPlatformType.attribute)
    if (platform == KotlinPlatformType.jvm || platform == KotlinPlatformType.androidJvm) {
        resolutionStrategy.dependencySubstitution {
            substitute(module("io.github.pdvrieze.xmlutil:core")).using(project(":xmlutil-core-jvm"))
        }
    } else if (platform == KotlinPlatformType.native) {
        resolutionStrategy.dependencySubstitution {
            substitute(module("io.github.pdvrieze.xmlutil:core")).using(project(":xmlutil-core-native"))
        }
    }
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
                    entries.filter { artifact ->
                        val id = artifact.id.componentIdentifier
                        id is ProjectComponentIdentifier && id.projectPath == ":xmlutil-core-jvm"
                    }.map { it.file }
                check(readers == listOf(corrected.asFile)) { "Unexpected XML reader on $name: $readers" }
                val modules =
                    entries.mapNotNull { it.id.componentIdentifier as? ModuleComponentIdentifier }
                check(modules.none { it.group == "io.github.pdvrieze.xmlutil" }) {
                    "Unexpected upstream reader on $name"
                }
                for (module in listOf("core", "provider-optimal", "provider-jdk")) {
                    val expected = "dev.whyoleg.cryptography:cryptography-$module-jvm:$version"
                    check(modules.count { it.displayName == expected } == 1) {
                        "Missing $expected on $name"
                    }
                }
                val service = "META-INF/services/dev.whyoleg.cryptography.CryptographyProviderContainer"
                val providers =
                    entries.flatMap { artifact ->
                        ZipFile(artifact.file).use { archive ->
                            val descriptor = archive.getEntry(service)
                            if (descriptor == null) {
                                emptyList()
                            } else {
                                archive.getInputStream(descriptor).bufferedReader().useLines { lines ->
                                    lines.map { it.substringBefore('#').trim() }
                                        .filter { it.isNotEmpty() }
                                        .toList()
                                }
                            }
                        }
                    }
                check(providers == listOf("dev.whyoleg.cryptography.providers.jdk.JdkCryptographyProviderContainer")) {
                    "Unexpected provider services on $name"
                }
                logger.lifecycle("$name uses ${readers.single().name} and the JDK provider $version")
            }
        }
    }

tasks.named("check") { dependsOn(verifyKmpRuntime) }
