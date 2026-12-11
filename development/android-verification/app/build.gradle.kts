import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.security.MessageDigest
import java.util.HexFormat
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.gradle.api.artifacts.dsl.LockMode
import org.gradle.api.file.RegularFileProperty

plugins { id("com.android.application") }

val appProjectPath = project.path
val prepared =
    JsonSlurper().parse(rootProject.layout.buildDirectory.file("consumer-inputs.json").get().asFile)
        as Map<*, *>
val isEnveloping = prepared["profile"] == "Enveloping"
val isDetached = prepared["profile"] == "Detached"
val isMultiReference = prepared["profile"] == "MultiReference"
val isPublicProfile = isEnveloping || isDetached || isMultiReference
val assetRows = prepared["assets"] as List<*>
val assetOutput = layout.buildDirectory.dir("generated/qualification-assets")

fun sha(file: File): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(file.readBytes()))

val stage =
    tasks.register("stageBoundAssets") {
        inputs.files(assetRows.map { File((it as Map<*, *>)["path"] as String) })
        inputs.file(rootProject.layout.buildDirectory.file("runtime-binding.json"))
        outputs.dir(assetOutput)
        doLast {
            val root = assetOutput.get().asFile
            root.mkdirs()
            assetRows.forEach { entry ->
                val row = entry as Map<*, *>
                val source = File(row["path"] as String)
                check(sha(source) == row["sha256"])
                val destination = File(root, row["asset"] as String)
                destination.parentFile.mkdirs()
                destination.writeBytes(source.readBytes())
                check(sha(destination) == row["sha256"])
            }
            File(root, "runtime-binding.json")
                .writeBytes(
                    rootProject.layout.buildDirectory
                        .file("runtime-binding.json")
                        .get()
                        .asFile
                        .readBytes(),
                )
            val actual =
                root
                    .walkTopDown()
                    .filter { it.isFile }
                    .map { it.relativeTo(root).invariantSeparatorsPath }
                    .toSet()
            check(
                actual ==
                    assetRows.map { (it as Map<*, *>)["asset"] as String }.toSet() +
                        "runtime-binding.json",
            )
        }
    }

android {
    namespace = "kotlinxmlsigner.ecengineconsumer"
    compileSdk = 37
    defaultConfig {
        applicationId = "kotlinxmlsigner.ecengineconsumer"
        minSdk = 30
        targetSdk = 37
        versionCode = 1
        versionName = prepared["coordinate"] as String
        manifestPlaceholders["probeInstrumentation"] =
            if (isMultiReference)
                "kotlinxmlsigner.multireferenceandroid.MultiReferenceInstrumentation"
            else if (isDetached) "kotlinxmlsigner.detachedandroid.DetachedInstrumentation"
            else if (isEnveloping) "kotlinxmlsigner.envelopingandroid.EnvelopingInstrumentation"
            else "kotlinxmlsigner.ecengineandroid.EcdsaEngineInstrumentation"
    }
    sourceSets.named("main") {
        kotlin.directories.clear()
        assets.directories.clear()
        assets.directories.add(assetOutput.get().asFile.absolutePath)
        res.directories.add(
            "src/main/res",
        )
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = signingConfigs.getByName("debug")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "probe-rules.pro",
            )
        }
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
}

dependencies {
    implementation(project(":bridge"))
    implementation(prepared["coordinate"] as String) {
        version { strictly((prepared["coordinate"] as String).substringAfterLast(':')) }
    }
}

dependencyLocking {
    lockAllConfigurations()
    lockMode.set(LockMode.STRICT)
    if (isPublicProfile) lockFile.set(rootProject.layout.buildDirectory.file("locks/app.lockfile"))
}

tasks.named("preBuild") { dependsOn(stage) }

val runtimeInputs =
    listOf("debug", "release").associateWith { variant ->
        providers.provider { configurations.getByName("${variant}RuntimeClasspath") }
    }

val externalRuntimeArtifacts = runtimeInputs.mapValues { (_, configuration) ->
    configuration.map { selected ->
        selected.incoming.artifactView {
            componentFilter { it is ModuleComponentIdentifier }
        }
    }
}

val bridgeAars = runtimeInputs.mapValues { (variant, _) ->
    providers.provider {
        val handle = project(":bridge").extensions.extraProperties.get("exactBridgeAar-$variant")
        check(handle is RegularFileProperty)
        handle.get()
    }
}

tasks.register("exportRuntimeInputs") {
    dependsOn(
        "assembleDebug",
        "assembleRelease",
        ":bridge:assembleDebug",
        ":bridge:assembleRelease",
    )
    externalRuntimeArtifacts.forEach { (_, view) -> inputs.files(view.map { it.files }) }
    bridgeAars.forEach { (_, aar) -> inputs.files(aar) }
    outputs.file(layout.buildDirectory.file("reports/runtime-inputs.json"))
    doLast {
        val variants = runtimeInputs.mapValues { (variant, configuration) ->
            val projects =
                configuration
                    .get()
                    .incoming
                    .resolutionResult
                    .allComponents
                    .map { it.id }
                    .filterIsInstance<ProjectComponentIdentifier>()
                    .map { it.projectPath }
                    .filter { it != appProjectPath }
                    .toSet()
            check(projects == setOf(":bridge"))
            val rows =
                externalRuntimeArtifacts.getValue(variant).get().artifacts.artifacts.map { artifact
                    ->
                    val identity = artifact.id.componentIdentifier
                    check(identity is ModuleComponentIdentifier)
                    val coordinate = "${identity.group}:${identity.module}:${identity.version}"
                    check(
                        !coordinate.startsWith("org.bouncycastle:") &&
                            !coordinate.startsWith("com.madgag.spongycastle:"),
                    )
                    linkedMapOf(
                        "coordinate" to coordinate,
                        "path" to artifact.file.absolutePath,
                        "sha256" to sha(artifact.file),
                    )
                }
            val core = rows.single { it["coordinate"] == prepared["coordinate"] }
            check(core["sha256"] == prepared["aarSha256"])
            val bridge = bridgeAars.getValue(variant).get().asFile
            rows +
                linkedMapOf(
                    "coordinate" to "project :bridge",
                    "path" to bridge.absolutePath,
                    "sha256" to sha(bridge),
                )
        }
        val output = layout.buildDirectory.file("reports/runtime-inputs.json").get().asFile
        output.parentFile.mkdirs()
        output.writeText(
            JsonOutput.prettyPrint(
                JsonOutput.toJson(
                    linkedMapOf(
                        "schema" to "ecdsa-actual-aar-android-runtime-inputs-v1",
                        "variants" to variants,
                    ),
                ),
            ),
        )
    }
}
