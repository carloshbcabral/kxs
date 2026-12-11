import com.android.build.api.artifact.SingleArtifact
import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.security.MessageDigest
import java.util.HexFormat
import org.gradle.api.artifacts.dsl.LockMode
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinJvmCompile

plugins { id("com.android.library") }

val inputsFile = rootProject.layout.buildDirectory.file("consumer-inputs.json").get().asFile
val prepared = JsonSlurper().parse(inputsFile) as Map<*, *>
val isEnveloping = prepared["profile"] == "Enveloping"
val isDetached = prepared["profile"] == "Detached"
val isMultiReference = prepared["profile"] == "MultiReference"
val isPublicProfile = isEnveloping || isDetached || isMultiReference
val incrementalCompilation = providers.gradleProperty("kotlin.incremental").orNull != "false"

check(!isPublicProfile || !incrementalCompilation) {
    "Public no-friend profiles require -Pkotlin.incremental=false: Windows cross-drive cache " +
        "relativization failed for the staged C: sources and G: project root."
}

val sourcePaths =
    (prepared["sources"] as List<*>).map { row -> (row as Map<*, *>)["path"] as String }
val sourceStageRoot = File(prepared["sourceStageRoot"] as String)
val sourceOrigins = prepared["sourceOriginMap"] as List<*>
val friend = File(prepared["friendClassesJar"] as String)
val expectedFriendSha = prepared["friendClassesJarSha256"] as String

fun sha(file: File): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(file.readBytes()))

check(friend.isFile && sha(friend) == expectedFriendSha)

fun verifyExactSourceStage() {
    val expected =
        if (isMultiReference) 34 else if (isDetached) 29 else if (isEnveloping) 13 else 24
    check(sourcePaths.size == expected && sourceOrigins.size == expected)
    val actual = fileTree(sourceStageRoot).matching { include("**/*.kt", "**/*.java") }.files
    check(
        actual.map { it.absolutePath }.toSet() == sourcePaths.map { File(it).absolutePath }.toSet(),
    )
    sourceOrigins.forEach { value ->
        val mapping = value as Map<*, *>
        val original = mapping["origin"] as Map<*, *>
        val staged = mapping["staged"] as Map<*, *>
        check(original["sha256"] == staged["sha256"])
        check(sha(File(original["path"] as String)) == original["sha256"])
        check(sha(File(staged["path"] as String)) == staged["sha256"])
    }
}

// Mandatory IO precondition for compilation and lint-model tasks, including direct invocation.
verifyExactSourceStage()

android {
    namespace = "kotlinxmlsigner.ecenginebridge"
    compileSdk = 37
    defaultConfig { minSdk = 30 }
    sourceSets.named("main") {
        kotlin.directories.clear()
        kotlin.directories.add(sourceStageRoot.absolutePath)
        java.directories.clear()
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
        checkGeneratedSources = true
    }
}

kotlin {
    jvmToolchain(27)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
        freeCompilerArgs.addAll(
            "-Xjsr305=strict",
            "-Xexplicit-api=strict",
        )
        if (!isPublicProfile) freeCompilerArgs.add("-Xfriend-paths=${friend.absolutePath}")
    }
}

tasks.withType<KotlinJvmCompile>().configureEach {
    inputs.file(inputsFile)
    inputs.files(
        sourceOrigins.map { File(((it as Map<*, *>)["origin"] as Map<*, *>)["path"] as String) },
    )
    doFirst {
        verifyExactSourceStage()
        check(sha(friend) == expectedFriendSha)
        if (isPublicProfile) {
            check(compilerOptions.freeCompilerArgs.get().none { it.startsWith("-Xfriend-paths") }) {
                "The public Android adapter cannot compile with core friendship."
            }
        }
        (prepared["sources"] as List<*>).forEach { value ->
            val row = value as Map<*, *>
            check(sha(File(row["path"] as String)) == row["sha256"])
        }
    }
}

dependencies {
    compileOnly(files(friend))
    implementation(libs.coroutines.core)
    implementation(libs.awesn1.core)
}

dependencyLocking {
    lockAllConfigurations()
    lockMode.set(LockMode.STRICT)
    if (isPublicProfile)
        lockFile.set(rootProject.layout.buildDirectory.file("locks/bridge.lockfile"))
}

// Export-only public artifact handles; normal app dependency attributes are unchanged.
androidComponents.onVariants { variant ->
    val aar = objects.fileProperty()
    aar.set(variant.artifacts.get(SingleArtifact.AAR))
    extensions.extraProperties.set("exactBridgeAar-${variant.name}", aar)
}

val compilations =
    listOf("debug", "release").associateWith { variant ->
        providers.provider {
            tasks
                .named<KotlinJvmCompile>(
                    "compile${variant.replaceFirstChar(Char::uppercaseChar)}Kotlin",
                )
                .get()
        }
    }

tasks.register("exportTypedInputs") {
    dependsOn("compileDebugKotlin", "compileReleaseKotlin")
    compilations.forEach { (_, compiler) -> inputs.files(compiler.map { it.libraries }) }
    inputs.file(inputsFile)
    inputs.files(sourcePaths.map(::File))
    outputs.file(layout.buildDirectory.file("reports/typed-inputs.json"))
    doLast {
        val variants = compilations.mapValues { (_, compiler) ->
            val task = compiler.get()
            linkedMapOf(
                "libraries" to task.libraries.files.map { it.absolutePath },
                "destination" to task.destinationDirectory.get().asFile.absolutePath,
                "freeCompilerArgs" to task.compilerOptions.freeCompilerArgs.get(),
                "warningsAsErrors" to task.compilerOptions.allWarningsAsErrors.get(),
                "jvmTarget" to task.compilerOptions.jvmTarget.get().target,
            )
        }
        val output = layout.buildDirectory.file("reports/typed-inputs.json").get().asFile
        output.parentFile.mkdirs()
        output.writeText(
            JsonOutput.prettyPrint(
                JsonOutput.toJson(
                    linkedMapOf(
                        "schema" to "ecdsa-actual-aar-android-compiler-inputs-v1",
                        "sources" to sourcePaths,
                        "normalAndroidSourceRoot" to sourceStageRoot.absolutePath,
                        "exactSourceOriginMap" to sourceOrigins,
                        "lintCheckGeneratedSources" to true,
                        "friendClassesJar" to friend.absolutePath,
                        "friendClassesJarSha256" to sha(friend),
                        "compileNoFriend" to isPublicProfile,
                        "profile" to prepared["profile"],
                        "incrementalCompilation" to incrementalCompilation,
                        "incrementalReason" to
                            if (isPublicProfile)
                                "DISABLED_WINDOWS_CROSS_DRIVE_SOURCE_RELATIVIZATION"
                            else "DEFAULT_PROFILE_UNCHANGED",
                        "variants" to variants,
                    ),
                ),
            ),
        )
    }
}
