import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.library)
    `maven-publish`
}

group = "io.github.carloshbcabral.kotlinxmlsigner"

version = "0.1.0-dev.1"

android {
    namespace = "kotlinxmlsigner.xadest"
    compileSdk = 37
    defaultConfig { minSdk = 30 }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    publishing { singleVariant("release") { withSourcesJar() } }
    lint {
        abortOnError = true
        warningsAsErrors = true
        checkDependencies = true
        checkReleaseBuilds = true
    }
}

@CacheableTask
abstract class StageTimestampArtifactLicense : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val license: RegularFileProperty

    @get:OutputDirectory abstract val outputDirectory: DirectoryProperty

    @TaskAction
    fun stage() {
        val source = license.get().asFile
        check(source.isFile && source.length() > 0)
        val target = outputDirectory.get().file("META-INF/LICENSE.kotlinxmlsigner-xades-t").asFile
        target.parentFile.mkdirs()
        source.copyTo(target, overwrite = true)
    }
}

val stageTimestampLicense =
    tasks.register<StageTimestampArtifactLicense>("stageTimestampArtifactLicense") {
        license.set(rootProject.layout.projectDirectory.file("LICENSE"))
        outputDirectory.set(layout.buildDirectory.dir("generated/artifact-license"))
    }

androidComponents.onVariants { variant ->
    variant.sources.resources?.addGeneratedSourceDirectory(stageTimestampLicense) {
        it.outputDirectory
    }
}

tasks
    .withType<Zip>()
    .matching { it.name == "sourceReleaseJar" }
    .configureEach {
        from(rootProject.file("LICENSE")) {
            into("META-INF")
            rename { "LICENSE.kotlinxmlsigner-xades-t" }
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
    api(project(":core"))
    api(project(":evidence-core"))
}

dependencyLocking { lockAllConfigurations() }

val verificationPrefix = rootProject.extra["coreVerificationPrefix"] as String
val verificationRepository =
    rootProject.layout.buildDirectory.dir("${verificationPrefix}verification-repository")

publishing {
    repositories {
        maven {
            name = "Verification"
            url = uri(verificationRepository)
        }
    }
    publications {
        register<MavenPublication>("release") {
            artifactId = "kotlinxmlsigner-xades-t"
            pom {
                name.set("kxs XAdES Timestamp")
                description.set(
                    "Android creation of RFC 3161 signature timestamps for supported XAdES profiles.",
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
    publishing.publications.named<MavenPublication>("release") { from(components["release"]) }
}
