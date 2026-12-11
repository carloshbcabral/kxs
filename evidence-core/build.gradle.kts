import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.library)
    `maven-publish`
}

group = "io.github.carloshbcabral.kotlinxmlsigner"

version = "0.1.0-dev.11"

@CacheableTask
abstract class StageEvidenceArtifactLicense : DefaultTask() {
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
        val target = outputDirectory.get().file("META-INF/LICENSE.kotlinxmlsigner-evidence").asFile
        target.parentFile.mkdirs()
        source.copyTo(target, overwrite = true)
    }
}

val stageArtifactLicense =
    tasks.register<StageEvidenceArtifactLicense>("stageArtifactLicense") {
        license.set(rootProject.layout.projectDirectory.file("LICENSE"))
        outputDirectory.set(layout.buildDirectory.dir("generated/artifact-license"))
    }

android {
    namespace = "io.github.carloshbcabral.kotlinxmlsigner.evidence"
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
            rename { "LICENSE.kotlinxmlsigner-evidence" }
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
    implementation(libs.awesn1.core)
    api(libs.coroutines.core)
    constraints {
        implementation(libs.serialization.core)
        implementation(libs.serialization.json)
    }
}

dependencyLocking {
    lockAllConfigurations()
}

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
            groupId = project.group.toString()
            artifactId = "kotlinxmlsigner-evidence"
            version = project.version.toString()
            pom {
                name.set("kxs")
                description.set(
                    "Unreleased bounded Android timestamp evidence development artifact.",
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
