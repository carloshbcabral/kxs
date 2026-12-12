plugins {
    base
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.kotlin.multiplatform) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.android.multiplatform) apply false
}

extra["coreVerificationPrefix"] = "kmp/"

allprojects {
    layout.buildDirectory.set(rootProject.layout.projectDirectory.dir("build/kmp/${project.name}"))
    dependencyLocking {
        lockFile.set(layout.projectDirectory.file("kmp-gradle.lockfile"))
        lockAllConfigurations()
    }
}

apply(from = "gradle/crypto-policy.gradle.kts")
