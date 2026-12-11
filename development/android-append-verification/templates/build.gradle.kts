plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.android.application) apply false
}

layout.buildDirectory.set(layout.projectDirectory.dir("../build"))

subprojects { layout.buildDirectory.set(rootProject.layout.buildDirectory.dir(name)) }
