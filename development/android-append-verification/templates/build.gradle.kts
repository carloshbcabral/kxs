plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.android.application) apply false
}

layout.buildDirectory.set(layout.projectDirectory.dir("../build"))

subprojects { layout.buildDirectory.set(rootProject.layout.buildDirectory.dir(name)) }

// Keep SDK signing utilities out of this standalone consumer's lint tool.
subprojects {
    configurations.configureEach {
        if (name == "androidLintTool") exclude(group = "org.bouncycastle")
    }
}
