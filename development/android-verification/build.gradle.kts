plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.android.application) apply false
}

providers.gradleProperty("qualificationRoot").orNull?.let { explicitRoot ->
    val selected = file(explicitRoot)
    check(
        java.io.File(explicitRoot).isAbsolute && selected.resolve("consumer-inputs.json").isFile,
    ) {
        "Run preparation for the explicit absolute qualification root before Gradle."
    }
    layout.buildDirectory.set(selected)
    subprojects { layout.buildDirectory.set(rootProject.layout.buildDirectory.dir(name)) }
}

// Keep SDK signing utilities out of this standalone consumer's lint tool.
subprojects {
    configurations.configureEach {
        if (name == "androidLintTool") exclude(group = "org.bouncycastle")
    }
}
