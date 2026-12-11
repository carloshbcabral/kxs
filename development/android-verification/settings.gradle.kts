pluginManagement {
    repositories {
        google()
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        val qualification = providers.gradleProperty("qualificationRoot").orNull
        val inputs =
            if (qualification == null) java.io.File(settingsDir, "build/consumer-inputs.json")
            else java.io.File(qualification, "consumer-inputs.json")
        check(inputs.isFile) { "Run Prepare.ps1 with the root artifact manifest first." }
        val prepared = groovy.json.JsonSlurper().parse(inputs) as Map<*, *>
        maven {
            url = uri(prepared["repository"] as String)
            content { includeGroup("io.github.carloshbcabral.kotlinxmlsigner") }
        }
        google()
        mavenCentral()
    }
    versionCatalogs { create("libs") { from(files("../../gradle/libs.versions.toml")) } }
}

rootProject.name = "KotlinXmlSignerAndroidVerification"

include(":bridge", ":app")
