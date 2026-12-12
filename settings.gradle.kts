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
        google()
        mavenCentral()
    }
}

rootProject.name = "kxs"

if (providers.gradleProperty("kxsKmp").isPresent) {
    rootProject.buildFileName = "kmp.gradle.kts"
    include(":core", ":xmlutil-core-native")
    if (providers.gradleProperty("kxsKmpCoverage").isPresent) {
        include(":verification")
        project(":verification").buildFileName = "kmp.gradle.kts"
    }
    project(":xmlutil-core-native").projectDir = file("vendor/xmlutil-core/native")
    project(":core").buildFileName = "kmp.gradle.kts"
    dependencyResolutionManagement.versionCatalogs.create("libs") {
        version("kotlin", "2.5.0")
        version("agp", "9.5.3")
    }
} else {
    check(!providers.gradleProperty("kxsKmpCoverage").isPresent) {
        "KMP coverage requires the KMP build."
    }
    include(":core", ":verification", ":evidence-core", ":evidence-verification", ":xades-t")
}

include(":xmlutil-core-jvm")

project(":xmlutil-core-jvm").projectDir = file("vendor/xmlutil-core")

// The KMP plugin supports a classpath without the SDK's legacy signing implementation.
// The legacy Android oracle loads GradleKeystoreHelper before a variant can be selected.
if (providers.gradleProperty("kxsKmp").isPresent) {
    gradle.beforeProject {
        buildscript.configurations.configureEach {
            if (name == "classpath") exclude(group = "org.bouncycastle")
        }
    }
}
