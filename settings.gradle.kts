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

include(":core", ":verification")

include(":evidence-core", ":evidence-verification", ":xades-t")

include(":xmlutil-core-jvm")

project(":xmlutil-core-jvm").projectDir = file("vendor/xmlutil-core")
