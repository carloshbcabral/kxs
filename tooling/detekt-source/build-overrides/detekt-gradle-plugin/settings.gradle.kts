rootProject.name = "detekt-gradle-plugin"

pluginManagement {
    includeBuild("../build-logic")
    resolutionStrategy {
        eachPlugin {
            if (requested.id.id == "dev.detekt" && requested.version == "main-SNAPSHOT") {
                useModule("dev.detekt:detekt-gradle-plugin:main-SNAPSHOT")
            }
        }
    }
    repositories {
        exclusiveContent {
            forRepository {
                maven { url = uri("../../../../detekt-source/bootstrap-repository") }
            }
            filter { includeModule("dev.detekt", "detekt-gradle-plugin") }
        }
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        exclusiveContent {
            forRepository {
                google()
            }
            filter {
                includeGroupAndSubgroups("com.android")
                includeGroup("androidx.databinding")
                includeGroup("com.google.testing.platform")
            }
        }
        exclusiveContent {
            forRepository {
                maven("https://repo.gradle.org/artifactory/libs-releases/")
            }
            filter {
                includeModule("org.gradle.experimental", "gradle-public-api")
            }
        }
        mavenCentral()
    }

    versionCatalogs {
        create("libs") {
            from(files("../gradle/libs.versions.toml"))
        }
    }
}

plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
    id("com.autonomousapps.build-health") version "3.19.2"
    // Kotlin plugin must be added to classpath to support build-health analysis
    id("org.jetbrains.kotlin.jvm") version "2.5.0-Beta2" apply false
}

val isCiBuild = providers.environmentVariable("CI").isPresent



// Ensure buildCache config is kept in sync with all builds (root, build-logic & detekt-gradle-plugin)
buildCache {
    local {
        isEnabled = !isCiBuild
    }

}
