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
        maven {
            url = uri("../repository")
            content { includeGroup("io.github.carloshbcabral.kotlinxmlsigner") }
        }
        google()
        mavenCentral()
    }
}

rootProject.name = "KotlinXmlSignerAppendAndroidConsumer"

include(":bridge", ":app")
