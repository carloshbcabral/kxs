// Keep the exclusions identical for the Android oracle and the multiplatform build.
allprojects {
    configurations.configureEach {
        // SDK Common brings its signing utilities into the annotation extractor.
        // kxs uses neither signing utility. Keep the dependency veto on every configuration.
        if (name == "androidLintTool") {
            exclude(group = "org.bouncycastle")
        }
        resolutionStrategy.eachDependency {
            val forbiddenProvider =
                requested.group == "dev.whyoleg.cryptography" &&
                    requested.name.startsWith("cryptography-provider-jdk-bc")
            if (
                requested.group == "org.bouncycastle" ||
                    requested.group == "at.asitplus.signum" ||
                    forbiddenProvider
            ) {
                throw GradleException("Disallowed cryptography dependency: $requested")
            }
        }
    }
}
