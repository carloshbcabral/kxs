import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.security.MessageDigest
import java.util.HexFormat
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.dsl.LockMode
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinVersion

plugins { alias(libs.plugins.kotlin.jvm) }

// This isolated host oracle is development tooling, with no product/friend classpath.
kotlin {
    jvmToolchain(27)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        languageVersion.set(KotlinVersion.KOTLIN_2_4)
        apiVersion.set(KotlinVersion.KOTLIN_2_4)
        allWarningsAsErrors.set(true)
        moduleName.set("ecdsa_independent_creation")
        freeCompilerArgs.addAll(
            "-Xexplicit-api=strict",
            "-Xjsr305=strict",
            "-Xuse-fast-jar-file-system=false",
        )
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    implementation("org.jetbrains.kotlin:kotlin-stdlib:2.4.21") { isTransitive = false }
    implementation("org.apache.santuario:xmlsec:4.0.4") { isTransitive = false }
}

dependencyLocking {
    lockAllConfigurations()
    lockMode.set(LockMode.STRICT)
}

fun interopHash(file: File): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(file.readBytes()))

fun interopRecord(file: File): Map<String, Any> =
    mapOf("path" to file.absolutePath, "bytes" to file.length(), "sha256" to interopHash(file))

tasks.register("exportInteropInputs") {
    group = "verification"
    description = "Exports the independent oracle's actual compiler sources, classes and two JARs."
    dependsOn(tasks.named("classes"))
    val sources = fileTree("src/main/kotlin") { include("**/*.kt") }
    inputs.files(sources)
    doLast {
        val provenance = JsonSlurper().parse(file("source-provenance.json")) as Map<*, *>
        val declaredSources = provenance["sources"] as List<*>
        check(sources.files.size == 17 && declaredSources.size == 17)
        val sourceRecords =
            sources.files
                .sortedBy { it.invariantSeparatorsPath }
                .map { source ->
                    val relative = source.relativeTo(projectDir).invariantSeparatorsPath
                    val declared =
                        declaredSources.single { (it as Map<*, *>)["path"] == relative }
                            as Map<*, *>
                    check(interopHash(source) == declared["originalSourceSha256"])
                    interopRecord(source) + mapOf("relativePath" to relative)
                }
        val pins = JsonSlurper().parse(file("dependencies.json")) as Map<*, *>
        val expectedDependencies = pins["runtime"] as List<*>
        val runtime = configurations.named("runtimeClasspath").get()
        val dependencies =
            runtime.incoming.artifacts.artifacts.map { artifact ->
                val component = artifact.id.componentIdentifier
                check(component is ModuleComponentIdentifier)
                val coordinate = "${component.group}:${component.module}:${component.version}"
                val pin =
                    expectedDependencies.single { (it as Map<*, *>)["coordinate"] == coordinate }
                        as Map<*, *>
                check(interopHash(artifact.file) == pin["sha256"])
                interopRecord(artifact.file) + mapOf("coordinate" to coordinate)
            }
        check(dependencies.size == 2)
        val compileFiles = configurations.named("compileClasspath").get().files
        check(compileFiles == runtime.files) { "Compile/runtime oracle classpaths must match." }
        val classes = layout.buildDirectory.dir("classes/kotlin/main").get().asFile
        val resourceRecords =
            classes
                .walkTopDown()
                .filter { it.isFile }
                .toList()
                .sortedBy { it.path }
                .map { resource ->
                    val relative = resource.relativeTo(classes).invariantSeparatorsPath
                    check(
                        Regex(
                                """^(kotlinxmlsigner/laboratory/ecdsainterop/[^/]+\.class|META-INF/ecdsa_independent_creation\.kotlin_module)$""",
                            )
                            .matches(relative),
                    )
                    interopRecord(resource) + mapOf("relativePath" to relative)
                }
        val originalClasses =
            setOf(
                "CreationAlgorithms",
                "CreationColumn",
                "CreationFiles",
                "CreationInput",
                "CreationIntegrity",
                "CreationModelKt",
                "CreationObservation",
                "CreationReceipts",
                "CreationReceiptsKt",
                "CreationScenario",
                "CreationVerificationKt",
                "CreationVerificationKt\$WhenMappings",
                "InteropXmlKt",
                "NativeObservation",
                "RejectingXmlErrors",
            )
        val newClasses =
            setOf(
                "EnvelopingOracleMain",
                "EnvelopingVerificationKt",
                "EnvelopingVerificationKt\$WhenMappings",
                "EnvelopingNativeObservation",
                "EnvelopingScenario",
                "DetachedOracleMain",
                "DetachedOracleMode",
                "DetachedKeyRecipe",
                "DetachedPayloadRecipe",
                "DetachedRecipe",
                "DetachedCaptureFiles",
                "DetachedCaptureHashes",
                "DetachedCapture",
                "DetachedOracleWork",
                "DetachedVerificationKt",
                "DetachedVerificationKt\$WhenMappings",
                "ClosedDetachedResolver",
                "DetachedScenario",
                "DetachedNativeOperation",
                "DetachedNativeCheck",
                "DetachedResolverReceipt",
                "DetachedNativeObservation",
                "MultiClosedResolver",
                "MultiOracleCapture",
                "MultiOracleInputsKt",
                "MultiOracleVerificationKt",
                "MultiReferenceOracleMain",
                "MultiReferenceOracleMainKt",
                "AppendOracleCapture",
                "AppendOracleFacts",
                "AppendOracleGolden",
                "AppendOracleInputsKt",
                "AppendOracleMain",
                "AppendOracleMainKt",
                "AppendOracleModelKt",
                "AppendOracleRecipe",
                "AppendOracleResolver",
                "AppendOracleResolverKt",
                "AppendOracleShapeKt",
                "AppendOracleSigner",
                "AppendOracleVerificationKt",
            )
        val moduleResources = resourceRecords.filter {
            it["relativePath"].toString().startsWith("META-INF/")
        }
        check(moduleResources.size == 1)
        val compiledClasses =
            resourceRecords
                .filter { it["relativePath"].toString().endsWith(".class") }
                .map {
                    it["relativePath"].toString().substringAfterLast('/').removeSuffix(".class")
                }
                .toSet()
        check(resourceRecords.size == 57 && compiledClasses == originalClasses + newClasses) {
            "The actual complete oracle class closure differs."
        }
        val report = layout.buildDirectory.file("reports/interop-compiler-inputs.json").get().asFile
        report.parentFile.mkdirs()
        report.writeText(
            JsonOutput.prettyPrint(
                JsonOutput.toJson(
                    mapOf(
                        "schema" to "kxs-independent-interop-compiler-inputs-v1",
                        "sources" to sourceRecords,
                        "resources" to resourceRecords,
                        "classesDirectory" to classes.absolutePath,
                        "dependencies" to dependencies,
                        "compileTask" to ":compileKotlin",
                        "warningsAsErrors" to true,
                        "explicitApiStrict" to true,
                        "jvmTarget" to "17",
                        "languageVersion" to "2.4",
                        "apiVersion" to "2.4",
                        "friendFlags" to emptyList<String>(),
                        "productDependency" to false,
                    ),
                ),
            ) + "\n",
        )
    }
}
