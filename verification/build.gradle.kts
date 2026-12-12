import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.io.ByteArrayOutputStream
import java.math.BigDecimal
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Properties
import java.util.jar.JarFile
import java.util.zip.ZipFile
import org.gradle.api.file.RegularFile
import org.gradle.api.provider.Provider
import org.gradle.api.tasks.TaskProvider
import org.gradle.testing.jacoco.plugins.JacocoTaskExtension
import org.gradle.testing.jacoco.tasks.JacocoCoverageVerification
import org.gradle.testing.jacoco.tasks.JacocoReport
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinJvmCompile

fun hasCoverageWarning(text: String): Boolean =
    Regex("""(?i)(WARNING:|\bWARN\b|\berror:|compiler errors found during analysis)""")
        .containsMatchIn(text)

plugins {
    alias(libs.plugins.kotlin.jvm)
    jacoco
}

// This executable module is a host development harness, not a JVM library product.
kotlin {
    jvmToolchain(27)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
        freeCompilerArgs.add("-Xjsr305=strict")
        freeCompilerArgs.add("-Xexplicit-api=strict")
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

// Compile the XML layers and signature verification engine without platform cryptography.
// These checks supply no classes to the packaged Android consumer tests.
val xmlModel = sourceSets.create("xmlModel")
val xmlFoundation = sourceSets.create("xmlFoundation")
val xmlReferences = sourceSets.create("xmlReferences")
val xmlTransforms = sourceSets.create("xmlTransforms")
val xmlCanonicalization = sourceSets.create("xmlCanonicalization")
val xmlSignatureGrammar = sourceSets.create("xmlSignatureGrammar")
val xmlReferenceDigest = sourceSets.create("xmlReferenceDigest")
val xmlManifest = sourceSets.create("xmlManifest")
val xmlVerificationEngine = sourceSets.create("xmlVerificationEngine")
val xmlCreationCompletion = sourceSets.create("xmlCreationCompletion")
val coreMainKotlin = rootProject.file("core/src/main/kotlin")
val coreFoundationKotlin = rootProject.file("core/src/xmlFoundation/kotlin")
val coreKotlinRoots = listOf(coreMainKotlin, coreFoundationKotlin)
val xmlSourceRoot = coreMainKotlin.resolve("kotlinxmlsigner")
val xmlFoundationRoot = coreFoundationKotlin.resolve("kotlinxmlsigner")
val xmlFoundationIncludes =
    listOf(
        "XmlLimits.kt",
        "XmlProcessingException.kt",
        "XmlTimestampBudgetException.kt",
        "internal/xml/**/*.kt",
        "internal/xmlwork/**/*.kt",
    )

fun coreSourceInventory(): Map<String, File> = buildMap {
    for (root in coreKotlinRoots) {
        val sources = rootProject.fileTree(root) { include("**/*.kt") }.files
        check(sources.isNotEmpty()) { "Missing or empty production source root $root." }
        for (source in sources) {
            val path = source.relativeTo(root).invariantSeparatorsPath
            check(put(path, source) == null) { "Duplicate production source path $path." }
        }
    }
}

for (layer in
    listOf(
        xmlModel,
        xmlFoundation,
        xmlReferences,
        xmlTransforms,
        xmlCanonicalization,
        xmlSignatureGrammar,
        xmlReferenceDigest,
        xmlManifest,
        xmlVerificationEngine,
        xmlCreationCompletion,
    )) {
    val verifiesSignatures = layer == xmlVerificationEngine || layer == xmlCreationCompletion
    val validatesManifests = layer == xmlManifest || verifiesSignatures
    val validatesReferences = layer == xmlReferenceDigest || validatesManifests
    val parsesSignatures = layer == xmlSignatureGrammar || validatesReferences
    kotlin.sourceSets.named(layer.name) {
        kotlin.setSrcDirs(listOf(xmlFoundationRoot))
        if (layer != xmlModel && layer != xmlFoundation) kotlin.srcDir(xmlSourceRoot)
        kotlin.include(xmlFoundationIncludes)
        if (layer == xmlModel) {
            kotlin.exclude("internal/xml/SecureXmlReader.kt", "internal/xml/XmlOctetInput.kt")
            kotlin.srcDir("src/xmlModel/kotlin")
            kotlin.include("kotlinxmlsigner/internal/xml/XmlDocumentBuilderContract.kt")
        }
        if (layer == xmlReferences || layer == xmlTransforms || parsesSignatures) {
            kotlin.include("internal/collections/**/*.kt", "internal/reference/**/*.kt")
        }
        if (layer == xmlTransforms || parsesSignatures) {
            kotlin.include("internal/transform/**/*.kt")
        }
        if (layer == xmlTransforms) {
            kotlin.srcDir("src/xmlTransforms/kotlin")
            kotlin.include("kotlinxmlsigner/verification/XPathAncestorContract.kt")
        }
        if (parsesSignatures) {
            kotlin.include(
                "CanonicalXmlVersion.kt",
                "internal/c14n/CanonicalSelectionOptions.kt",
                "internal/signature/BooleanXPathParameters.kt",
                "internal/signature/SignatureAlgorithms.kt",
                "internal/signature/SignatureBase64.kt",
                "internal/signature/SignatureCanonicalizationParser.kt",
                "internal/signature/SignatureMethod.kt",
                "internal/signature/SignatureOperationLimits.kt",
                "internal/signature/SignatureReferenceParser.kt",
                "internal/signature/SignatureRejection.kt",
                "internal/signature/SignatureShape.kt",
                "internal/signature/SignatureShapeParser.kt",
                "internal/signature/SignatureTransformParser.kt",
                "internal/signature/SignatureTree.kt",
                "internal/signature/XPathFilter2Parameters.kt",
            )
        }
        if (layer == xmlSignatureGrammar) {
            kotlin.srcDir("src/xmlSignatureGrammar/kotlin")
            kotlin.include("kotlinxmlsigner/verification/SignatureGrammarContract.kt")
        }
        if (validatesReferences) {
            kotlin.include(
                "internal/signature/ReferenceDigestMatcher.kt",
                "internal/signature/SignatureCanonicalWork.kt",
                "internal/signature/SignatureProjectionRequest.kt",
                "internal/signature/SignatureReferenceCheck.kt",
                "internal/signature/SignatureReferenceValidator.kt",
            )
        }
        if (layer == xmlReferenceDigest) {
            kotlin.srcDir("src/xmlReferenceDigest/kotlin")
            kotlin.include("kotlinxmlsigner/verification/digest/ReferenceDigestContract.kt")
        }
        if (validatesManifests) {
            kotlin.include(
                "XmlSignatureManifestPolicy.kt",
                "internal/signature/SignatureEngineResult.kt",
                "internal/signature/SignatureManifestVerification.kt",
            )
        }
        if (layer == xmlManifest) {
            kotlin.srcDir("src/xmlManifest/kotlin")
            kotlin.include("kotlinxmlsigner/verification/manifest/ManifestGraphContract.kt")
        }
        if (verifiesSignatures) {
            kotlin.include(
                "internal/signature/VerificationOperations.kt",
                "internal/signature/SignatureValueVerification.kt",
                "internal/signature/SignatureVerificationEngine.kt",
            )
        }
        if (layer == xmlCreationCompletion) {
            kotlin.srcDir("src/xmlCreationCompletion/kotlin")
            kotlin.include(
                "XmlElementLocation.kt",
                "XmlExpandedName.kt",
                "XmlOwningSignatureExclusion.kt",
                "XmlPayloadComments.kt",
                "XmlPayloadRequirement.kt",
                "XmlRequiredNamespaceBinding.kt",
                "XmlSameDocumentReferenceTarget.kt",
                "XmlSignatureFailure.kt",
                "XmlSignatureIdPolicy.kt",
                "XmlSignatureLimits.kt",
                "XmlSignatureReceiptLimits.kt",
                "XmlSignatureReceiptRejection.kt",
                "XmlSignatureReferenceLimits.kt",
                "XmlSignatureReferenceRejection.kt",
                "XmlSignatureRejection.kt",
                "XmlSignatureRsaPolicy.kt",
                "XmlSignatureSelection.kt",
                "XmlXadesProfile.kt",
                "XmlXadesSignatureCreation.kt",
                "internal/creation/CreationCanonicalBudget.kt",
                "internal/creation/CreationDocumentSupport.kt",
                "internal/creation/CreationSignatureElements.kt",
                "internal/creation/CreationSignatureTree.kt",
                "internal/creation/CreationSigningInput.kt",
                "internal/creation/EnvelopePreparation.kt",
                "internal/creation/EnvelopingSignatureTree.kt",
                "internal/creation/SameDocumentPreparation.kt",
                "internal/creation/SameDocumentSignatureTree.kt",
                "internal/creation/SameDocumentTargetSelection.kt",
                "internal/mime/BoundedMimeLexical.kt",
                "internal/signature/CreationOperations.kt",
                "internal/signatureapi/AdmissionNamespaceRequirements.kt",
                "internal/signatureapi/AdmissionOwnedSignature.kt",
                "internal/signatureapi/AdmissionProjectionGuard.kt",
                "internal/signatureapi/AdmissionReceiptWitness.kt",
                "internal/signatureapi/AdmissionSourceCoverage.kt",
                "internal/signatureapi/PayloadAdmissionValidator.kt",
                "internal/signatureapi/SignatureLocationLookup.kt",
                "internal/signatureapi/SignatureVerificationInputs.kt",
                "internal/signatureapi/SignatureVerificationOptions.kt",
                "internal/signatureinput/SignatureInputCopies.kt",
                "internal/xades/ClassicEpesPolicy.kt",
                "internal/xades/IssuerNameRules.kt",
                "internal/xades/policy/PolicyUriRules.kt",
                "internal/xades/ProfileReferences.kt",
                "internal/xades/ProfileSemanticBinding.kt",
                "internal/xades/ProfileSemanticCertificate.kt",
                "internal/xades/ProfileSemanticDescription.kt",
                "internal/xades/ProfileSemanticProperties.kt",
                "internal/xades/ProfileSemanticTree.kt",
                "internal/xades/XadesCreationElements.kt",
                "internal/xades/XadesCreationPreparation.kt",
                "internal/xades/XadesCreationProperties.kt",
                "internal/xades/XadesCreationReadback.kt",
                "internal/xades/XadesProfileInspection.kt",
                "internal/xades/XadesSigningTime.kt",
                "kotlinxmlsigner/internal/creation/CreationCompletionContract.kt",
                "kotlinxmlsigner/internal/creation/IssuerNameContract.kt",
                "kotlinxmlsigner/internal/creation/PolicyUriContract.kt",
                "kotlinxmlsigner/internal/creation/XadesCertificateContract.kt",
                "kotlinxmlsigner/internal/creation/XadesCreationContract.kt",
                "kotlinxmlsigner/internal/creation/XadesReferenceContract.kt",
                "kotlinxmlsigner/internal/creation/XadesSemanticContract.kt",
            )
        }
        if (layer == xmlVerificationEngine) {
            kotlin.srcDir("src/xmlVerificationEngine/kotlin")
            kotlin.include(
                "XmlCanonicalValues.kt",
                "XmlCanonicalXmlContext.kt",
                "XmlElementLocation.kt",
                "XmlExpandedName.kt",
                "XmlOwningSignatureExclusion.kt",
                "XmlPayloadComments.kt",
                "XmlPayloadElement.kt",
                "XmlPayloadReadException.kt",
                "XmlPayloadRequirement.kt",
                "XmlProtectedPayload.kt",
                "XmlRequiredNamespaceBinding.kt",
                "XmlSignatureFailure.kt",
                "XmlSignatureIdPolicy.kt",
                "XmlSignatureLimits.kt",
                "XmlSignatureManifest.kt",
                "XmlSignatureReceiptLimits.kt",
                "XmlSignatureReceiptRejection.kt",
                "XmlSignatureReferenceLimits.kt",
                "XmlSignatureReferenceRejection.kt",
                "XmlSignatureReferenceResult.kt",
                "XmlSignatureRejection.kt",
                "XmlSignatureRsaPolicy.kt",
                "XmlSignatureSelection.kt",
                "XmlSignatureStates.kt",
                "XmlSignatureVerification.kt",
                "XmlSoapSignatureVerification.kt",
                "internal/payload/CoroutinePayloadReadWorker.kt",
                "internal/payload/PayloadAttributeReader.kt",
                "internal/payload/PayloadContentReader.kt",
                "internal/payload/PayloadQueryBudget.kt",
                "internal/payload/PayloadReadContext.kt",
                "internal/payload/PayloadReadWorker.kt",
                "internal/saml/SamlAssertionSignature.kt",
                "internal/saml/SamlElementSignature.kt",
                "internal/saml/SamlMetadataSignatureLayout.kt",
                "internal/saml/SamlNamespaces.kt",
                "internal/saml/SamlResponseSignatureLayout.kt",
                "internal/signature/SignatureTimestampMaterial.kt",
                "internal/signature/TimestampValidationDataMaterial.kt",
                "internal/signatureapi/AdmissionNamespaceRequirements.kt",
                "internal/signatureapi/AdmissionOwnedSignature.kt",
                "internal/signatureapi/AdmissionProjectionGuard.kt",
                "internal/signatureapi/AdmissionReceiptWitness.kt",
                "internal/signatureapi/AdmissionSourceCoverage.kt",
                "internal/signatureapi/PayloadAdmissionValidator.kt",
                "internal/signatureapi/SignatureLocationLookup.kt",
                "internal/signatureapi/SignaturePayloadAdmission.kt",
                "internal/signatureapi/SignaturePayloadAdmissionResult.kt",
                "internal/signatureapi/SignaturePublicMapping.kt",
                "internal/signatureapi/SignatureVerificationInputs.kt",
                "internal/signatureapi/SignatureVerificationOptions.kt",
                "internal/signatureinput/SignatureInputCopies.kt",
                "internal/soap/SoapAttachmentMembership.kt",
                "internal/soap/SoapPayloadAdmission.kt",
                "internal/soap/SoapProfileSignature.kt",
                "internal/soap/SoapRequiredHeaders.kt",
                "internal/soap/SoapSignatureLayout.kt",
                "internal/soap/SoapSwaDigestWork.kt",
                "internal/soap/SoapSwaReferences.kt",
                "internal/soap/SoapSwaVerification.kt",
                "internal/soap/SoapVerificationCredential.kt",
                "internal/soap/SoapX509Token.kt",
                "internal/soap/SoapX509TokenSelection.kt",
                "kotlinxmlsigner/internal/signature/SamlVerificationContract.kt",
                "kotlinxmlsigner/internal/signature/VerificationEngineContract.kt",
                "kotlinxmlsigner/internal/soap/SoapSwaContract.kt",
                "kotlinxmlsigner/internal/soap/SoapVerificationContract.kt",
            )
        }
        if (layer == xmlCanonicalization || validatesReferences) {
            kotlin.include("CanonicalXmlVersion.kt", "XmlCanonicalizer.kt", "internal/c14n/**/*.kt")
        }
        if (layer == xmlCanonicalization) {
            kotlin.include("internal/collections/**/*.kt")
            kotlin.srcDir("src/xmlCanonicalization/kotlin")
            kotlin.include("kotlinxmlsigner/verification/CanonicalOrderingContract.kt")
        }
    }
    dependencies {
        if (layer != xmlModel) {
            add(layer.implementationConfigurationName, project(":xmlutil-core-jvm"))
        }
        add(layer.implementationConfigurationName, libs.coroutines.core)
    }
}

// Keep creation accounting independent of XML parsing, JCA and the platform key type.
val xmlCreationLedgers = sourceSets.create("xmlCreationLedgers")

kotlin.sourceSets.named(xmlCreationLedgers.name) {
    kotlin.srcDir(xmlSourceRoot)
    kotlin.include(
        "CanonicalXmlVersion.kt",
        "internal/c14n/CanonicalSelectionOptions.kt",
        "internal/creation/AppendCanonicalLedger.kt",
        "internal/creation/CreationCanonicalBudget.kt",
        "internal/signature/CreationOperations.kt",
        "internal/signature/ReferenceDigestMatcher.kt",
        "internal/signature/SignatureAlgorithms.kt",
        "internal/signature/SignatureMethod.kt",
        "internal/signature/SignatureRejection.kt",
        "internal/signature/VerificationOperations.kt",
        "kotlinxmlsigner/internal/creation/CanonicalLedgerContract.kt",
    )
}

val checkXmlCreationLedgers =
    tasks.register<JavaExec>("checkXmlCreationLedgers") {
        group = "verification"
        description = "Check creation charges, append reservations and SignedInfo capture."
        classpath = xmlCreationLedgers.runtimeClasspath
        mainClass.set("kotlinxmlsigner.internal.creation.CanonicalLedgerContractKt")
    }

// Keep the namespace grammar independently executable with the Kotlin standard library alone.
val xmlNamespace = sourceSets.create("xmlNamespace")

kotlin.sourceSets.named(xmlNamespace.name) {
    kotlin.srcDir(xmlFoundationRoot)
    kotlin.include(
        "internal/xml/XmlNamespaceUri.kt",
        "internal/xml/XmlNamespaceAddress.kt",
        "kotlinxmlsigner/internal/xml/NamespaceUriContract.kt",
    )
}

val checkNamespaceUris =
    tasks.register<JavaExec>("checkNamespaceUris") {
        group = "verification"
        description = "Check absolute namespace syntax without the XML parser or Android runtime."
        classpath = xmlNamespace.runtimeClasspath
        mainClass.set("kotlinxmlsigner.internal.xml.NamespaceUriContractKt")
    }

val checkXmlModel =
    tasks.register<JavaExec>("checkXmlModel") {
        group = "verification"
        description = "Build XML documents from borrowed element data without the parser."
        classpath = xmlModel.runtimeClasspath
        mainClass.set("kotlinxmlsigner.internal.xml.XmlDocumentBuilderContractKt")
        doFirst {
            check(classpath.files.none { it.name.startsWith("xmlutil-") }) {
                "The XML model must compile and run without xmlutil."
            }
        }
    }

val xmlFoundationSources = kotlin.sourceSets.getByName(xmlFoundation.name).kotlin
val checkXmlFoundation =
    tasks.register("checkXmlFoundation") {
        group = "verification"
        description = "Compile the XML foundation independently of reference and signature code."
        val compilation = tasks.named<KotlinJvmCompile>(xmlFoundation.getCompileTaskName("kotlin"))
        val classes = compilation.flatMap { it.destinationDirectory }
        dependsOn(compilation)
        inputs.dir(classes)
        inputs.files(coreKotlinRoots)
        doLast {
            val foundation =
                coreSourceInventory().values.filter { it.startsWith(coreFoundationKotlin) }
            val misplaced = rootProject.fileTree(xmlSourceRoot) { include(xmlFoundationIncludes) }
            check(misplaced.isEmpty) {
                "XML foundation sources must live under $coreFoundationKotlin: ${misplaced.files}"
            }
            check(xmlFoundationSources.files == foundation.toSet()) {
                "The isolated XML compilation must cover exactly the XML foundation sources."
            }
            val internalRoot = classes.get().dir("kotlinxmlsigner/internal")
            val xml = internalRoot.dir("xml")
            for (name in
                listOf(
                    "SecureXmlReader",
                    "XmlDocumentBuilder",
                    "XmlElementCursor",
                    "XmlIdIndex",
                    "XmlIdRegistry",
                    "XmlNamespaceAddressKt",
                    "XmlNamespaceUriKt",
                    "XmlSnapshotNormalization",
                    "XmlSnapshotBuilder",
                    "XmlSnapshotSource",
                    "XmlSnapshotView",
                    "XmlSnapshotPositionsKt",
                    "XmlSnapshotWireBudget",
                    "XmlUtf8BytesKt",
                )) {
                check(xml.file("$name.class").asFile.isFile) {
                    "Missing XML foundation class $name."
                }
            }
            check(
                !internalRoot.dir("reference").asFile.exists() &&
                    !xml.file("XmlSnapshot.class").asFile.exists() &&
                    !xml.file("XmlIdPolicy.class").asFile.exists(),
            ) {
                "Reference policy and assembly must remain outside the XML foundation."
            }
        }
    }

val referenceSources = kotlin.sourceSets.getByName(xmlReferences.name).kotlin
val checkXmlReferences =
    tasks.register("checkXmlReferences") {
        group = "verification"
        description = "Compile XML reference selection independently of signature and profile code."
        val compilation = tasks.named<KotlinJvmCompile>(xmlReferences.getCompileTaskName("kotlin"))
        val classes = compilation.flatMap { it.destinationDirectory }
        dependsOn(compilation)
        inputs.dir(classes)
        doLast {
            val internalRoot = classes.get().dir("kotlinxmlsigner/internal")
            val reference = internalRoot.dir("reference")
            check(
                referenceSources.files.none {
                    it.startsWith(xmlSourceRoot.resolve("internal/c14n"))
                },
            ) {
                "The reference source set must exclude canonicalization sources."
            }
            check(internalRoot.dir("c14n").asFileTree.isEmpty) {
                "Canonicalization must remain outside the reference compilation."
            }
            for (name in
                listOf("XmlSnapshot", "XmlIdPolicy", "XmlReferenceUri", "XmlReferenceSelection")) {
                check(reference.file("$name.class").asFile.isFile) {
                    "Missing XML reference class $name."
                }
            }
        }
    }

val checkXmlTransforms =
    tasks.register<JavaExec>("checkXmlTransforms") {
        group = "verification"
        description = "Verify XML transforms independently of canonicalization and signatures."
        val compilation = tasks.named<KotlinJvmCompile>(xmlTransforms.getCompileTaskName("kotlin"))
        val classes = compilation.flatMap { it.destinationDirectory }
        dependsOn(compilation)
        classpath = xmlTransforms.runtimeClasspath
        mainClass.set("kotlinxmlsigner.verification.XPathAncestorContractKt")
        doFirst {
            val internalRoot = classes.get().dir("kotlinxmlsigner/internal")
            val transform = internalRoot.dir("transform")
            for (name in
                listOf(
                    "BoundedBooleanXPathFilter",
                    "BoundedXPathRootSelector",
                    "OrderedXPathSubtreeFilter",
                    "EnvelopedSignatureTransform",
                    "SelectedTextKt",
                )) {
                check(transform.file("$name.class").asFile.isFile) {
                    "Missing XML transform class $name."
                }
            }
            check(
                !internalRoot.dir("signature").asFile.exists() &&
                    !internalRoot.dir("c14n").asFile.exists(),
            ) {
                "Signature and canonicalization code must remain outside XML transforms."
            }
        }
    }

val canonicalSources = kotlin.sourceSets.getByName(xmlCanonicalization.name).kotlin
val checkXmlCanonicalization =
    tasks.register<JavaExec>("checkXmlCanonicalization") {
        group = "verification"
        description = "Verify canonical XML without references, signatures or profiles."
        val compilation =
            tasks.named<KotlinJvmCompile>(xmlCanonicalization.getCompileTaskName("kotlin"))
        val classes = compilation.flatMap { it.destinationDirectory }
        doFirst {
            val internalRoot = classes.get().dir("kotlinxmlsigner/internal")
            check(
                canonicalSources.files.none {
                    it.startsWith(xmlSourceRoot.resolve("internal/reference"))
                },
            ) {
                "The canonical XML source set must exclude reference sources."
            }
            check(internalRoot.file("c14n/CanonicalSelectionWriter.class").asFile.isFile)
            check(internalRoot.file("c14n/CanonicalProjectionCollector.class").asFile.isFile)
            check(internalRoot.dir("reference").asFileTree.isEmpty) {
                "Reference resolution must remain outside the canonical XML compilation."
            }
        }
        classpath = xmlCanonicalization.runtimeClasspath
        mainClass.set("kotlinxmlsigner.verification.CanonicalOrderingContractKt")
    }

val checkXmlSignatureGrammar =
    tasks.register<JavaExec>("checkXmlSignatureGrammar") {
        group = "verification"
        description = "Check XML signature descriptors and rejection order without provider code."
        classpath = xmlSignatureGrammar.runtimeClasspath
        mainClass.set("kotlinxmlsigner.verification.SignatureGrammarContractKt")
    }

val checkXmlReferenceDigest =
    tasks.register<JavaExec>("checkXmlReferenceDigest") {
        group = "verification"
        description = "Check reference bytes and projection admission without a key or provider."
        classpath = xmlReferenceDigest.runtimeClasspath
        mainClass.set("kotlinxmlsigner.verification.digest.ReferenceDigestContractKt")
    }

val checkXmlManifest =
    tasks.register<JavaExec>("checkXmlManifest") {
        group = "verification"
        description = "Check Manifest ownership, traversal limits and typed rejection paths."
        classpath = xmlManifest.runtimeClasspath
        mainClass.set("kotlinxmlsigner.verification.manifest.ManifestGraphContractKt")
    }

val checkXmlVerificationEngine =
    tasks.register<JavaExec>("checkXmlVerificationEngine") {
        group = "verification"
        description =
            "Check key selection, signature order, cancellation and authenticated projections."
        classpath = xmlVerificationEngine.runtimeClasspath
        mainClass.set("kotlinxmlsigner.internal.signature.VerificationEngineContractKt")
    }

val checkXmlCreationCompletion =
    tasks.register<JavaExec>("checkXmlCreationCompletion") {
        group = "verification"
        description = "Check signing preflight, serialized verification and final XML admission."
        classpath = xmlCreationCompletion.runtimeClasspath
        mainClass.set("kotlinxmlsigner.internal.creation.CreationCompletionContractKt")
    }

// Use one registry for lifecycle checks and their independence from packaged Android callers.
val isolatedXmlChecks =
    listOf(
        checkXmlModel,
        checkXmlFoundation,
        checkXmlReferences,
        checkXmlTransforms,
        checkXmlCanonicalization,
        checkXmlSignatureGrammar,
        checkXmlReferenceDigest,
        checkXmlManifest,
        checkXmlVerificationEngine,
        checkXmlCreationLedgers,
        checkXmlCreationCompletion,
        checkNamespaceUris,
    )
val isolatedXmlCheckNames = isolatedXmlChecks.mapTo(mutableSetOf()) { it.name }

tasks.named("check") { dependsOn(isolatedXmlChecks) }

// Development callers consume the actual Android artifact rather than core source copies.
val exportPackagedInputs = ":core:exportVerificationArtifacts"
val coreVerificationPrefix = rootProject.extra["coreVerificationPrefix"] as String
val odfCreationShape =
    "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinfOdfCreation"
val packagedHostRoot =
    rootProject.layout.buildDirectory.dir("${coreVerificationPrefix}verification-artifacts")
val packagedArtifactManifest =
    rootProject.layout.buildDirectory.file(
        "${coreVerificationPrefix}reports/verification/android-consumer-artifacts.json",
    )
val packagedProductClasses =
    layout.buildDirectory.dir("${coreVerificationPrefix}packaged-product-classes")
val packagedCoreJar = packagedHostRoot.map { it.file("core/classes.jar") }
val packagedRuntimeJars =
    files(
            rootProject.fileTree(
                packagedHostRoot.map { it.dir("runtime") },
            ) {
                include("*.jar")
            },
        )
        .builtBy(exportPackagedInputs)

// Exercise the real XMLDSig entry point and its platform dependencies without XAdES profiles.
// Only external runtime JARs may supply symbols to this host compilation.
val signatureConsumer = sourceSets.create("signatureConsumer")

signatureConsumer.compileClasspath = packagedRuntimeJars

kotlin.sourceSets.named(signatureConsumer.name) {
    kotlin.setSrcDirs(listOf(xmlFoundationRoot, xmlSourceRoot, "src/signatureConsumer/kotlin"))
    kotlin.include(xmlFoundationIncludes)
    kotlin.include(
        "internal/c14n/**/*.kt",
        "internal/collections/**/*.kt",
        "internal/detached/**/*.kt",
        "internal/payload/**/*.kt",
        "internal/reference/**/*.kt",
        "internal/saml/**/*.kt",
        "internal/signature/**/*.kt",
        "internal/signatureapi/**/*.kt",
        "internal/signatureinput/**/*.kt",
        "internal/time/ClassicReferenceTime.kt",
        "internal/time/XmlInstant.kt",
        "internal/transform/**/*.kt",
        "CanonicalXmlVersion.kt",
        "XmlCanonicalValues.kt",
        "XmlCanonicalXmlContext.kt",
        "XmlDetachedResourceLimits.kt",
        "XmlDetachedResourceResolver.kt",
        "XmlDetachedSignatureOptions.kt",
        "XmlDetachedSignatureResults.kt",
        "XmlElementLocation.kt",
        "XmlEnvelopedSignatureOptions.kt",
        "XmlEnvelopingSignatureOptions.kt",
        "XmlExpandedName.kt",
        "XmlOwningSignatureExclusion.kt",
        "XmlPayloadComments.kt",
        "XmlPayloadElement.kt",
        "XmlPayloadReadException.kt",
        "XmlPayloadRequirement.kt",
        "XmlProtectedOctets.kt",
        "XmlProtectedPayload.kt",
        "XmlRequiredNamespaceBinding.kt",
        "XmlSamlAssertionTrust.kt",
        "XmlSamlAssertionVerification.kt",
        "XmlSamlMetadataEntitySelection.kt",
        "XmlSamlResponseTrust.kt",
        "XmlSamlResponseVerification.kt",
        "XmlSignatureCreation.kt",
        "XmlSignatureFailure.kt",
        "XmlSignatureIdPolicy.kt",
        "XmlSignatureLimits.kt",
        "XmlSignatureManifest.kt",
        "XmlSignatureManifestPolicy.kt",
        "XmlSignatureReceiptLimits.kt",
        "XmlSignatureReceiptRejection.kt",
        "XmlSignatureReferenceLimits.kt",
        "XmlSignatureReferenceRejection.kt",
        "XmlSignatureReferenceResult.kt",
        "XmlSignatureRejection.kt",
        "XmlSignatureRsaPolicy.kt",
        "XmlSignatureSelection.kt",
        "XmlSignatureStates.kt",
        "XmlSignatureVerification.kt",
        "XmlSignatureVerifier.kt",
        "kotlinxmlsigner/verification/OpaqueKeyConsumer.kt",
    )
}

val signatureConsumerSources = kotlin.sourceSets.getByName(signatureConsumer.name).kotlin
val checkSignatureConsumer =
    tasks.register("checkSignatureConsumer") {
        group = "verification"
        description = "Compile the XML signature verifier independently of XAdES profiles."
        val compilation =
            tasks.named<KotlinJvmCompile>(signatureConsumer.getCompileTaskName("kotlin"))
        val classes = compilation.flatMap { it.destinationDirectory }
        dependsOn(compilation)
        inputs.dir(classes)
        inputs.files(signatureConsumerSources, compilation.map { it.libraries })
        doLast {
            check(
                signatureConsumerSources.files.none {
                    it.startsWith(xmlSourceRoot.resolve("internal/xades"))
                },
            ) {
                "XAdES profile sources must remain outside the XML signature verifier."
            }
            val libraries = compilation.get().libraries.files
            check(libraries == packagedRuntimeJars.files && libraries.isNotEmpty()) {
                "The XML signature compiler must receive only the exported runtime libraries."
            }
            for (library in libraries) {
                JarFile(library).use { jar ->
                    check(
                        jar.entries().asSequence().none { it.name.startsWith("kotlinxmlsigner/") },
                    ) {
                        "Product classes on the isolated verification classpath: $library"
                    }
                }
            }
            val output = classes.get().dir("kotlinxmlsigner")
            for (name in
                listOf(
                    "XmlSignatureVerifier",
                    "verification/OpaqueKeyConsumer",
                    "internal/signatureapi/SignatureVerificationOperation",
                    "internal/signatureapi/SignatureVerificationInputs",
                    "internal/signatureapi/SignatureLocationLookup",
                    "internal/signatureapi/SignatureVerificationSelection",
                    "internal/signatureapi/SignatureVerificationOptions",
                    "internal/signatureapi/SignaturePayloadAdmission",
                )) {
                check(output.file("$name.class").asFile.isFile) { "Missing signature class $name." }
            }
            check(output.dir("internal/xades").asFileTree.isEmpty)
            check(!output.file("XadesVerificationDispatch.class").asFile.exists())
        }
    }

tasks.named("check") { dependsOn(checkSignatureConsumer) }

val opcCoverageScopePin = providers.gradleProperty("coreVerificationScopeSha256").orNull
val opcCoverageScope = opcCoverageScopePin?.let { expected ->
    check(coreVerificationPrefix.isNotEmpty() && Regex("[a-f0-9]{64}").matches(expected)) {
        "An OPC scope requires a numbered core verification attempt and a SHA-256 pin."
    }
    val receipt =
        rootProject.layout.buildDirectory
            .file("${coreVerificationPrefix}scope/scope.json")
            .get()
            .asFile
    check(receipt.isFile && coverageSha(receipt) == expected) { "OPC coverage scope changed." }
    val scope = JsonSlurper().parse(receipt) as Map<*, *>
    check(
        scope["schema"] == "opc-core-coverage-scope-v1" &&
            scope["scope"] == "OpcCore" &&
            "core-verification/${scope["attempt"]}/" == coreVerificationPrefix,
    ) {
        "OPC coverage scope does not match the selected attempt."
    }
    val productShapeFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("productShape", ignoreCase = true)
        }
    val fiscalProductShapes =
        setOf(
            "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4",
            "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4Nfcom",
            "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDps",
            "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial",
            "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf",
            odfCreationShape,
        )
    val asicProductShapes = setOf("OpcManifestsXadesSamlSoapPinnedOdfAsic") + fiscalProductShapes
    val pinnedSoapShapes =
        setOf(
            "OpcManifestsXadesSamlSoapPinned",
            "OpcManifestsXadesSamlSoapPinnedOdf",
        ) + asicProductShapes
    val samlShapes = setOf("OpcManifestsXadesSaml") + pinnedSoapShapes
    val manifestShapes = setOf("OpcManifests", "OpcManifestsXades") + samlShapes
    check(
        productShapeFields.isEmpty() ||
            productShapeFields == listOf("productShape") &&
                scope["productShape"] in setOf("OpcCore", "OpcTransforms") + manifestShapes,
    ) {
        "Unsupported OPC coverage product shape."
    }
    val workloadFields =
        scope.keys.filterIsInstance<String>().filter { it.equals("workload", ignoreCase = true) }
    val publicTransforms = workloadFields.isNotEmpty()
    val publicManifest = scope["workload"] == "OpcSupplementalWithTransformsCertificateAndManifest"
    val positiveFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("publicOpcPositive", ignoreCase = true)
        }
    val publicOpcPositive = positiveFields.isNotEmpty()
    check(
        !publicOpcPositive ||
            positiveFields == listOf("publicOpcPositive") &&
                scope["publicOpcPositive"] == true &&
                publicManifest &&
                scope["productShape"] in (setOf("OpcManifestsXades") + samlShapes),
    ) {
        "Unsupported OPC interoperability workload."
    }
    val xadesFields =
        scope.keys.filterIsInstance<String>().filter { it.equals("publicXades", ignoreCase = true) }
    val publicXades = xadesFields.isNotEmpty()
    check(
        publicXades == (scope["productShape"] in samlShapes) &&
            (!publicXades ||
                xadesFields == listOf("publicXades") &&
                    scope["publicXades"] == true &&
                    publicOpcPositive),
    ) {
        "Unsupported public XAdES workload."
    }
    val samlFields =
        scope.keys.filterIsInstance<String>().filter { it.equals("publicSaml", ignoreCase = true) }
    val publicSaml = samlFields.isNotEmpty()
    check(
        !publicSaml ||
            samlFields == listOf("publicSaml") && scope["publicSaml"] == true && publicXades,
    ) {
        "Unsupported public SAML workload."
    }
    val branchFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("publicOpcBranches", ignoreCase = true)
        }
    val publicOpcBranches = branchFields.isNotEmpty()
    check(
        !publicOpcBranches ||
            branchFields == listOf("publicOpcBranches") &&
                scope["publicOpcBranches"] == true &&
                publicSaml,
    ) {
        "Unsupported public OPC branch workload."
    }
    val soapFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("publicSoapArtMatrix", ignoreCase = true)
        }
    val publicSoapArtMatrix = soapFields.isNotEmpty()
    check(
        !publicSoapArtMatrix ||
            soapFields == listOf("publicSoapArtMatrix") &&
                scope["publicSoapArtMatrix"] == true &&
                publicOpcBranches &&
                scope["productShape"] in pinnedSoapShapes,
    ) {
        "Unsupported public SOAP ART matrix workload."
    }
    val pilotFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("publicProfilePilots", ignoreCase = true)
        }
    val publicProfilePilots = pilotFields.isNotEmpty()
    check(
        !publicProfilePilots ||
            pilotFields == listOf("publicProfilePilots") &&
                scope["publicProfilePilots"] == true &&
                publicSoapArtMatrix,
    ) {
        "Unsupported public profile pilots workload."
    }
    val signatureLimitFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("internalSignatureLimits", ignoreCase = true)
        }
    val internalSignatureLimits = signatureLimitFields.isNotEmpty()
    check(
        !internalSignatureLimits ||
            signatureLimitFields == listOf("internalSignatureLimits") &&
                scope["internalSignatureLimits"] == true &&
                publicProfilePilots,
    ) {
        "Unsupported internal signature constructor workload."
    }
    val asicHostFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("publicAsicHost", ignoreCase = true)
        }
    val publicAsicHost = asicHostFields.isNotEmpty()
    check(
        !publicAsicHost ||
            asicHostFields == listOf("publicAsicHost") &&
                scope["publicAsicHost"] == true &&
                internalSignatureLimits &&
                scope["productShape"] in asicProductShapes,
    ) {
        "Unsupported ASiC public host workload."
    }
    val soapTokenFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("publicSoapTokenSelection", ignoreCase = true)
        }
    val publicSoapTokenSelection = soapTokenFields.isNotEmpty()
    check(
        !publicSoapTokenSelection ||
            soapTokenFields == listOf("publicSoapTokenSelection") &&
                scope["publicSoapTokenSelection"] == true &&
                internalSignatureLimits,
    ) {
        "Unsupported public SOAP token selection workload."
    }
    val publicCertificate =
        publicManifest || scope["workload"] == "OpcSupplementalWithTransformsAndCertificate"
    val compatibleShapes = if (publicManifest) manifestShapes else setOf("OpcTransforms")
    check(
        !publicTransforms ||
            workloadFields == listOf("workload") &&
                (scope["workload"] == "OpcSupplementalWithTransforms" || publicCertificate) &&
                scope["productShape"] in compatibleShapes,
    ) {
        "Unsupported OPC coverage workload."
    }
    check(publicManifest || scope["productShape"] !in manifestShapes) {
        "The Manifest workload is required."
    }
    val fiscalFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("fiscalExpandedBinding", ignoreCase = true)
        }
    val fiscalExpanded = fiscalFields.isNotEmpty()
    check(
        !fiscalExpanded ||
            fiscalFields == listOf("fiscalExpandedBinding") &&
                scope["fiscalExpandedBinding"] is Map<*, *> &&
                publicAsicHost &&
                publicSoapTokenSelection &&
                scope["productShape"] in fiscalProductShapes,
    ) {
        "Fiscal collector requires the explicit private binding and the combined, cumulative scope."
    }
    val as4OdfFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("as4OdfBinding", ignoreCase = true)
        }
    val as4Odf = as4OdfFields.isNotEmpty()
    check(
        !as4Odf ||
            as4OdfFields == listOf("as4OdfBinding") &&
                fiscalExpanded &&
                scope["as4OdfBinding"] is Map<*, *>,
    ) {
        "AS4/ODF admission requires the cumulative fiscal scope with the explicit private binding."
    }
    val dpsFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("dpsPublicBinding", ignoreCase = true)
        }
    val dpsPublic = dpsFields.isNotEmpty()
    val dpsBoundary =
        dpsPublic &&
            scope["productShape"] in
                setOf(
                    "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial",
                    "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf",
                    odfCreationShape,
                )
    check(
        !dpsPublic ||
            dpsFields == listOf("dpsPublicBinding") &&
                fiscalExpanded &&
                (scope["productShape"] ==
                    "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDps" || dpsBoundary) &&
                scope["dpsPublicBinding"] is Map<*, *>,
    ) {
        "DPS public coverage scope differs."
    }
    val dpsCases = (if (dpsPublic) 32 else 0) + if (dpsBoundary) 32 else 0
    val dpsSources = (if (dpsPublic) 2 else 0) + if (dpsBoundary) 1 else 0
    val esocialFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("esocialPublicBinding", ignoreCase = true)
        }
    val esocialPublic = esocialFields.isNotEmpty()
    check(
        !esocialPublic ||
            esocialFields == listOf("esocialPublicBinding") &&
                fiscalExpanded &&
                scope["productShape"] in
                    setOf(
                        "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial",
                        "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf",
                        odfCreationShape,
                    ) &&
                scope["esocialPublicBinding"] is Map<*, *>,
    ) {
        "eSocial public coverage scope differs."
    }
    val esocialCases = if (esocialPublic) 27 else 0
    val esocialSources = if (esocialPublic) 2 else 0
    val reinfFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("reinfPublicBinding", ignoreCase = true)
        }
    val reinfPublic = reinfFields.isNotEmpty()
    check(
        !reinfPublic ||
            reinfFields == listOf("reinfPublicBinding") &&
                fiscalExpanded &&
                scope["productShape"] in
                    setOf(
                        "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf",
                        odfCreationShape,
                    ) &&
                scope["reinfPublicBinding"] is Map<*, *>,
    ) {
        "Reinf R-1000 public coverage scope differs."
    }
    val reinfCases = if (reinfPublic) 20 else 0
    val reinfSources = if (reinfPublic) 2 else 0
    val odfCreationFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("odfCreationBinding", ignoreCase = true)
        }
    val odfCreation = scope["productShape"] == odfCreationShape
    check(
        if (odfCreation) {
            odfCreationFields == listOf("odfCreationBinding") &&
                scope["odfCreationBinding"] is Map<*, *> &&
                dpsBoundary &&
                esocialPublic &&
                reinfPublic &&
                !as4Odf
        } else {
            odfCreationFields.isEmpty()
        },
    ) {
        "ODF creation coverage requires the exact cumulative product and private binding."
    }
    val odfReadFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("odfReadBinding", ignoreCase = true)
        }
    val odfRead = odfReadFields.isNotEmpty()
    require(
        !odfRead ||
            odfReadFields == listOf("odfReadBinding") &&
                odfCreation &&
                !as4Odf &&
                scope["odfReadBinding"] is Map<*, *>,
    ) {
        "ODF reading requires the ODF creation scope and excludes the combined AS4/ODF binding."
    }
    val as4OrdinaryFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("as4OrdinaryBinding", ignoreCase = true)
        }
    val as4Ordinary = as4OrdinaryFields.isNotEmpty()
    require(
        !as4Ordinary ||
            as4OrdinaryFields == listOf("as4OrdinaryBinding") &&
                odfCreation &&
                !as4Odf &&
                scope["as4OrdinaryBinding"] is Map<*, *>,
    ) {
        "Ordinary AS4 verification requires the cumulative ODF creation product and a separate binding."
    }
    val fiscalStandaloneFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("fiscalStandaloneBinding", ignoreCase = true)
        }
    val fiscalStandalone = fiscalStandaloneFields.isNotEmpty()
    require(
        !fiscalStandalone ||
            fiscalStandaloneFields == listOf("fiscalStandaloneBinding") &&
                odfCreation &&
                fiscalExpanded &&
                scope["fiscalStandaloneBinding"] is Map<*, *>,
    ) {
        "Standalone fiscal verification requires the cumulative ODF creation product and a separate binding."
    }
    val canonicalWireFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("canonicalWireDefaults", ignoreCase = true)
        }
    val canonicalWireDefaults = canonicalWireFields.isNotEmpty()
    require(
        !canonicalWireDefaults ||
            canonicalWireFields == listOf("canonicalWireDefaults") &&
                scope["canonicalWireDefaults"] == true &&
                fiscalStandalone &&
                as4Ordinary &&
                odfRead,
    ) {
        "Canonical wire defaults require the cumulative AS4, ODF and fiscal scope."
    }
    val soapPolicyFields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("soapPublicPolicy", ignoreCase = true)
        }
    val soapPublicPolicy = soapPolicyFields.isNotEmpty()
    require(
        !soapPublicPolicy ||
            soapPolicyFields == listOf("soapPublicPolicy") &&
                scope["soapPublicPolicy"] == true &&
                publicSoapArtMatrix &&
                odfCreation,
    ) {
        "SOAP public policy requires the exact 323-source product and the SOAP ART fixture catalog."
    }
    val fiscalProfile076Fields =
        scope.keys.filterIsInstance<String>().filter {
            it.equals("fiscalProfile076Binding", ignoreCase = true)
        }
    val fiscalProfile076 = fiscalProfile076Fields.isNotEmpty()
    require(
        !fiscalProfile076 ||
            fiscalProfile076Fields == listOf("fiscalProfile076Binding") &&
                soapPublicPolicy &&
                canonicalWireDefaults &&
                fiscalStandalone &&
                publicAsicHost &&
                publicSoapTokenSelection &&
                scope["fiscalProfile076Binding"] is Map<*, *>,
    ) {
        "Fiscal 076 requires the exact cumulative ASiC, SOAP and fiscal scope and a binding."
    }
    val odfCreationCases = if (odfCreation) 8 else 0
    val odfCreationSources = if (odfCreation) 2 else 0
    val cases = scope["casesPerEngine"] as? Int ?: error("Invalid OPC coverage case count.")
    val soapTokenCases = if (publicSoapTokenSelection) 12 else 0
    val soapTokenSources = if (publicSoapTokenSelection) 1 else 0
    val sources =
        if (publicAsicHost) {
            check(
                cases ==
                    2568 +
                        soapTokenCases +
                        (if (fiscalExpanded) 225 else 0) +
                        (if (as4Odf) 54 else 0) +
                        (if (as4Ordinary) 20 else 0) +
                        (if (fiscalStandalone) 126 else 0) +
                        (if (canonicalWireDefaults) 7 else 0) +
                        (if (soapPublicPolicy) 9 else 0) +
                        (if (fiscalProfile076) 11 else 0) +
                        dpsCases +
                        esocialCases +
                        reinfCases +
                        odfCreationCases +
                        (if (odfRead) 32 else 0),
            ) {
                "ASiC public host case count differs."
            }
            299 +
                soapTokenSources +
                (if (fiscalExpanded) 15 else 0) +
                (if (as4Odf) 7 else 0) +
                (if (as4Ordinary) 4 else 0) +
                (if (fiscalStandalone) 10 else 0) +
                (if (canonicalWireDefaults) 1 else 0) +
                (if (soapPublicPolicy) 1 else 0) +
                (if (fiscalProfile076) 3 else 0) +
                dpsSources +
                esocialSources +
                reinfSources +
                odfCreationSources +
                (if (odfRead) 3 else 0)
        } else if (internalSignatureLimits) {
            check(cases == 2555 + soapTokenCases) {
                "Internal signature constructor case count differs."
            }
            296 + soapTokenSources
        } else if (publicProfilePilots) {
            check(cases == 2543) { "Public profile pilot case count differs." }
            295
        } else if (publicSoapArtMatrix) {
            check(cases == 2513) { "Public SOAP ART matrix case count differs." }
            290
        } else if (publicOpcBranches) {
            check(cases == 2448) { "Public OPC branch case count differs." }
            284
        } else if (publicManifest) {
            check(
                cases ==
                    if (publicSaml) 2420
                    else if (publicXades) 2409 else if (publicOpcPositive) 2359 else 2355,
            ) {
                "Public Manifest case count differs."
            }
            if (publicSaml) 283 else if (publicXades) 280 else if (publicOpcPositive) 276 else 275
        } else if (publicCertificate) {
            check(cases == 2331) { "OPC certificate case count differs." }
            272
        } else if (publicTransforms) {
            check(cases == 2306) { "Public transform case count differs." }
            270
        } else {
            when (cases) {
                2222 -> 259
                2242 -> 260
                2288 -> 264
                else -> error("Unsupported OPC coverage case count.")
            }
        }
    val groups =
        when {
            publicAsicHost && publicSoapTokenSelection ->
                (if (as4Odf) 62 else if (fiscalExpanded) 56 else 55) +
                    (if (as4Ordinary) 2 else 0) +
                    (if (fiscalStandalone) 5 else 0) +
                    (if (canonicalWireDefaults) 1 else 0) +
                    (if (soapPublicPolicy) 1 else 0) +
                    (if (fiscalProfile076) 1 else 0) +
                    (if (dpsPublic) 1 else 0) +
                    (if (esocialPublic) 1 else 0) +
                    (if (reinfPublic) 1 else 0) +
                    (if (odfCreation) 1 else 0) +
                    (if (odfRead) 4 else 0)
            publicAsicHost || publicSoapTokenSelection -> 54
            internalSignatureLimits -> 53
            publicProfilePilots -> 52
            publicSoapArtMatrix -> 49
            publicOpcBranches -> 48
            publicSaml -> 47
            publicXades -> 46
            publicOpcPositive -> 42
            publicManifest -> 41
            publicCertificate -> 40
            publicTransforms -> 39
            else -> 38
        }
    check(
        scope["groupsPerEngine"] == groups &&
            scope["expectedPassingCasesPerEngine"] == cases - 19 &&
            scope["sourceMemberships"] == sources + 4 &&
            scope["sources"] == sources &&
            scope["qualified"] == false,
    ) {
        "Unsupported OPC coverage source and case counts."
    }
    receipt to scope
}

fun selectedCoreCoverageInput(key: String, filename: String): RegularFile {
    val scope =
        opcCoverageScope?.second ?: return layout.projectDirectory.file("test-inputs/$filename")
    val selected =
        rootProject.layout.buildDirectory.file("${coreVerificationPrefix}scope/$filename").get()
    val record = scope[key] as? Map<*, *> ?: error("Missing OPC scope record for $filename.")
    val file = selected.asFile
    check(
        file == File(record["path"] as String) &&
            file.isFile &&
            file.length() == (record["bytes"] as Number).toLong() &&
            coverageSha(file) == record["sha256"],
    ) {
        "OPC coverage scope input differs: $filename."
    }
    return selected
}

val sourceManifestFile = selectedCoreCoverageInput("sourceManifest", "source-manifest.json")
val coreRegistryFile = selectedCoreCoverageInput("registry", "registry.json")
val opcPublicCallerOutput = opcCoverageScope?.let {
    layout.buildDirectory.dir("${coreVerificationPrefix}classes/kotlin/publicConsumer")
}
val curatedSourceRecords =
    (JsonSlurper().parse(sourceManifestFile.asFile) as Map<*, *>)["sources"] as? List<*>
        ?: error("Curated caller source manifest is absent.")
val poolSourceSets =
    linkedMapOf(
        "internal" to sourceSets.main.get(),
        "public" to sourceSets.create("publicConsumer"),
        "ecdsa-codec" to sourceSets.create("ecdsaCodec"),
        "ecdsa-engine-paired" to sourceSets.create("ecdsaEngine"),
    )
val allCallerOutputs = files(poolSourceSets.values.map { it.output })
val packagedCallerRuntime = files(allCallerOutputs, packagedCoreJar, packagedRuntimeJars)

val as4OdfCollector = opcCoverageScope?.second?.get("as4OdfBinding") != null
val as4OrdinaryCollector = opcCoverageScope?.second?.get("as4OrdinaryBinding") != null
val as4PoolsEnabled = as4OdfCollector || as4OrdinaryCollector
val odfReadCollector = opcCoverageScope?.second?.get("odfReadBinding") != null
val fiscalStandaloneCollector = opcCoverageScope?.second?.get("fiscalStandaloneBinding") != null
val fiscalProfile076Collector = opcCoverageScope?.second?.get("fiscalProfile076Binding") != null

for ((pool, sourceSet) in poolSourceSets) {
    val records = curatedSourceRecords.map { it as Map<*, *> }.filter { it["pool"] == pool }
    check(records.isNotEmpty()) { "Curated caller pool is empty." }
    val sourceRoots =
        when {
            pool == "internal" && opcCoverageScope?.second?.get("fiscalExpandedBinding") != null ->
                listOf("src/main/kotlin", "src/fiscalinternal/kotlin") +
                    if (as4OdfCollector || odfReadCollector) listOf("src/odfinternal/kotlin")
                    else emptyList()
            pool != "public" || opcCoverageScope == null -> listOf("src/main/kotlin")
            fiscalStandaloneCollector ||
                opcCoverageScope.second["soapPublicPolicy"] == true ||
                opcCoverageScope.second["casesPerEngine"] in
                    setOf(
                        2288,
                        2306,
                        2331,
                        2355,
                        2359,
                        2409,
                        2420,
                        2448,
                        2513,
                        2543,
                        2555,
                        2564,
                        2567,
                        2576,
                        2801,
                        2855,
                        2833,
                        2887,
                        2828,
                        2882,
                        2865,
                        2919,
                        2892,
                        2946,
                        2821,
                        2875,
                        2885,
                        2939,
                        2848,
                        2902,
                        2912,
                        2920,
                        2940,
                        2952,
                        2966,
                        2972,
                    ) ->
                listOf(
                    "src/main/kotlin",
                    "src/opc/kotlin",
                    "src/opcexpanded/kotlin",
                    "src/opcsupplemental/kotlin",
                ) +
                    when (opcCoverageScope.second["workload"]) {
                        "OpcSupplementalWithTransformsCertificateAndManifest" ->
                            buildList {
                                add("src/transformpublic/kotlin")
                                add("src/opccertificate/kotlin")
                                add("src/manifestpublic/kotlin")
                                if (opcCoverageScope.second["publicOpcPositive"] == true) {
                                    add("src/opcpositive/kotlin")
                                }
                                if (opcCoverageScope.second["publicXades"] == true) {
                                    add("src/xadespublic/kotlin")
                                }
                                if (opcCoverageScope.second["publicSaml"] == true) {
                                    add("src/samlpublic/kotlin")
                                }
                                if (opcCoverageScope.second["publicOpcBranches"] == true) {
                                    add("src/opcbranches/kotlin")
                                }
                                if (opcCoverageScope.second["publicSoapArtMatrix"] == true) {
                                    add("src/soapart/kotlin")
                                }
                                if (opcCoverageScope.second["publicProfilePilots"] == true) {
                                    add("src/xpathbounded/kotlin")
                                    add("src/samllayout/kotlin")
                                    add("src/xadestimestamprepresentation/kotlin")
                                }
                                if (opcCoverageScope.second["fiscalExpandedBinding"] != null) {
                                    add("src/fiscalpublic/kotlin")
                                }
                                if (fiscalStandaloneCollector) {
                                    add("src/fiscalstandalone/kotlin")
                                }
                                if (fiscalProfile076Collector) {
                                    add("src/fiscalextension076/kotlin")
                                }
                                if (opcCoverageScope.second["soapPublicPolicy"] == true) {
                                    add("src/soappolicy/kotlin")
                                }
                                if (opcCoverageScope.second["canonicalWireDefaults"] == true) {
                                    add("src/canonicalwire/kotlin")
                                }
                                if (as4PoolsEnabled) {
                                    add("src/as4public/kotlin")
                                }
                                if (as4OdfCollector || odfReadCollector) {
                                    add("src/odfpublic/kotlin")
                                }
                                if (opcCoverageScope.second["dpsPublicBinding"] != null) {
                                    add("src/dpspublic/kotlin")
                                    if (
                                        opcCoverageScope.second["productShape"] in
                                            setOf(
                                                "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocial",
                                                "OpcManifestsXadesSamlSoapPinnedOdfAsicFiscalAs4NfcomDpsEsocialReinf",
                                                odfCreationShape,
                                            )
                                    ) {
                                        add("src/dpsboundary/kotlin")
                                    }
                                }
                                if (opcCoverageScope.second["esocialPublicBinding"] != null) {
                                    add("src/esocialpublic/kotlin")
                                }
                                if (opcCoverageScope.second["reinfPublicBinding"] != null) {
                                    add("src/reinfpublic/kotlin")
                                }
                                if (opcCoverageScope.second["odfCreationBinding"] != null) {
                                    add("src/odfcreationpublic/kotlin")
                                }
                                if (opcCoverageScope.second["publicAsicHost"] == true) {
                                    add("src/asicpublic/kotlin")
                                }
                                if (opcCoverageScope.second["publicSoapTokenSelection"] == true) {
                                    add("src/soaptokenselection/kotlin")
                                }
                            }
                        "OpcSupplementalWithTransformsAndCertificate" ->
                            listOf("src/transformpublic/kotlin", "src/opccertificate/kotlin")
                        "OpcSupplementalWithTransforms" -> listOf("src/transformpublic/kotlin")
                        else -> emptyList()
                    }
            opcCoverageScope.second["casesPerEngine"] == 2242 ->
                listOf("src/main/kotlin", "src/opc/kotlin", "src/opcexpanded/kotlin")
            else -> listOf("src/main/kotlin", "src/opc/kotlin")
        }
    val relativePaths = records.map {
        val path = it["path"] as String
        val prefix = sourceRoots.map { root -> "verification/$root/" }.single(path::startsWith)
        path.removePrefix(prefix)
    }
    kotlin.sourceSets.named(sourceSet.name) {
        kotlin.setSrcDirs(sourceRoots)
        kotlin.setIncludes(relativePaths)
    }
    sourceSet.compileClasspath =
        files(
            packagedCoreJar,
            packagedRuntimeJars,
            configurations.named("compileClasspath").map { configuration ->
                // Reporting APIs are development-only; the explicit runtime owns stdlib.
                configuration.filter { !it.name.startsWith("kotlin-stdlib-") }
            },
        )
    sourceSet.runtimeClasspath = files(sourceSet.output, packagedCoreJar, packagedRuntimeJars)
    tasks.named<KotlinJvmCompile>(sourceSet.getCompileTaskName("kotlin")) {
        dependsOn(exportPackagedInputs)
        inputs.file(sourceManifestFile)
        opcCoverageScope?.let { inputs.file(it.first) }
        inputs.file(packagedCoreJar)
        if (pool == "public" && opcPublicCallerOutput != null) {
            destinationDirectory.set(opcPublicCallerOutput)
        }
        if (pool != "public") {
            compilerOptions.freeCompilerArgs.add(
                packagedCoreJar.map { "-Xfriend-paths=${it.asFile.absolutePath}" },
            )
        }
        doFirst {
            check(packagedRuntimeJars.files.size == 7) { "Actual Android runtime closure differs." }
            records.forEach { record ->
                val source = rootProject.file(record["path"] as String)
                check(coverageSha(source) == record["sha256"]) { "Curated caller source changed." }
            }
        }
    }
}

val compilePackagedCallers =
    tasks.register("compilePackagedCallers") {
        group = "verification"
        description =
            "Compiles selected caller pools against the Android AAR; public callers have no friendship."
        dependsOn(poolSourceSets.values.map { it.classesTaskName })
    }

val as4Bridge = if (as4PoolsEnabled) sourceSets.create("as4Bridge") else null
val as4Transport = if (as4PoolsEnabled) sourceSets.create("as4Transport") else null
val as4BridgeArchive = as4Bridge?.let { bridge ->
    tasks.register<Zip>("packageAs4CoverageBridge") {
        dependsOn(bridge.classesTaskName)
        archiveFileName.set("as4-coverage-bridge.jar")
        destinationDirectory.set(layout.buildDirectory.dir("${coreVerificationPrefix}caller-pools"))
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
        duplicatesStrategy = DuplicatesStrategy.FAIL
        from(bridge.output)
    }
}
val as4BridgeJar = as4BridgeArchive?.flatMap { it.archiveFile }
val as4SourceSets =
    listOfNotNull(
            as4Bridge?.let { "as4-bridge" to it },
            as4Transport?.let { "as4-transport" to it },
        )
        .toMap()

for ((pool, sourceSet) in as4SourceSets) {
    val bridge = pool == "as4-bridge"
    val root =
        when {
            bridge -> "src/as4bridge/kotlin"
            as4OrdinaryCollector -> "src/as4transportordinary/kotlin"
            else -> "src/as4transport/kotlin"
        }
    val prefix = "verification/$root/"
    val record = curatedSourceRecords.map { it as Map<*, *> }.single { it["pool"] == pool }
    val path = record["path"] as String
    check(path.startsWith(prefix))
    kotlin.sourceSets.named(sourceSet.name) {
        kotlin.setSrcDirs(listOf(root))
        kotlin.setIncludes(listOf(path.removePrefix(prefix)))
    }
    sourceSet.compileClasspath =
        if (bridge) files(packagedCoreJar, packagedRuntimeJars)
        else files(packagedCoreJar, packagedRuntimeJars, requireNotNull(as4BridgeJar))
    sourceSet.runtimeClasspath = files(sourceSet.output, sourceSet.compileClasspath)
    tasks.named<KotlinJvmCompile>(sourceSet.getCompileTaskName("kotlin")) {
        dependsOn(exportPackagedInputs)
        if (!bridge) dependsOn(requireNotNull(as4BridgeArchive))
        inputs.file(sourceManifestFile)
        opcCoverageScope?.let { inputs.file(it.first) }
        inputs.file(packagedCoreJar)
        compilerOptions.moduleName.set("KotlinXmlSigner:$pool")
        if (bridge)
            compilerOptions.freeCompilerArgs.add(
                packagedCoreJar.map { "-Xfriend-paths=${it.asFile.absolutePath}" },
            )
        doFirst {
            check(
                packagedRuntimeJars.files.size == 7 &&
                    coverageSha(rootProject.file(path)) == record["sha256"],
            ) {
                "AS4 caller source or packaged closure differs."
            }
        }
    }
    compilePackagedCallers.configure { dependsOn(sourceSet.classesTaskName) }
}

// This pool remains isolated from legacy caller outputs to avoid duplicate fixture classes.
val envelopingPublic = sourceSets.create("envelopingPublic")
val callerRuntimeProfiles =
    linkedMapOf(
            "legacy" to poolSourceSets.keys.toList(),
            "enveloping" to listOf("enveloping"),
            "detached" to listOf("detached"),
            "multireference" to listOf("multireference"),
            "multisignature" to listOf("multisignature"),
        )
        .apply {
            if (as4PoolsEnabled) put("as4-multipart", listOf("as4-transport", "as4-bridge"))
        }
val envelopingSourceManifest =
    layout.projectDirectory.file("test-inputs/enveloping/source-manifest.json")
val envelopingSourceNames =
    listOf(
            "EnvelopingBudgetCases.kt",
            "EnvelopingCases.kt",
            "EnvelopingFixture.kt",
            "EnvelopingHostProbe.kt",
            "EnvelopingLifecycleCases.kt",
            "EnvelopingPositiveCases.kt",
            "EnvelopingRejectionCases.kt",
        )
        .map { "kotlinxmlsigner/privatefixtures/enveloping/$it" }
val envelopingKeySource = "kotlinxmlsigner/privatefixtures/ecengine/PairedFixtureKeys.kt"
val envelopingSourcePaths =
    envelopingSourceNames.map { "verification/src/enveloping/kotlin/$it" } +
        "verification/src/main/kotlin/$envelopingKeySource"

fun readEnvelopingSources(): List<Map<*, *>> {
    val manifest =
        JsonSlurper().parse(envelopingSourceManifest.asFile) as? Map<*, *>
            ?: error("Enveloping source manifest is absent.")
    val rows = manifest["sources"] as? List<*> ?: error("Enveloping source records are absent.")
    val records = rows.map { it as? Map<*, *> ?: error("Invalid enveloping source record.") }
    val paths = records.map { it["path"] as? String ?: error("Invalid enveloping source path.") }
    check(paths.size == 8 && paths.toSet() == envelopingSourcePaths.toSet()) {
        "The isolated enveloping probe requires exactly eight declared source files."
    }
    val directory = layout.projectDirectory.dir("src/enveloping/kotlin").asFile
    val actual =
        directory
            .walkTopDown()
            .filter { it.isFile }
            .map {
                it.relativeTo(directory).invariantSeparatorsPath
            }
            .toSet()
    check(actual == envelopingSourceNames.toSet()) {
        "The isolated enveloping source directory has extra or missing files."
    }
    records.forEach { record ->
        val source = rootProject.file(record["path"] as String)
        check(source.isFile && source.length() == (record["bytes"] as? Number)?.toLong()) {
            "Enveloping source length differs from its declared identity."
        }
        check(coverageSha(source) == record["sha256"]) {
            "Enveloping source hash differs from its declared identity."
        }
    }
    val curated = curatedSourceRecords.map { it as Map<*, *> }.filter { it["pool"] == "enveloping" }
    check(curated.size == 8 && curated.map { it["path"] }.toSet() == paths.toSet()) {
        "The curated enveloping pool differs from the isolated eight-source selection."
    }
    curated.forEach { source ->
        val isolated = records.single { it["path"] == source["path"] }
        check(isolated["sha256"] == source["sha256"]) {
            "The curated enveloping source identity differs from its isolated manifest."
        }
    }
    return records
}

kotlin.sourceSets.named(envelopingPublic.name) {
    kotlin.setSrcDirs(listOf("src/enveloping/kotlin", "src/main/kotlin"))
    kotlin.setIncludes(envelopingSourceNames + envelopingKeySource)
}

envelopingPublic.compileClasspath = files(packagedCoreJar, packagedRuntimeJars)

envelopingPublic.runtimeClasspath =
    files(envelopingPublic.output, packagedCoreJar, packagedRuntimeJars)

val compileEnvelopingPublic =
    tasks.named<KotlinJvmCompile>(envelopingPublic.getCompileTaskName("kotlin")) {
        dependsOn(exportPackagedInputs)
        inputs.file(envelopingSourceManifest)
        inputs.file(packagedCoreJar)
        inputs.files(packagedRuntimeJars)
        doFirst {
            readEnvelopingSources()
            check(packagedRuntimeJars.files.size == 7) {
                "The isolated enveloping probe requires exactly seven packaged runtime JARs."
            }
            val expected = envelopingSourcePaths.map { rootProject.file(it) }.toSet()
            check(kotlin.sourceSets.getByName(envelopingPublic.name).kotlin.files == expected) {
                "The actual enveloping compiler source set differs from its eight declared inputs."
            }
            check(compilerOptions.freeCompilerArgs.get().none { it.startsWith("-Xfriend-paths") }) {
                "The isolated enveloping probe cannot compile with friend access."
            }
            check(
                compilerOptions.jvmTarget.get() == JvmTarget.JVM_17 &&
                    compilerOptions.allWarningsAsErrors.get() &&
                    compilerOptions.freeCompilerArgs
                        .get()
                        .containsAll(
                            listOf("-Xjsr305=strict", "-Xexplicit-api=strict"),
                        ),
            ) {
                "The isolated enveloping compiler profile is not strict JVM17."
            }
            check(
                envelopingPublic.compileClasspath.files ==
                    (packagedRuntimeJars.files + packagedCoreJar.get().asFile),
            ) {
                "The isolated enveloping compiler classpath has an unexpected input."
            }
        }
    }

compilePackagedCallers.configure { dependsOn(compileEnvelopingPublic) }

tasks.register("exportEnvelopingInputs") {
    group = "verification"
    description = "Exports the isolated no-friend enveloping behavior probe and its actual inputs."
    dependsOn(envelopingPublic.classesTaskName)
    val output = layout.buildDirectory.file("reports/enveloping-inputs.json")
    inputs.file(envelopingSourceManifest)
    inputs.files(envelopingPublic.output, packagedCoreJar, packagedRuntimeJars)
    outputs.file(output)
    doLast {
        fun record(path: File): Map<String, Any> =
            mapOf(
                "path" to path.absolutePath,
                "bytes" to path.length(),
                "sha256" to coverageSha(path),
            )
        val sources = readEnvelopingSources()
        val compilerArguments = compileEnvelopingPublic.get().compilerOptions.freeCompilerArgs.get()
        check(compilerArguments.none { it.startsWith("-Xfriend-paths") }) {
            "Enveloping compiler friendship was enabled."
        }
        val roots = envelopingPublic.output.files.filter { it.isDirectory }.sortedBy { it.path }
        val resources = roots.flatMap { root ->
            root
                .walkTopDown()
                .filter { it.isFile }
                .map { path ->
                    record(path) +
                        mapOf("resource" to path.relativeTo(root).invariantSeparatorsPath)
                }
                .toList()
        }
        check(resources.isNotEmpty()) { "The isolated enveloping compiler output is empty." }
        check(resources.map { it["resource"] }.toSet().size == resources.size) {
            "The isolated enveloping output has duplicate resource names."
        }
        check(packagedRuntimeJars.files.size == 7) { "The packaged runtime closure changed." }
        val result =
            mapOf(
                "schema" to "kxs-enveloping-behavior-inputs-v1",
                "sourceManifest" to record(envelopingSourceManifest.asFile),
                "sourceRecords" to sources.map { record(rootProject.file(it["path"] as String)) },
                "outputDirectories" to roots.map { it.absolutePath },
                "classDirectories" to
                    envelopingPublic.output.classesDirs.files
                        .filter { it.isDirectory }
                        .sortedBy { it.path }
                        .map { it.absolutePath },
                "outputFiles" to resources.sortedBy { it["resource"] as String },
                "productJar" to record(packagedCoreJar.get().asFile),
                "runtimeJars" to packagedRuntimeJars.files.sortedBy { it.name }.map(::record),
                "compileTaskPath" to compileEnvelopingPublic.get().path,
                "compilerArguments" to compilerArguments,
                "compileNoFriend" to true,
                "jvmTarget" to compileEnvelopingPublic.get().compilerOptions.jvmTarget.get().target,
                "scope" to "BEHAVIOR_ONLY_NO_COVERAGE_OR_ANDROID_CLAIM",
            )
        output.get().asFile.apply {
            parentFile.mkdirs()
            writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)) + "\n")
        }
    }
}

// The detached profile owns its own no-friend caller output and shared-loader copy.
val detachedPublic = sourceSets.create("detachedPublic")
val detachedSourceManifest =
    layout.projectDirectory.file("test-inputs/detached/source-manifest.json")
val detachedSourceNames =
    listOf(
            "DetachedAssertions.kt",
            "DetachedBudgetSupport.kt",
            "DetachedCancellationCases.kt",
            "DetachedCanonicalBudgetCases.kt",
            "DetachedCases.kt",
            "DetachedData.kt",
            "DetachedFixture.kt",
            "DetachedHostProbe.kt",
            "DetachedHostRecorder.kt",
            "DetachedKeyAdapters.kt",
            "DetachedKeyCases.kt",
            "DetachedMainCases.kt",
            "DetachedModels.kt",
            "DetachedOwnershipCases.kt",
            "DetachedPositiveCases.kt",
            "DetachedResolver.kt",
            "DetachedResourceBudgetCases.kt",
            "DetachedReuseCases.kt",
            "DetachedSerializationBudgetCases.kt",
            "DetachedUriIdentityCases.kt",
            "DetachedUriProfileCases.kt",
            "DetachedUriResourceCases.kt",
            "UnavailableDetachedKey.kt",
        )
        .map { "kotlinxmlsigner/privatefixtures/detached/$it" }
val detachedKeySource = "kotlinxmlsigner/privatefixtures/ecengine/PairedFixtureKeys.kt"
val detachedSourcePaths =
    detachedSourceNames.map { "verification/src/detached/kotlin/$it" } +
        "verification/src/main/kotlin/$detachedKeySource"

fun readDetachedSources(): List<Map<*, *>> {
    val manifest =
        JsonSlurper().parse(detachedSourceManifest.asFile) as? Map<*, *>
            ?: error("Detached source manifest is absent.")
    val rows = manifest["sources"] as? List<*> ?: error("Detached source records are absent.")
    val records = rows.map { it as? Map<*, *> ?: error("Invalid detached source record.") }
    val paths = records.map { it["path"] as? String ?: error("Invalid detached source path.") }
    check(paths.size == 24 && paths.toSet() == detachedSourcePaths.toSet()) {
        "The isolated detached probe requires exactly twenty-four declared source files."
    }
    val directory = layout.projectDirectory.dir("src/detached/kotlin").asFile
    val actual =
        directory
            .walkTopDown()
            .filter { it.isFile }
            .map {
                it.relativeTo(directory).invariantSeparatorsPath
            }
            .toSet()
    check(actual == detachedSourceNames.toSet()) {
        "The isolated detached source directory has extra or missing files."
    }
    records.forEach { record ->
        val source = rootProject.file(record["path"] as String)
        check(source.isFile && source.length() == (record["bytes"] as? Number)?.toLong()) {
            "Detached source length differs from its declared identity."
        }
        check(coverageSha(source) == record["sha256"]) {
            "Detached source hash differs from its declared identity."
        }
    }
    val curated = curatedSourceRecords.map { it as Map<*, *> }.filter { it["pool"] == "detached" }
    check(curated.size == 24 && curated.map { it["path"] }.toSet() == paths.toSet()) {
        "The curated detached pool differs from the isolated twenty-four-source selection."
    }
    curated.forEach { source ->
        val isolated = records.single { it["path"] == source["path"] }
        check(isolated["sha256"] == source["sha256"]) {
            "The curated detached source identity differs from its isolated manifest."
        }
    }
    return records
}

kotlin.sourceSets.named(detachedPublic.name) {
    kotlin.setSrcDirs(listOf("src/detached/kotlin", "src/main/kotlin"))
    kotlin.setIncludes(detachedSourceNames + detachedKeySource)
}

detachedPublic.compileClasspath = files(packagedCoreJar, packagedRuntimeJars)

detachedPublic.runtimeClasspath = files(detachedPublic.output, packagedCoreJar, packagedRuntimeJars)

val compileDetachedPublic =
    tasks.named<KotlinJvmCompile>(detachedPublic.getCompileTaskName("kotlin")) {
        dependsOn(exportPackagedInputs)
        inputs.file(detachedSourceManifest)
        inputs.file(packagedCoreJar)
        inputs.files(packagedRuntimeJars)
        doFirst {
            readDetachedSources()
            check(packagedRuntimeJars.files.size == 7) {
                "The isolated detached probe requires exactly seven packaged runtime JARs."
            }
            val expected = detachedSourcePaths.map { rootProject.file(it) }.toSet()
            check(kotlin.sourceSets.getByName(detachedPublic.name).kotlin.files == expected) {
                "The actual detached compiler source set differs from its twenty-four declared inputs."
            }
            check(compilerOptions.freeCompilerArgs.get().none { it.startsWith("-Xfriend-paths") }) {
                "The isolated detached probe cannot compile with friend access."
            }
            check(
                compilerOptions.jvmTarget.get() == JvmTarget.JVM_17 &&
                    compilerOptions.allWarningsAsErrors.get() &&
                    compilerOptions.freeCompilerArgs
                        .get()
                        .containsAll(
                            listOf("-Xjsr305=strict", "-Xexplicit-api=strict"),
                        ),
            ) {
                "The isolated detached compiler profile is not strict JVM17."
            }
            check(
                detachedPublic.compileClasspath.files ==
                    (packagedRuntimeJars.files + packagedCoreJar.get().asFile),
            ) {
                "The isolated detached compiler classpath has an unexpected input."
            }
        }
    }

compilePackagedCallers.configure { dependsOn(compileDetachedPublic) }

tasks.register("exportDetachedInputs") {
    group = "verification"
    description = "Exports the isolated no-friend detached behavior probe and its actual inputs."
    dependsOn(detachedPublic.classesTaskName)
    val output = layout.buildDirectory.file("reports/detached-inputs.json")
    inputs.file(detachedSourceManifest)
    inputs.files(detachedPublic.output, packagedCoreJar, packagedRuntimeJars)
    outputs.file(output)
    doLast {
        fun record(path: File): Map<String, Any> =
            mapOf(
                "path" to path.absolutePath,
                "bytes" to path.length(),
                "sha256" to coverageSha(path),
            )
        val sources = readDetachedSources()
        val compilerArguments = compileDetachedPublic.get().compilerOptions.freeCompilerArgs.get()
        check(compilerArguments.none { it.startsWith("-Xfriend-paths") }) {
            "Detached compiler friendship was enabled."
        }
        val roots = detachedPublic.output.files.filter { it.isDirectory }.sortedBy { it.path }
        val resources = roots.flatMap { root ->
            root
                .walkTopDown()
                .filter { it.isFile }
                .map { path ->
                    record(path) +
                        mapOf("resource" to path.relativeTo(root).invariantSeparatorsPath)
                }
                .toList()
        }
        check(resources.isNotEmpty()) { "The isolated detached compiler output is empty." }
        check(resources.map { it["resource"] }.toSet().size == resources.size) {
            "The isolated detached output has duplicate resource names."
        }
        check(packagedRuntimeJars.files.size == 7) { "The packaged runtime closure changed." }
        val result =
            mapOf(
                "schema" to "kxs-detached-behavior-inputs-v1",
                "sourceManifest" to record(detachedSourceManifest.asFile),
                "sourceRecords" to sources.map { record(rootProject.file(it["path"] as String)) },
                "outputDirectories" to roots.map { it.absolutePath },
                "classDirectories" to
                    detachedPublic.output.classesDirs.files
                        .filter { it.isDirectory }
                        .sortedBy { it.path }
                        .map { it.absolutePath },
                "outputFiles" to resources.sortedBy { it["resource"] as String },
                "productJar" to record(packagedCoreJar.get().asFile),
                "runtimeJars" to packagedRuntimeJars.files.sortedBy { it.name }.map(::record),
                "compileTaskPath" to compileDetachedPublic.get().path,
                "compilerArguments" to compilerArguments,
                "compileNoFriend" to true,
                "jvmTarget" to compileDetachedPublic.get().compilerOptions.jvmTarget.get().target,
                "scope" to "BEHAVIOR_ONLY_NO_COVERAGE_OR_ANDROID_CLAIM",
            )
        output.get().asFile.apply {
            parentFile.mkdirs()
            writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)) + "\n")
        }
    }
}

// The multi-reference profile has an isolated public caller output and shared-loader copy.
val multiReferencePublic = sourceSets.create("multiReferencePublic")
val multiReferenceSourceManifest =
    layout.projectDirectory.file("test-inputs/multireference/source-manifest.json")
val multiReferenceSourceNames =
    listOf(
            "MultiAdmissionCases.kt",
            "MultiAssertions.kt",
            "MultiCancellationCases.kt",
            "MultiCancellationSupport.kt",
            "MultiCapturePlan.kt",
            "MultiCases.kt",
            "MultiConstants.kt",
            "MultiConstructorCases.kt",
            "MultiCreationBudgetCases.kt",
            "MultiExactBudgetCases.kt",
            "MultiFixture.kt",
            "MultiGoldens.kt",
            "MultiGuardRunner.kt",
            "MultiHostCapture.kt",
            "MultiHostDeclaration.kt",
            "MultiHostProbe.kt",
            "MultiHostRecorder.kt",
            "MultiIdentityGuardCases.kt",
            "MultiIntegrityCases.kt",
            "MultiKeyLifecycleCases.kt",
            "MultiKeyObservers.kt",
            "MultiMainCases.kt",
            "MultiModels.kt",
            "MultiMutations.kt",
            "MultiOwnershipCases.kt",
            "MultiPlan.kt",
            "MultiPositiveCases.kt",
            "MultiReuseCases.kt",
            "MultiTargets.kt",
            "MultiTopologyGuardCases.kt",
            "MultiUriGuardCases.kt",
            "MultiVerificationBudgetCases.kt",
            "MultiWorkerDispatcher.kt",
        )
        .map { "kotlinxmlsigner/privatefixtures/multireference/$it" }
val multiReferenceKeySource = "kotlinxmlsigner/privatefixtures/ecengine/PairedFixtureKeys.kt"
val multiReferenceSourcePaths =
    multiReferenceSourceNames.map { "verification/src/multireference/kotlin/$it" } +
        "verification/src/main/kotlin/$multiReferenceKeySource"

val multiReferenceInputPaths =
    listOf(
        "verification/test-inputs/multireference/assets/concurrent-first.xml",
        "verification/test-inputs/multireference/assets/concurrent-second.xml",
        "verification/test-inputs/multireference/assets/default.xml",
        "verification/test-inputs/multireference/assets/duplicate-id.xml",
        "verification/test-inputs/multireference/assets/existing-signature.xml",
        "verification/test-inputs/multireference/assets/flat16.xml",
        "verification/test-inputs/multireference/assets/flat17.xml",
        "verification/test-inputs/multireference/assets/foreign-prefix.xml",
        "verification/test-inputs/multireference/assets/manifest.xml",
        "verification/test-inputs/multireference/goldens/manifest.json",
        "verification/test-inputs/multireference/goldens/output-placeholder.xml",
        "verification/test-inputs/multireference/goldens/reference-A.xml",
        "verification/test-inputs/multireference/goldens/reference-B.xml",
        "verification/test-inputs/multireference/goldens/signed-info.xml",
        "verification/test-inputs/multireference/matrix.json",
    )

fun readMultiReferenceSources(): List<Map<*, *>> {
    val manifest =
        JsonSlurper().parse(multiReferenceSourceManifest.asFile) as? Map<*, *>
            ?: error("MultiReference source manifest is absent.")
    check(
        manifest["schema"] == "multireference-public-source-inputs-v1" &&
            manifest["sourceCount"] == 34 &&
            manifest["friendCoreAllowed"] == false &&
            manifest["license"] == "Apache-2.0" &&
            manifest["matrixSha256"] ==
                coverageSha(
                    layout.projectDirectory.file("test-inputs/multireference/matrix.json").asFile,
                ),
    ) {
        "The isolated multi-reference source manifest or frozen matrix differs."
    }
    val inputRows =
        manifest["inputFiles"] as? List<*> ?: error("Multi-reference input records are absent.")
    val inputRecords = inputRows.map {
        it as? Map<*, *> ?: error("Invalid multi-reference input record.")
    }
    check(
        inputRecords.size == 15 &&
            inputRecords.map { it["path"] }.toSet() == multiReferenceInputPaths.toSet(),
    ) {
        "The multi-reference technical input membership differs."
    }
    inputRecords.forEach { input ->
        val file = rootProject.file(input["path"] as String)
        check(
            file.isFile &&
                file.length() == (input["bytes"] as? Number)?.toLong() &&
                coverageSha(file) == input["sha256"],
        ) {
            "A frozen multi-reference technical input changed."
        }
    }
    val inputRoot = layout.projectDirectory.dir("test-inputs/multireference").asFile
    val actualInputs =
        inputRoot
            .walkTopDown()
            .filter { it.isFile && it.name != "source-manifest.json" }
            .map { it.relativeTo(rootProject.projectDir).invariantSeparatorsPath }
            .toSet()
    check(actualInputs == multiReferenceInputPaths.toSet()) {
        "Unexpected multi-reference technical input."
    }
    val rows = manifest["sources"] as? List<*> ?: error("MultiReference source records are absent.")
    val records = rows.map { it as? Map<*, *> ?: error("Invalid multireference source record.") }
    val paths = records.map {
        it["path"] as? String ?: error("Invalid multireference source path.")
    }
    check(paths.size == 34 && paths.toSet() == multiReferenceSourcePaths.toSet()) {
        "The isolated multireference probe requires exactly thirty-four declared source files."
    }
    val directory = layout.projectDirectory.dir("src/multireference/kotlin").asFile
    val actual =
        directory
            .walkTopDown()
            .filter { it.isFile }
            .map {
                it.relativeTo(directory).invariantSeparatorsPath
            }
            .toSet()
    check(actual == multiReferenceSourceNames.toSet()) {
        "The isolated multireference source directory has extra or missing files."
    }
    records.forEach { record ->
        val source = rootProject.file(record["path"] as String)
        check(source.isFile && source.length() == (record["bytes"] as? Number)?.toLong()) {
            "MultiReference source length differs from its declared identity."
        }
        check(coverageSha(source) == record["sha256"]) {
            "MultiReference source hash differs from its declared identity."
        }
    }
    val curated =
        curatedSourceRecords.map { it as Map<*, *> }.filter { it["pool"] == "multireference" }
    check(curated.size == 34 && curated.map { it["path"] }.toSet() == paths.toSet()) {
        "The curated multireference pool differs from the isolated thirty-four-source selection."
    }
    curated.forEach { source ->
        val isolated = records.single { it["path"] == source["path"] }
        check(isolated["sha256"] == source["sha256"]) {
            "The curated multireference source identity differs from its isolated manifest."
        }
    }
    return records
}

kotlin.sourceSets.named(multiReferencePublic.name) {
    kotlin.setSrcDirs(listOf("src/multireference/kotlin", "src/main/kotlin"))
    kotlin.setIncludes(multiReferenceSourceNames + multiReferenceKeySource)
}

multiReferencePublic.compileClasspath = files(packagedCoreJar, packagedRuntimeJars)

multiReferencePublic.runtimeClasspath =
    files(multiReferencePublic.output, packagedCoreJar, packagedRuntimeJars)

val compileMultiReferencePublic =
    tasks.named<KotlinJvmCompile>(multiReferencePublic.getCompileTaskName("kotlin")) {
        dependsOn(exportPackagedInputs)
        inputs.file(multiReferenceSourceManifest)
        inputs.file(packagedCoreJar)
        inputs.files(packagedRuntimeJars)
        doFirst {
            readMultiReferenceSources()
            check(packagedRuntimeJars.files.size == 7) {
                "The isolated multireference probe requires exactly seven packaged runtime JARs."
            }
            val expected = multiReferenceSourcePaths.map { rootProject.file(it) }.toSet()
            check(kotlin.sourceSets.getByName(multiReferencePublic.name).kotlin.files == expected) {
                "The actual multireference compiler source set differs from its thirty-four declared inputs."
            }
            check(compilerOptions.freeCompilerArgs.get().none { it.startsWith("-Xfriend-paths") }) {
                "The isolated multireference probe cannot compile with friend access."
            }
            check(
                compilerOptions.jvmTarget.get() == JvmTarget.JVM_17 &&
                    compilerOptions.allWarningsAsErrors.get() &&
                    compilerOptions.freeCompilerArgs
                        .get()
                        .containsAll(
                            listOf("-Xjsr305=strict", "-Xexplicit-api=strict"),
                        ),
            ) {
                "The isolated multireference compiler profile is not strict JVM17."
            }
            check(
                multiReferencePublic.compileClasspath.files ==
                    (packagedRuntimeJars.files + packagedCoreJar.get().asFile),
            ) {
                "The isolated multireference compiler classpath has an unexpected input."
            }
        }
    }

compilePackagedCallers.configure { dependsOn(compileMultiReferencePublic) }

tasks.register("exportMultiReferenceInputs") {
    group = "verification"
    description =
        "Exports the isolated no-friend multireference behavior probe and its actual inputs."
    dependsOn(multiReferencePublic.classesTaskName)
    val output = layout.buildDirectory.file("reports/multireference-inputs.json")
    inputs.file(multiReferenceSourceManifest)
    inputs.dir(layout.projectDirectory.dir("test-inputs/multireference"))
    inputs.files(multiReferencePublic.output, packagedCoreJar, packagedRuntimeJars)
    outputs.file(output)
    doLast {
        fun record(path: File): Map<String, Any> =
            mapOf(
                "path" to path.absolutePath,
                "bytes" to path.length(),
                "sha256" to coverageSha(path),
            )
        val sources = readMultiReferenceSources()
        val compilerArguments =
            compileMultiReferencePublic.get().compilerOptions.freeCompilerArgs.get()
        check(compilerArguments.none { it.startsWith("-Xfriend-paths") }) {
            "MultiReference compiler friendship was enabled."
        }
        val roots = multiReferencePublic.output.files.filter { it.isDirectory }.sortedBy { it.path }
        val resources = roots.flatMap { root ->
            root
                .walkTopDown()
                .filter { it.isFile }
                .map { path ->
                    record(path) +
                        mapOf("resource" to path.relativeTo(root).invariantSeparatorsPath)
                }
                .toList()
        }
        check(resources.isNotEmpty()) { "The isolated multireference compiler output is empty." }
        check(resources.map { it["resource"] }.toSet().size == resources.size) {
            "The isolated multireference output has duplicate resource names."
        }
        check(packagedRuntimeJars.files.size == 7) { "The packaged runtime closure changed." }
        val result =
            mapOf(
                "schema" to "kxs-multireference-behavior-inputs-v1",
                "sourceManifest" to record(multiReferenceSourceManifest.asFile),
                "sourceRecords" to sources.map { record(rootProject.file(it["path"] as String)) },
                "inputRoot" to
                    layout.projectDirectory.dir("test-inputs/multireference").asFile.absolutePath,
                "matrix" to
                    record(
                        layout.projectDirectory
                            .file("test-inputs/multireference/matrix.json")
                            .asFile,
                    ),
                "inputFiles" to
                    multiReferenceInputPaths.sorted().map { record(rootProject.file(it)) },
                "outputDirectories" to roots.map { it.absolutePath },
                "classDirectories" to
                    multiReferencePublic.output.classesDirs.files
                        .filter { it.isDirectory }
                        .sortedBy { it.path }
                        .map { it.absolutePath },
                "outputFiles" to resources.sortedBy { it["resource"] as String },
                "productJar" to record(packagedCoreJar.get().asFile),
                "runtimeJars" to packagedRuntimeJars.files.sortedBy { it.name }.map(::record),
                "compileTaskPath" to compileMultiReferencePublic.get().path,
                "compilerArguments" to compilerArguments,
                "compileNoFriend" to true,
                "jvmTarget" to
                    compileMultiReferencePublic.get().compilerOptions.jvmTarget.get().target,
                "scope" to "BEHAVIOR_ONLY_NO_COVERAGE_OR_ANDROID_CLAIM",
            )
        output.get().asFile.apply {
            parentFile.mkdirs()
            writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)) + "\n")
        }
    }
}

// The second-signature profile has an isolated public caller output and shared-loader copy.
val multiSignaturePublic = sourceSets.create("multiSignaturePublic")
val multiSignatureSourceManifest =
    layout.projectDirectory.file("test-inputs/multisignature/source-manifest.json")
val multiSignatureSourceNames =
    listOf(
            "AppendAssertions.kt",
            "AppendCancellationCases.kt",
            "AppendCancellationSupport.kt",
            "AppendCaptureDeclaration.kt",
            "AppendCases.kt",
            "AppendConstants.kt",
            "AppendFixture.kt",
            "AppendGuardCases.kt",
            "AppendHostCapture.kt",
            "AppendHostDeclaration.kt",
            "AppendHostProbe.kt",
            "AppendHostRecorder.kt",
            "AppendKeyObservers.kt",
            "AppendLifecycleCases.kt",
            "AppendModels.kt",
            "AppendPlan.kt",
            "AppendPositiveCases.kt",
            "AppendQuotaCases.kt",
            "AppendSelectionCases.kt",
            "AppendTamperCases.kt",
            "AppendTargets.kt",
            "AppendTopologyCases.kt",
            "AppendWorkerDispatcher.kt",
            "AppendXml.kt",
        )
        .map { "kotlinxmlsigner/privatefixtures/multisignature/$it" }
val multiSignatureKeySource = "kotlinxmlsigner/privatefixtures/ecengine/PairedFixtureKeys.kt"
val multiSignatureSourcePaths =
    multiSignatureSourceNames.map { "verification/src/multisignature/kotlin/$it" } +
        "verification/src/main/kotlin/$multiSignatureKeySource"

val multiSignatureInputPaths =
    listOf(
        "verification/test-inputs/multisignature/goldens/manifest.json",
        "verification/test-inputs/multisignature/goldens/new-signature-placeholder.xml",
        "verification/test-inputs/multisignature/goldens/new-signed-info.xml",
        "verification/test-inputs/multisignature/goldens/output-placeholder.xml",
        "verification/test-inputs/multisignature/goldens/reference-a.xml",
        "verification/test-inputs/multisignature/goldens/reference-b.xml",
        "verification/test-inputs/multisignature/matrix.json",
        "verification/test-inputs/multisignature/old/A01.public.x509",
        "verification/test-inputs/multisignature/old/A01.targets.tsv",
        "verification/test-inputs/multisignature/old/A01.xml",
        "verification/test-inputs/multisignature/old/A03.public.x509",
        "verification/test-inputs/multisignature/old/A03.targets.tsv",
        "verification/test-inputs/multisignature/old/A03.xml",
        "verification/test-inputs/multisignature/old/A11.public.x509",
        "verification/test-inputs/multisignature/old/A11.targets.tsv",
        "verification/test-inputs/multisignature/old/A11.xml",
        "verification/test-inputs/multisignature/old/A19.public.x509",
        "verification/test-inputs/multisignature/old/A19.targets.tsv",
        "verification/test-inputs/multisignature/old/A19.xml",
        "verification/test-inputs/multisignature/old/A22.public.x509",
        "verification/test-inputs/multisignature/old/A22.targets.tsv",
        "verification/test-inputs/multisignature/old/A22.xml",
        "verification/test-inputs/multisignature/old/N05.public.x509",
        "verification/test-inputs/multisignature/old/N05.xml",
        "verification/test-inputs/multisignature/public-fixture-declaration.tsv",
        "verification/test-inputs/multisignature/wire-contract.json",
    )

fun readMultiSignatureSources(): List<Map<*, *>> {
    val manifest =
        JsonSlurper().parse(multiSignatureSourceManifest.asFile) as? Map<*, *>
            ?: error("MultiSignature source manifest is absent.")
    check(
        manifest["schema"] == "multisignature-public-source-inputs-v1" &&
            manifest["sourceCount"] == 25 &&
            manifest["friendCoreAllowed"] == false &&
            manifest["license"] == "Apache-2.0" &&
            manifest["matrixSha256"] ==
                coverageSha(
                    layout.projectDirectory.file("test-inputs/multisignature/matrix.json").asFile,
                ),
    ) {
        "The isolated second-signature source manifest or frozen matrix differs."
    }
    val inputRows =
        manifest["inputFiles"] as? List<*> ?: error("Multi-reference input records are absent.")
    val inputRecords = inputRows.map {
        it as? Map<*, *> ?: error("Invalid second-signature input record.")
    }
    check(
        inputRecords.size == 26 &&
            inputRecords.map { it["path"] }.toSet() == multiSignatureInputPaths.toSet(),
    ) {
        "The second-signature technical input membership differs."
    }
    inputRecords.forEach { input ->
        val file = rootProject.file(input["path"] as String)
        check(
            file.isFile &&
                file.length() == (input["bytes"] as? Number)?.toLong() &&
                coverageSha(file) == input["sha256"],
        ) {
            "A frozen second-signature technical input changed."
        }
    }
    val inputRoot = layout.projectDirectory.dir("test-inputs/multisignature").asFile
    val actualInputs =
        inputRoot
            .walkTopDown()
            .filter { it.isFile && it.name != "source-manifest.json" }
            .map { it.relativeTo(rootProject.projectDir).invariantSeparatorsPath }
            .toSet()
    check(actualInputs == multiSignatureInputPaths.toSet()) {
        "Unexpected second-signature technical input."
    }
    val rows = manifest["sources"] as? List<*> ?: error("MultiSignature source records are absent.")
    val records = rows.map { it as? Map<*, *> ?: error("Invalid multisignature source record.") }
    val paths = records.map {
        it["path"] as? String ?: error("Invalid multisignature source path.")
    }
    check(paths.size == 25 && paths.toSet() == multiSignatureSourcePaths.toSet()) {
        "The isolated multisignature probe requires exactly twenty-five declared source files."
    }
    val directory = layout.projectDirectory.dir("src/multisignature/kotlin").asFile
    val actual =
        directory
            .walkTopDown()
            .filter { it.isFile }
            .map {
                it.relativeTo(directory).invariantSeparatorsPath
            }
            .toSet()
    check(actual == multiSignatureSourceNames.toSet()) {
        "The isolated multisignature source directory has extra or missing files."
    }
    records.forEach { record ->
        val source = rootProject.file(record["path"] as String)
        check(source.isFile && source.length() == (record["bytes"] as? Number)?.toLong()) {
            "MultiSignature source length differs from its declared identity."
        }
        check(coverageSha(source) == record["sha256"]) {
            "MultiSignature source hash differs from its declared identity."
        }
    }
    val curated =
        curatedSourceRecords.map { it as Map<*, *> }.filter { it["pool"] == "multisignature" }
    check(curated.size == 25 && curated.map { it["path"] }.toSet() == paths.toSet()) {
        "The curated multisignature pool differs from the isolated twenty-five-source selection."
    }
    curated.forEach { source ->
        val isolated = records.single { it["path"] == source["path"] }
        check(isolated["sha256"] == source["sha256"]) {
            "The curated multisignature source identity differs from its isolated manifest."
        }
    }
    return records
}

kotlin.sourceSets.named(multiSignaturePublic.name) {
    kotlin.setSrcDirs(listOf("src/multisignature/kotlin", "src/main/kotlin"))
    kotlin.setIncludes(multiSignatureSourceNames + multiSignatureKeySource)
}

multiSignaturePublic.compileClasspath = files(packagedCoreJar, packagedRuntimeJars)

multiSignaturePublic.runtimeClasspath =
    files(multiSignaturePublic.output, packagedCoreJar, packagedRuntimeJars)

val compileMultiSignaturePublic =
    tasks.named<KotlinJvmCompile>(multiSignaturePublic.getCompileTaskName("kotlin")) {
        dependsOn(exportPackagedInputs)
        inputs.file(multiSignatureSourceManifest)
        inputs.file(packagedCoreJar)
        inputs.files(packagedRuntimeJars)
        doFirst {
            readMultiSignatureSources()
            check(packagedRuntimeJars.files.size == 7) {
                "The isolated multisignature probe requires exactly seven packaged runtime JARs."
            }
            val expected = multiSignatureSourcePaths.map { rootProject.file(it) }.toSet()
            check(kotlin.sourceSets.getByName(multiSignaturePublic.name).kotlin.files == expected) {
                "The actual multisignature compiler source set differs from its twenty-five declared inputs."
            }
            check(compilerOptions.freeCompilerArgs.get().none { it.startsWith("-Xfriend-paths") }) {
                "The isolated multisignature probe cannot compile with friend access."
            }
            check(
                compilerOptions.jvmTarget.get() == JvmTarget.JVM_17 &&
                    compilerOptions.allWarningsAsErrors.get() &&
                    compilerOptions.freeCompilerArgs
                        .get()
                        .containsAll(
                            listOf("-Xjsr305=strict", "-Xexplicit-api=strict"),
                        ),
            ) {
                "The isolated multisignature compiler profile is not strict JVM17."
            }
            check(
                multiSignaturePublic.compileClasspath.files ==
                    (packagedRuntimeJars.files + packagedCoreJar.get().asFile),
            ) {
                "The isolated multisignature compiler classpath has an unexpected input."
            }
        }
    }

compilePackagedCallers.configure { dependsOn(compileMultiSignaturePublic) }

tasks.register("exportMultiSignatureInputs") {
    group = "verification"
    description =
        "Exports the isolated no-friend multisignature behavior probe and its actual inputs."
    dependsOn(multiSignaturePublic.classesTaskName)
    val output = layout.buildDirectory.file("reports/multisignature-inputs.json")
    inputs.file(multiSignatureSourceManifest)
    inputs.dir(layout.projectDirectory.dir("test-inputs/multisignature"))
    inputs.files(multiSignaturePublic.output, packagedCoreJar, packagedRuntimeJars)
    outputs.file(output)
    doLast {
        fun record(path: File): Map<String, Any> =
            mapOf(
                "path" to path.absolutePath,
                "bytes" to path.length(),
                "sha256" to coverageSha(path),
            )
        val sources = readMultiSignatureSources()
        val compilerArguments =
            compileMultiSignaturePublic.get().compilerOptions.freeCompilerArgs.get()
        check(compilerArguments.none { it.startsWith("-Xfriend-paths") }) {
            "MultiSignature compiler friendship was enabled."
        }
        val roots = multiSignaturePublic.output.files.filter { it.isDirectory }.sortedBy { it.path }
        val resources = roots.flatMap { root ->
            root
                .walkTopDown()
                .filter { it.isFile }
                .map { path ->
                    record(path) +
                        mapOf("resource" to path.relativeTo(root).invariantSeparatorsPath)
                }
                .toList()
        }
        check(resources.isNotEmpty()) { "The isolated multisignature compiler output is empty." }
        check(resources.map { it["resource"] }.toSet().size == resources.size) {
            "The isolated multisignature output has duplicate resource names."
        }
        check(packagedRuntimeJars.files.size == 7) { "The packaged runtime closure changed." }
        val result =
            mapOf(
                "schema" to "kxs-multisignature-behavior-inputs-v1",
                "sourceManifest" to record(multiSignatureSourceManifest.asFile),
                "sourceRecords" to sources.map { record(rootProject.file(it["path"] as String)) },
                "inputRoot" to
                    layout.projectDirectory.dir("test-inputs/multisignature").asFile.absolutePath,
                "matrix" to
                    record(
                        layout.projectDirectory
                            .file("test-inputs/multisignature/matrix.json")
                            .asFile,
                    ),
                "inputFiles" to
                    multiSignatureInputPaths.sorted().map { record(rootProject.file(it)) },
                "outputDirectories" to roots.map { it.absolutePath },
                "classDirectories" to
                    multiSignaturePublic.output.classesDirs.files
                        .filter { it.isDirectory }
                        .sortedBy { it.path }
                        .map { it.absolutePath },
                "outputFiles" to resources.sortedBy { it["resource"] as String },
                "productJar" to record(packagedCoreJar.get().asFile),
                "runtimeJars" to packagedRuntimeJars.files.sortedBy { it.name }.map(::record),
                "compileTaskPath" to compileMultiSignaturePublic.get().path,
                "compilerArguments" to compilerArguments,
                "compileNoFriend" to true,
                "jvmTarget" to
                    compileMultiSignaturePublic.get().compilerOptions.jvmTarget.get().target,
                "scope" to "BEHAVIOR_ONLY_NO_COVERAGE_OR_ANDROID_CLAIM",
            )
        output.get().asFile.apply {
            parentFile.mkdirs()
            writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)) + "\n")
        }
    }
}

dependencyLocking {
    lockAllConfigurations()
}

jacoco {
    toolVersion = libs.versions.jacoco.get()
}

val executionDataFile = layout.buildDirectory.file("jacoco/contracts.exec")
val contractReport = layout.buildDirectory.file("reports/contracts/canonical-document.json")
val contractExit = layout.buildDirectory.file("reports/contracts/native-exit.txt")
val contractOutput = ByteArrayOutputStream()
val contractErrors = ByteArrayOutputStream()
val collectContracts =
    tasks.register<JavaExec>("collectContracts") {
        group = "verification"
        description = "Runs the nonempty shared canonical-document contract corpus."
        dependsOn(tasks.classes)
        classpath = packagedCallerRuntime
        mainClass.set("kotlinxmlsigner.verification.MainKt")
        isIgnoreExitValue = true
        standardOutput = contractOutput
        errorOutput = contractErrors
        doFirst {
            contractOutput.reset()
            contractErrors.reset()
            contractReport.get().asFile.delete()
            contractExit.get().asFile.delete()
            executionDataFile.get().asFile.delete()
        }
        doLast {
            val text = contractOutput.toString(Charsets.UTF_8)
            val stderr = contractErrors.toString(Charsets.UTF_8)
            layout.buildDirectory
                .file("reports/contracts/canonical-document-stderr.log")
                .get()
                .asFile
                .apply {
                    parentFile.mkdirs()
                    writeText(stderr)
                }
            check(!hasCoverageWarning(text + stderr)) {
                "JaCoCo corpus emitted a blocking warning."
            }
            println(text)
            val reportFile = contractReport.get().asFile
            reportFile.parentFile.mkdirs()
            reportFile.writeText(text)
            contractExit.get().asFile.writeText(executionResult.get().exitValue.toString())
            val report =
                JsonSlurper().parseText(text) as? Map<*, *>
                    ?: error("Contract report is not a JSON object.")
            check(report["completed"] == true && report["matrix"] == "canonical-document-v2") {
                "Contract report is incomplete or has an unexpected matrix."
            }
            val cases = report["cases"] as? List<*> ?: error("Contract report has no case list.")
            val expectedIds =
                listOf("D" to 33, "N" to 30, "L" to 3)
                    .flatMap { (prefix, count) ->
                        (1..count).map { index -> prefix + index.toString().padStart(2, '0') }
                    }
                    .toSet()
            val ids = cases.map { entry ->
                val item = entry as? Map<*, *> ?: error("Contract case is not a JSON object.")
                check(item["status"] in setOf("PASS", "FAIL", "UNSUPPORTED")) {
                    "Unexpected contract case status: $item"
                }
                item["id"] as? String ?: error("Contract case has no identifier.")
            }
            check(ids.size == expectedIds.size && ids.toSet() == expectedIds) {
                "Contract results are empty, duplicated, missing, or unexpected."
            }
        }
    }

jacoco.applyTo(collectContracts.get())

collectContracts.configure {
    extensions.configure<JacocoTaskExtension> {
        destinationFile = executionDataFile.get().asFile
        includes = listOf("kotlinxmlsigner.*", "nl.adaptivity.xmlutil.core.KtXmlReader*")
        excludes = listOf("kotlinxmlsigner.verification.*")
    }
}

tasks.register("runContracts") {
    group = "verification"
    description = "Requires every case in the collected canonical-document corpus to pass."
    dependsOn(collectContracts)
    doLast {
        val report =
            JsonSlurper().parse(contractReport.get().asFile) as? Map<*, *>
                ?: error("Contract report is not a JSON object.")
        val cases = report["cases"] as? List<*> ?: error("Contract case list missing.")
        check(
            contractExit.get().asFile.readText() == "0" &&
                report["allPassed"] == true &&
                cases.all { (it as? Map<*, *>)?.get("status") == "PASS" },
        ) {
            "Canonical-document behavior gate failed; inspect all collected case statuses."
        }
    }
}

val boundaryExecutions = mutableListOf<Provider<RegularFile>>()
val boundaryTasks = mutableListOf<TaskProvider<JavaExec>>()

data class CoverageCorpus(
    val taskName: String,
    val entryPoint: String,
    val matrix: String,
    val ids: Set<String>,
    val matrixSha256: String? = null,
)

val boundaryCorpora = mutableListOf<CoverageCorpus>()

fun registerBoundaryContracts(
    taskName: String,
    entryPoint: String,
    matrix: String,
    expectedIds: Set<String>,
    expectedMatrixSha256: String? = null,
) {
    boundaryCorpora.add(
        CoverageCorpus(taskName, entryPoint, matrix, expectedIds, expectedMatrixSha256),
    )
    val data = layout.buildDirectory.file("jacoco/$taskName.exec")
    val output = ByteArrayOutputStream()
    val errors = ByteArrayOutputStream()
    val report = layout.buildDirectory.file("reports/contracts/$taskName.json")
    val task =
        tasks.register<JavaExec>(taskName) {
            group = "verification"
            description = "Runs the separate nonempty internal boundary corpus: $matrix."
            dependsOn(tasks.classes)
            classpath = packagedCallerRuntime
            mainClass.set(entryPoint)
            standardOutput = output
            errorOutput = errors
            isIgnoreExitValue = true
            doFirst {
                output.reset()
                errors.reset()
                report.get().asFile.delete()
                data.get().asFile.delete()
            }
            doLast {
                val text = output.toString(Charsets.UTF_8)
                val stderr = errors.toString(Charsets.UTF_8)
                layout.buildDirectory
                    .file("reports/contracts/$taskName-stderr.log")
                    .get()
                    .asFile
                    .apply {
                        parentFile.mkdirs()
                        writeText(stderr)
                    }
                check(!hasCoverageWarning(text + stderr)) {
                    "JaCoCo boundary corpus emitted a blocking warning."
                }
                println(text)
                report.get().asFile.parentFile.mkdirs()
                report.get().asFile.writeText(text)
                val result =
                    JsonSlurper().parseText(text) as? Map<*, *>
                        ?: error("Boundary report is not a JSON object.")
                check(
                    result["completed"] == true &&
                        result["allPassed"] == true &&
                        result["matrix"] == matrix,
                ) {
                    "Boundary corpus is incomplete or failed."
                }
                val cases = result["cases"] as? List<*> ?: error("Boundary case list missing.")
                val ids = cases.map { entry ->
                    val item = entry as? Map<*, *> ?: error("Boundary case is not a JSON object.")
                    check(item["status"] == "PASS") { "Boundary case failed: $item" }
                    item["id"] as? String ?: error("Boundary case has no identifier.")
                }
                if (expectedMatrixSha256 != null) {
                    check(
                        result["matrixSha256"] == expectedMatrixSha256 &&
                            ids == expectedIds.toList(),
                    ) {
                        "Boundary matrix fingerprint or ordered case identities differ."
                    }
                }
                check(
                    executionResult.get().exitValue == 0 &&
                        ids.size == expectedIds.size &&
                        ids.toSet() == expectedIds,
                ) {
                    "Boundary corpus failed or has empty, duplicated, missing, or unexpected cases."
                }
                check(data.get().asFile.isFile && data.get().asFile.length() > 0) {
                    "Boundary coverage data missing."
                }
                if (taskName == "runXmlReferenceContracts") {
                    validateReferenceAuditBinding(result, currentReferenceAuditBinding())
                }
            }
        }
    jacoco.applyTo(task.get())
    task.configure {
        extensions.configure<JacocoTaskExtension> {
            destinationFile = data.get().asFile
            includes = listOf("kotlinxmlsigner.*", "nl.adaptivity.xmlutil.core.KtXmlReader*")
            excludes = listOf("kotlinxmlsigner.verification.*")
        }
    }
    boundaryExecutions.add(data)
    boundaryTasks.add(task)
}

registerBoundaryContracts(
    "runWriterContracts",
    "kotlinxmlsigner.verification.CanonicalWriterProbe",
    "canonical-writer-boundaries-v1",
    listOf("WN" to 14, "WM" to 11, "CE" to 10, "OB" to 9, "CO" to 6, "NS" to 5)
        .flatMap { (prefix, count) -> (1..count).map { prefix + it } }
        .toSet(),
)

registerBoundaryContracts(
    "runReaderContracts",
    "kotlinxmlsigner.verification.CanonicalReaderMain",
    "canonical-reader-boundaries-v3",
    (1..130).map { "R" + it.toString().padStart(3, '0') }.toSet(),
)

registerBoundaryContracts(
    "runScalarContracts",
    "kotlinxmlsigner.verification.CoreScalarBoundaryProbe",
    "core-scalar-boundaries-v1",
    (1..6).map { "S" + it.toString().padStart(3, '0') }.toSet(),
)

registerBoundaryContracts(
    "runExclusiveContracts",
    "kotlinxmlsigner.verification.ExclusiveCanonicalDocumentProbe",
    "exclusive-document-v2",
    (1..45).map { "E" + it.toString().padStart(3, '0') }.toSet(),
)

registerBoundaryContracts(
    "runSubtreeContracts",
    "kotlinxmlsigner.verification.CanonicalSubtreeProbe",
    "canonical-subtree-v1",
    (1..48).map { "T" + it.toString().padStart(3, '0') }.toSet(),
)

registerBoundaryContracts(
    "runCanonical11Contracts",
    "kotlinxmlsigner.verification.Canonical11Probe",
    "canonical11-v1",
    (1..98).map { "C" + it.toString().padStart(3, '0') }.toSet(),
)

registerBoundaryContracts(
    taskName = "runXmlReferenceContracts",
    entryPoint = "kotlinxmlsigner.verification.XmlReferenceProbe",
    matrix = "reference-engine-contract-v1",
    expectedIds = (1..70).map { "R" + it.toString().padStart(3, '0') }.toSet(),
    expectedMatrixSha256 = "bcd222f0e383132106730a91cb0966b0454cacf72ec6cae5eaf2b3edd1c34d15",
)

registerBoundaryContracts(
    taskName = "runXmlSelectionContracts",
    entryPoint = "kotlinxmlsigner.verification.XmlSelectionProbe",
    matrix = "xml-selection-enveloped-v2",
    expectedIds = (1..59).map { "M" + it.toString().padStart(3, '0') }.toSet(),
    expectedMatrixSha256 = "62619468aeab09e1a79c4e3fc317c8ce2f69efcd29f5ae66acb0db29ac11d733",
)

registerBoundaryContracts(
    taskName = "runXmlReferenceGrammarContracts",
    entryPoint = "kotlinxmlsigner.verification.XmlReferenceProbeGrammar",
    matrix = "xml-reference-grammar-v1",
    expectedIds = (1..12).map { "G" + it.toString().padStart(3, '0') }.toSet(),
    expectedMatrixSha256 = "a9a3490797cbeebdd4b2497991b8f3e6c979246d646154530fbc82693685ef15",
)

registerBoundaryContracts(
    taskName = "runXmlSelectionBoundaryContracts",
    entryPoint = "kotlinxmlsigner.verification.XmlSelectionBoundaryProbe",
    matrix = "xml-selection-boundaries-v3",
    expectedIds = (1..60).map { "SB" + it.toString().padStart(3, '0') }.toSet(),
    expectedMatrixSha256 = "3e36e71d24cbb1860349ab65406d9fec340b643a0531de25d6fc6c8fdf9fde06",
)

val canonical11VectorOutput = ByteArrayOutputStream()
val canonical11VectorErrors = ByteArrayOutputStream()

tasks.register<JavaExec>("exportCanonical11Vectors") {
    group = "verification"
    description = "Exports the fixed whole-document/subtree C14N1.1 positive fixtures."
    dependsOn(tasks.classes)
    classpath = packagedCallerRuntime
    mainClass.set("kotlinxmlsigner.verification.Canonical11Probe")
    args("--vectors")
    standardOutput = canonical11VectorOutput
    errorOutput = canonical11VectorErrors
    doFirst {
        canonical11VectorOutput.reset()
        canonical11VectorErrors.reset()
    }
    doLast {
        val text = canonical11VectorOutput.toString(Charsets.UTF_8)
        val stderr = canonical11VectorErrors.toString(Charsets.UTF_8)
        check(!hasCoverageWarning(text + stderr)) { "C14N1.1 vector export emitted a warning." }
        val rows = text.trimEnd('\r', '\n').split('\n').map { it.trimEnd('\r').split('\t') }
        check(rows.size == 70 && rows.all { it.size == 7 }) {
            "C14N1.1 vector export is incomplete."
        }
        val expected = (1..70).map { "C" + it.toString().padStart(3, '0') }.toSet()
        check(rows.map { it[0] }.toSet() == expected && rows.all { it[6] == "canonical11" }) {
            "C14N1.1 vector export has unexpected or duplicated case/algorithm identifiers."
        }
        layout.buildDirectory
            .file("reports/contracts/canonical11-positive.tsv")
            .get()
            .asFile
            .apply {
                parentFile.mkdirs()
                writeText(text)
            }
    }
}

val subtreeVectorOutput = ByteArrayOutputStream()
val subtreeVectorErrors = ByteArrayOutputStream()

tasks.register<JavaExec>("exportSubtreeVectors") {
    group = "verification"
    description = "Exports both algorithms over the same original subtree fixtures."
    dependsOn(tasks.classes)
    classpath = packagedCallerRuntime
    mainClass.set("kotlinxmlsigner.verification.CanonicalSubtreeProbe")
    args("--vectors")
    standardOutput = subtreeVectorOutput
    errorOutput = subtreeVectorErrors
    doFirst {
        subtreeVectorOutput.reset()
        subtreeVectorErrors.reset()
    }
    doLast {
        val text = subtreeVectorOutput.toString(Charsets.UTF_8)
        val stderr = subtreeVectorErrors.toString(Charsets.UTF_8)
        check(!hasCoverageWarning(text + stderr)) { "Subtree vector export emitted a warning." }
        val rows = text.lineSequence().filter { it.isNotBlank() }.map { it.split('\t') }.toList()
        check(rows.size == 44 && rows.all { it.size == 7 }) {
            "Subtree vector export is incomplete."
        }
        val keys = rows.map { it[0] to it[6] }
        val expected =
            (1..22).flatMap { index ->
                val id = "T" + index.toString().padStart(3, '0')
                listOf(id to "inclusive", id to "exclusive")
            }
        check(keys.size == keys.toSet().size && keys.toSet() == expected.toSet()) {
            "Subtree vector export has missing, duplicated or unexpected algorithm/case keys."
        }
        layout.buildDirectory.file("reports/contracts/subtree-positive.tsv").get().asFile.apply {
            parentFile.mkdirs()
            writeText(text)
        }
    }
}

val exclusiveVectorOutput = ByteArrayOutputStream()
val exclusiveVectorErrors = ByteArrayOutputStream()

tasks.register<JavaExec>("exportExclusiveVectors") {
    group = "verification"
    description = "Exports the unchanged synthetic positive matrix for independent byte oracles."
    dependsOn(tasks.classes)
    classpath = packagedCallerRuntime
    mainClass.set("kotlinxmlsigner.verification.ExclusiveCanonicalDocumentProbe")
    args("--vectors")
    standardOutput = exclusiveVectorOutput
    errorOutput = exclusiveVectorErrors
    doFirst {
        exclusiveVectorOutput.reset()
        exclusiveVectorErrors.reset()
    }
    doLast {
        val text = exclusiveVectorOutput.toString(Charsets.UTF_8)
        val stderr = exclusiveVectorErrors.toString(Charsets.UTF_8)
        check(!hasCoverageWarning(text + stderr)) { "Vector export emitted a warning." }
        check(text.lineSequence().filter { it.isNotBlank() }.count() == 31) {
            "Positive vector export is missing required cases."
        }
        layout.buildDirectory.file("reports/contracts/exclusive-positive.tsv").get().asFile.apply {
            parentFile.mkdirs()
            writeText(text)
        }
    }
}

registerBoundaryContracts(
    "runNamesContracts",
    "kotlinxmlsigner.verification.CanonicalReaderNamesMain",
    "canonical-reader-names-v1",
    listOf(
            "A" to 5,
            "B" to 7,
            "V" to 1,
            "S" to 15,
            "N" to 20,
            "G" to 2,
            "T" to 3,
            "D" to 4,
            "X" to 13,
        )
        .flatMap { (prefix, count) -> (1..count).map { prefix + it.toString().padStart(2, '0') } }
        .toSet() + setOf("Q02", "Q03"),
)

val productionClasses = provider {
    fileTree(packagedProductClasses.get().asFile) {
        include("kotlinxmlsigner/**")
        exclude("kotlinxmlsigner/verification/**")
    }
}

val coverageReport =
    tasks.register<JacocoReport>("runtimeCoverageReport") {
        group = "verification"
        dependsOn(collectContracts)
        dependsOn(boundaryTasks)
        executionData(executionDataFile, boundaryExecutions)
        classDirectories.setFrom(productionClasses)
        sourceDirectories.setFrom(coreKotlinRoots)
        reports {
            xml.required.set(true)
            html.required.set(true)
        }
        doFirst {
            val runtimeSources = coreSourceInventory().values
            check(runtimeSources.isNotEmpty()) { "Production source scope is empty." }
            check(
                runtimeSources.all { source ->
                    val text = source.readText()
                    Regex("(?m)^package kotlinxmlsigner(?:\\.[A-Za-z][A-Za-z0-9_]*)*\\s*$")
                        .containsMatchIn(text) &&
                        !Regex("(?m)^package kotlinxmlsigner\\.verification(?:\\.|\\s)")
                            .containsMatchIn(text)
                },
            ) {
                "Production source outside measured scope; expand the coverage configuration."
            }
            check(productionClasses.get().files.any { it.extension == "class" }) {
                "Production classes missing."
            }
            check(
                executionDataFile.get().asFile.isFile &&
                    executionDataFile.get().asFile.length() > 0,
            ) {
                "Runtime coverage execution data missing or empty."
            }
        }
    }

tasks.register<JacocoCoverageVerification>("runtimeCoverageVerify") {
    group = "verification"
    dependsOn(coverageReport)
    executionData(executionDataFile, boundaryExecutions)
    classDirectories.setFrom(productionClasses)
    sourceDirectories.setFrom(coreKotlinRoots)
    violationRules {
        rule {
            element = "BUNDLE"
            limit {
                counter = "LINE"
                minimum = BigDecimal("0.95")
            }
            limit {
                counter = "BRANCH"
                minimum = BigDecimal("0.90")
            }
        }
    }
}

// This scope is separate from the unchanged KotlinXmlSigner runtime denominator.
// Added executable lines come only from the hash-verified unified patch application.
val vendorProject = project(":xmlutil-core-jvm")
val vendorClasses = provider {
    fileTree(vendorProject.layout.buildDirectory.dir("classes/kotlin/main")) {
        include("nl/adaptivity/xmlutil/core/KtXmlReader*.class")
    }
}
val vendorCoverageXml = layout.buildDirectory.file("reports/jacoco/vendor-patch/full.xml")
val vendorDeltaJson = layout.buildDirectory.file("reports/jacoco/vendor-patch/added-lines.json")
val vendorCoverageReport =
    tasks.register<JacocoReport>("vendorPatchCoverageReport") {
        group = "verification"
        description =
            "Reports all eight rebuilt xmlutil classes separately from the library runtime."
        dependsOn(collectContracts, boundaryTasks, ":xmlutil-core-jvm:compileKotlin")
        executionData(executionDataFile, boundaryExecutions)
        classDirectories.setFrom(vendorClasses)
        sourceDirectories.setFrom(
            vendorProject.layout.buildDirectory.dir("generated/patched-source"),
        )
        reports {
            xml.required.set(true)
            xml.outputLocation.set(vendorCoverageXml)
            html.required.set(true)
            html.outputLocation.set(layout.buildDirectory.dir("reports/jacoco/vendor-patch/html"))
        }
        doFirst {
            check(vendorClasses.get().files.count { it.extension == "class" } == 8) {
                "Expected exactly the eight rebuilt upstream classes for coverage."
            }
            check(
                (listOf(executionDataFile) + boundaryExecutions).all {
                    it.get().asFile.let { file -> file.isFile && file.length() > 0 }
                },
            ) {
                "A required corpus has missing or empty coverage execution data."
            }
        }
    }

tasks.register("vendorPatchCoverageSummary") {
    group = "verification"
    description =
        "Requires 95% added executable lines and 90% added branches in the maintained patch."
    dependsOn(vendorCoverageReport)
    doLast {
        val source =
            vendorProject.layout.buildDirectory
                .file("generated/patched-source/nl/adaptivity/xmlutil/core/KtXmlReader.kt")
                .get()
                .asFile
        val sourceHash =
            HexFormat.of()
                .formatHex(MessageDigest.getInstance("SHA-256").digest(source.readBytes()))
        val provenance =
            Properties().apply {
                vendorProject.file("provenance.properties").reader(Charsets.UTF_8).use { load(it) }
            }
        check(sourceHash == provenance.getProperty("modified.source.sha256")) {
            "Coverage source differs from reviewed patch provenance."
        }
        val application =
            JsonSlurper()
                .parse(
                    vendorProject.layout.buildDirectory
                        .file("reports/patch-application.json")
                        .get()
                        .asFile,
                ) as? Map<*, *> ?: error("Patch application report is not an object.")
        check(application["completed"] == true && application["patchedSha256"] == sourceHash) {
            "Patch application is incomplete or bound to different source."
        }
        val added =
            application["addedLines"] as? List<*> ?: error("Added-line ownership scope missing.")
        val addedLines =
            added
                .map {
                    (it as? Number)?.toString()?.toIntOrNull()
                        ?: error("Invalid added-line number.")
                }
                .toSet()
        check(
            addedLines.isNotEmpty() &&
                addedLines.size == added.size &&
                addedLines.all { it > 0 && it <= source.readLines().size },
        ) {
            "Added-line ownership scope is empty, duplicated, or invalid."
        }
        val factory = javax.xml.parsers.DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
        factory.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, "")
        factory.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
        factory.isXIncludeAware = false
        factory.isExpandEntityReferences = false
        val xmlFile = vendorCoverageXml.get().asFile
        check(xmlFile.isFile && xmlFile.length() > 0) {
            "Vendor coverage report is missing or empty."
        }
        val document = factory.newDocumentBuilder().parse(xmlFile)
        val allSources = document.getElementsByTagName("sourcefile")
        val matches =
            (0 until allSources.length).mapNotNull { index ->
                val node = allSources.item(index)
                if (
                    node.attributes.getNamedItem("name")?.nodeValue == "KtXmlReader.kt" &&
                        node.parentNode.attributes.getNamedItem("name")?.nodeValue ==
                            "nl/adaptivity/xmlutil/core"
                )
                    node
                else null
            }
        check(matches.size == 1) { "Coverage has no unique reviewed source file." }
        val children = matches.single().childNodes
        val selected =
            (0 until children.length).mapNotNull { index ->
                val node = children.item(index)
                if (node.nodeName != "line") null
                else {
                    fun attribute(name: String): Int =
                        node.attributes.getNamedItem(name).nodeValue.toInt()
                    val line = attribute("nr")
                    val missedInstructions = attribute("mi")
                    val coveredInstructions = attribute("ci")
                    if (line !in addedLines || missedInstructions + coveredInstructions == 0) null
                    else
                        mapOf(
                            "line" to line,
                            "missedInstructions" to missedInstructions,
                            "coveredInstructions" to coveredInstructions,
                            "missedBranches" to attribute("mb"),
                            "coveredBranches" to attribute("cb"),
                        )
                }
            }
        check(selected.isNotEmpty()) {
            "No added executable line was measured; the ownership scope cannot pass empty."
        }
        val coveredLines = selected.count { it.getValue("coveredInstructions") > 0 }
        val coveredBranches = selected.sumOf { it.getValue("coveredBranches") }
        val branchTotal = selected.sumOf {
            it.getValue("coveredBranches") + it.getValue("missedBranches")
        }
        check(branchTotal > 0) { "Added executable branch scope is unexpectedly empty." }
        val linePass = coveredLines * 100 >= selected.size * 95
        val branchPass = coveredBranches * 100 >= branchTotal * 90
        vendorDeltaJson.get().asFile.apply {
            parentFile.mkdirs()
            writeText(
                JsonOutput.prettyPrint(
                    JsonOutput.toJson(
                        mapOf(
                            "completed" to true,
                            "scope" to
                                "literal added executable lines from hash-verified patch; guarded product corpora and all150 raw observations",
                            "sourceSha256" to sourceHash,
                            "lineCovered" to coveredLines,
                            "lineTotal" to selected.size,
                            "branchCovered" to coveredBranches,
                            "branchTotal" to branchTotal,
                            "requiredLinePercent" to 95,
                            "requiredBranchPercent" to 90,
                            "linePass" to linePass,
                            "branchPass" to branchPass,
                            "lines" to selected,
                        ),
                    ),
                ),
            )
        }
    }
}

tasks.register("vendorPatchCoverageVerify") {
    group = "verification"
    description = "Retains the independent JaCoCo95%/90% numeric gate for explicit comparison."
    dependsOn("vendorPatchCoverageSummary")
    doLast {
        val result =
            JsonSlurper().parse(vendorDeltaJson.get().asFile) as? Map<*, *>
                ?: error("JaCoCo patch summary is missing.")
        check(
            result["completed"] == true &&
                result["linePass"] == true &&
                result["branchPass"] == true,
        ) {
            "JaCoCo maintained patch coverage remains below95%/90%; inspect the retained summary."
        }
    }
}

// Independent IntelliJ instrumentation is qualified alongside the retained JaCoCo controls.
val intellijAgent =
    configurations.create("intellijAgent") {
        isCanBeConsumed = false
        isTransitive = false
    }
val intellijReporter =
    configurations.create("intellijReporter") {
        isCanBeConsumed = false
        // XML reporting does not load the optional FreeMarker HTML implementation.
        isTransitive = false
    }

dependencies {
    compileOnly(libs.intellij.coverage.agent)
    compileOnly(libs.intellij.coverage.reporter) { isTransitive = false }
    add(intellijAgent.name, libs.intellij.coverage.agent)
    add(intellijReporter.name, libs.intellij.coverage.agent)
    add(intellijReporter.name, libs.intellij.coverage.reporter)
    add(intellijReporter.name, libs.intellij.coverage.report.builder)
}

fun coverageSha(file: File): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(file.readBytes()))

fun writeCoverageProperties(file: File, entries: Map<String, String>) {
    check(entries.isNotEmpty()) { "Coverage identity/receipt cannot be empty." }
    check(
        entries.all { (key, value) ->
            key.isNotEmpty() &&
                '=' !in key &&
                '\n' !in key &&
                '\r' !in key &&
                '\n' !in value &&
                '\r' !in value
        },
    ) {
        "Coverage identity/receipt has invalid fields."
    }
    file.parentFile.mkdirs()
    file.writeText(
        entries.toSortedMap().entries.joinToString("\n", postfix = "\n") {
            "${it.key}=${it.value}"
        },
    )
}

val intellijInputRoot = layout.buildDirectory.dir("${coreVerificationPrefix}coverage-inputs")
val coreCoverageIdentity = intellijInputRoot.map { it.file("core.identity") }
val vendorCoverageIdentity = intellijInputRoot.map { it.file("vendor.identity") }
val stageCoreClasses =
    tasks.register<Sync>("stageCoreCoverageClasses") {
        dependsOn(exportPackagedInputs)
        from(zipTree(packagedCoreJar)) {
            include("kotlinxmlsigner/**")
            exclude("kotlinxmlsigner/verification/**")
        }
        into(intellijInputRoot.map { it.dir("core/classes") })
    }
val stageCoreSources =
    tasks.register<Sync>("stageCoreCoverageSources") {
        duplicatesStrategy = DuplicatesStrategy.FAIL
        from(coreKotlinRoots) { include("**/*.kt") }
        into(intellijInputRoot.map { it.dir("core/sources") })
    }
val stageVendorClasses =
    tasks.register<Sync>("stageVendorCoverageClasses") {
        dependsOn(":xmlutil-core-jvm:compileKotlin", ":xmlutil-core-jvm:correctedJar")
        from(vendorProject.layout.buildDirectory.dir("classes/kotlin/main")) {
            include("nl/adaptivity/xmlutil/core/KtXmlReader*.class")
        }
        into(intellijInputRoot.map { it.dir("vendor/classes") })
    }
val stageVendorSources =
    tasks.register<Sync>("stageVendorCoverageSources") {
        dependsOn(":xmlutil-core-jvm:preparePatchedSource")
        from(vendorProject.layout.buildDirectory.dir("generated/patched-source")) {
            include("**/*.kt")
        }
        into(intellijInputRoot.map { it.dir("vendor/sources") })
    }
val prepareCoverageIdentities =
    tasks.register("prepareCoverageIdentities") {
        dependsOn(stageCoreClasses, stageCoreSources, stageVendorClasses, stageVendorSources)
        inputs.dir(intellijInputRoot.map { it.dir("core/classes") })
        inputs.dir(intellijInputRoot.map { it.dir("core/sources") })
        inputs.files(coreKotlinRoots)
        inputs.file(packagedArtifactManifest)
        inputs.dir(intellijInputRoot.map { it.dir("vendor/classes") })
        inputs.dir(intellijInputRoot.map { it.dir("vendor/sources") })
        inputs.file(
            vendorProject.layout.buildDirectory.file("libs/xmlutil-core-jvm-1.0.2.1-kxs.1.jar"),
        )
        inputs.file(vendorProject.layout.buildDirectory.file("reports/patch-application.json"))
        outputs.files(coreCoverageIdentity, vendorCoverageIdentity)
        doLast {
            for (kind in listOf("core", "vendor")) {
                val classes = intellijInputRoot.get().dir("$kind/classes").asFile
                val sources = intellijInputRoot.get().dir("$kind/sources").asFile
                val classFiles = classes.walkTopDown().filter { it.isFile }.toList()
                val sourceFiles = sources.walkTopDown().filter { it.isFile }.toList()
                check(classFiles.isNotEmpty() && classFiles.all { it.extension == "class" }) {
                    "Coverage class scope is empty or has unexpected files."
                }
                check(sourceFiles.isNotEmpty() && sourceFiles.all { it.extension == "kt" }) {
                    "Coverage source scope is empty or has unexpected files."
                }
                val entries =
                    mutableMapOf(
                        "schema" to "coverage-identity-v1",
                        "kind" to kind,
                        "classRoot" to classes.invariantSeparatorsPath,
                        "sourceRoot" to sources.invariantSeparatorsPath,
                        "runtimeSourceRoot" to
                            (if (kind == "core") coreMainKotlin
                                else
                                    vendorProject.layout.buildDirectory
                                        .dir("generated/patched-source")
                                        .get()
                                        .asFile)
                                .invariantSeparatorsPath,
                        "runtimeRoot" to
                            (if (kind == "core")
                                    layout.buildDirectory.dir("classes/kotlin/main").get().asFile
                                else
                                    vendorProject.layout.buildDirectory
                                        .dir("classes/kotlin/main")
                                        .get()
                                        .asFile)
                                .invariantSeparatorsPath,
                    )
                classFiles.forEach {
                    entries["class." + it.relativeTo(classes).invariantSeparatorsPath] =
                        coverageSha(it)
                }
                sourceFiles.forEach {
                    entries["source." + it.relativeTo(sources).invariantSeparatorsPath] =
                        coverageSha(it)
                }
                if (kind == "core") {
                    entries.remove("runtimeRoot")
                    entries["runtimeJar"] = packagedCoreJar.get().asFile.invariantSeparatorsPath
                    entries["runtimeJarSha256"] = coverageSha(packagedCoreJar.get().asFile)
                    entries["runtimeFoundationRoot"] = coreFoundationKotlin.invariantSeparatorsPath
                    val runtimeSources = coreSourceInventory()
                    val manifest =
                        JsonSlurper().parse(packagedArtifactManifest.get().asFile) as Map<*, *>
                    val packagedSources = manifest["sourceIdentity"] as List<*>
                    check(
                        packagedSources.size == runtimeSources.size &&
                            packagedSources.map { (it as Map<*, *>)["path"] }.toSet() ==
                                runtimeSources.keys &&
                            packagedSources.all { row ->
                                val record = row as Map<*, *>
                                record["sha256"] == entries["source." + record["path"]]
                            },
                    ) {
                        "Packaged source identity differs from the staged coverage sources."
                    }
                    check(
                        runtimeSources.size == sourceFiles.size &&
                            runtimeSources.all { (path, source) ->
                                entries["source.$path"] == coverageSha(source) &&
                                    Regex(
                                            "(?m)^package kotlinxmlsigner(?:\\.[A-Za-z][A-Za-z0-9_]*)*\\s*$",
                                        )
                                        .containsMatchIn(source.readText()) &&
                                    !Regex("(?m)^package kotlinxmlsigner\\.verification(?:\\.|\\s)")
                                        .containsMatchIn(source.readText())
                            },
                    ) {
                        "Owned runtime source is outside the complete measured scope."
                    }
                } else {
                    check(classFiles.size == 8 && sourceFiles.size == 1) {
                        "Expected the exact eight-class corrected closure and one source."
                    }
                    val vendorJar =
                        vendorProject.layout.buildDirectory
                            .file("libs/xmlutil-core-jvm-1.0.2.1-kxs.1.jar")
                            .get()
                            .asFile
                    val patchMap =
                        vendorProject.layout.buildDirectory
                            .file("reports/patch-application.json")
                            .get()
                            .asFile
                    val application =
                        JsonSlurper().parse(patchMap) as? Map<*, *>
                            ?: error("Patch map is not an object.")
                    check(
                        application["completed"] == true &&
                            application["patchedSha256"] == coverageSha(sourceFiles.single()),
                    ) {
                        "Patch ownership does not match the source."
                    }
                    val addedLines =
                        application["addedLines"] as? List<*> ?: error("Patch ownership missing.")
                    check(addedLines.isNotEmpty()) { "Patch ownership cannot be empty." }
                    entries["vendorJar"] = vendorJar.invariantSeparatorsPath
                    entries["vendorJarSha256"] = coverageSha(vendorJar)
                    entries["patchMap"] = patchMap.invariantSeparatorsPath
                    entries["patchMapSha256"] = coverageSha(patchMap)
                    entries["addedLines"] =
                        addedLines.joinToString(",") {
                            (it as? Number)?.toString()?.toIntOrNull()?.toString()
                                ?: error("Invalid owned line.")
                        }
                }
                val target =
                    if (kind == "core") coreCoverageIdentity.get().asFile
                    else vendorCoverageIdentity.get().asFile
                writeCoverageProperties(target, entries)
            }
        }
    }

val primaryReceipts =
    mutableMapOf("core" to mutableListOf<File>(), "vendor" to mutableListOf<File>())
val primaryCollectors = mutableListOf<TaskProvider<JavaExec>>()

fun validateCoverageCorpus(text: String, spec: CoverageCorpus, nativeExit: Int, isRaw: Boolean) {
    val result =
        JsonSlurper().parseText(text) as? Map<*, *> ?: error("Corpus report is not an object.")
    check(result["completed"] == true && result["matrix"] == spec.matrix) {
        "Corpus is incomplete or has the wrong identity."
    }
    val cases = result["cases"] as? List<*> ?: error("Corpus case list missing.")
    val rows = cases.map { it as? Map<*, *> ?: error("Corpus row is not an object.") }
    val ids = rows.map { it["id"] as? String ?: error("Corpus row lacks an identifier.") }
    check(ids.size == spec.ids.size && ids.toSet() == spec.ids) {
        "Corpus IDs are empty, duplicate, missing or unexpected."
    }
    if (spec.matrixSha256 != null) {
        check(result["matrixSha256"] == spec.matrixSha256 && ids == spec.ids.toList()) {
            "Corpus matrix fingerprint or ordered case identities differ."
        }
    }
    if (isRaw) {
        check(
            nativeExit == 1 &&
                result["allPassed"] == false &&
                rows.count { it["status"] == "PASS" } == 136 &&
                rows.count { it["status"] == "FAIL" } == 14,
        ) {
            "Raw observations changed or known conformance failures were hidden."
        }
        val digestInput = StringBuilder()
        fun appendField(value: String?) {
            if (value == null) digestInput.append("-1:")
            else {
                digestInput.append(value.length).append(':')
                value.forEach { digestInput.append(it.code.toString(16).padStart(4, '0')) }
            }
        }
        rows.forEach { row ->
            listOf("id", "group", "adapter", "status", "outcome", "version", "failureClass")
                .forEach { key ->
                    val value = row[key]
                    check(value == null || value is String) { "Raw field has an invalid type." }
                    appendField(value as? String)
                }
            val observed = row["observed"] as? List<*> ?: error("Raw observations missing.")
            appendField(observed.size.toString())
            observed.forEach { appendField(it as? String ?: error("Raw token is not text.")) }
        }
        val digest =
            HexFormat.of()
                .formatHex(
                    MessageDigest.getInstance("SHA-256")
                        .digest(digestInput.toString().toByteArray(Charsets.US_ASCII)),
                )
        check(
            digest == "ba92cb1cc5173e0f996d6837b631362ce62bc1e4a6c2135fccfa1c3722422372" &&
                result["observationSha256"] == digest,
        ) {
            "Raw literal observations differ from the frozen150 results."
        }
    } else {
        check(
            nativeExit == 0 && result["allPassed"] == true && rows.all { it["status"] == "PASS" },
        ) {
            "Guarded product corpus failed."
        }
    }
}

data class SelectionReportControl(
    val name: String,
    val fields: Map<String, Any>,
    val nativeExit: Int = 0,
    val shouldReject: Boolean = true,
)

val selectionReportIntegrity =
    tasks.register("selectionReportIntegrityControls") {
        group = "verification"
        description = "Exercises actual report validation with altered matrix, IDs and outcomes."
        doLast {
            val spec = boundaryCorpora.single { it.taskName == "runXmlReferenceContracts" }
            val fingerprint = checkNotNull(spec.matrixSha256)
            val rows = spec.ids.map { mapOf("id" to it, "status" to "PASS") }
            val valid =
                linkedMapOf<String, Any>(
                    "completed" to true,
                    "allPassed" to true,
                    "matrix" to spec.matrix,
                    "matrixSha256" to fingerprint,
                    "cases" to rows,
                )
            val controls =
                listOf(
                    SelectionReportControl("valid", valid, shouldReject = false),
                    SelectionReportControl(
                        "wrong-hash",
                        valid + ("matrixSha256" to "0".repeat(64)),
                    ),
                    SelectionReportControl("missing-hash", valid - "matrixSha256"),
                    SelectionReportControl("numeric-hash", valid + ("matrixSha256" to 1)),
                    SelectionReportControl("reordered", valid + ("cases" to rows.asReversed())),
                    SelectionReportControl("missing-row", valid + ("cases" to rows.dropLast(1))),
                    SelectionReportControl(
                        "duplicate-row",
                        valid + ("cases" to (rows.dropLast(1) + rows.first())),
                    ),
                    SelectionReportControl(
                        "extra-row",
                        valid + ("cases" to (rows + mapOf("id" to "R999", "status" to "PASS"))),
                    ),
                    SelectionReportControl("failed-native", valid, nativeExit = 1),
                    SelectionReportControl("wrong-matrix", valid + ("matrix" to "unrecognized")),
                    SelectionReportControl(
                        "empty-rows",
                        valid + ("cases" to emptyList<Map<String, String>>()),
                    ),
                    SelectionReportControl("failed-summary", valid + ("allPassed" to false)),
                    SelectionReportControl(
                        "failed-row",
                        valid +
                            ("cases" to
                                rows.mapIndexed { index, row ->
                                    if (index == 0) row + ("status" to "FAIL") else row
                                }),
                    ),
                )
            for (control in controls) {
                val wasRejected =
                    try {
                        validateCoverageCorpus(
                            text = JsonOutput.toJson(control.fields),
                            spec = spec,
                            nativeExit = control.nativeExit,
                            isRaw = false,
                        )
                        false
                    } catch (_: IllegalStateException) {
                        true
                    }
                check(wasRejected == control.shouldReject) {
                    "Selection report control failed: ${control.name}"
                }
            }
            check(controls.size == 13 && controls.map { it.name }.distinct().size == controls.size)
            layout.buildDirectory
                .file("reports/intellij/selection-report-integrity.json")
                .get()
                .asFile
                .apply {
                    parentFile.mkdirs()
                    writeText(
                        JsonOutput.prettyPrint(
                            JsonOutput.toJson(
                                mapOf(
                                    "completed" to true,
                                    "matrix" to "selection-report-integrity-v1",
                                    "allPassed" to true,
                                    "controlCount" to controls.size,
                                    "controls" to controls.map { it.name },
                                    "scope" to "Report validation only; no product execution.",
                                ),
                            ),
                        ),
                    )
                }
        }
    }

tasks.named("runXmlReferenceContracts") { dependsOn(selectionReportIntegrity) }

tasks.named("runXmlSelectionContracts") { dependsOn(selectionReportIntegrity) }

tasks.named("runXmlReferenceGrammarContracts") { dependsOn(selectionReportIntegrity) }

tasks.named("runXmlSelectionBoundaryContracts") { dependsOn(selectionReportIntegrity) }

fun registerPrimaryCollector(spec: CoverageCorpus, isRaw: Boolean = false): TaskProvider<JavaExec> {
    val name = spec.taskName + "IntelliJ"
    val data = layout.buildDirectory.file("intellij/$name.ic")
    val agentOptions = layout.buildDirectory.file("intellij/$name.args")
    val log = layout.buildDirectory.file("reports/intellij/$name.log")
    val report = layout.buildDirectory.file("reports/intellij/$name.json")
    val output = ByteArrayOutputStream()
    val errors = ByteArrayOutputStream()
    val receipts =
        (if (isRaw) listOf("vendor") else listOf("core", "vendor")).associateWith { kind ->
            layout.buildDirectory.file("intellij/receipts/$kind-$name.properties").get().asFile
        }
    receipts.forEach { (kind, file) -> primaryReceipts.getValue(kind).add(file) }
    val executionIdentities = mutableMapOf<String, String>()
    val task =
        tasks.register<JavaExec>(name) {
            group = "verification"
            description =
                if (isRaw) "Collects all150 unchanged raw observations, retaining14 FAIL outcomes."
                else "Runs the unchanged ${spec.matrix} corpus with IntelliJ instrumentation."
            dependsOn(prepareCoverageIdentities)
            if (spec.matrixSha256 != null) dependsOn(selectionReportIntegrity)
            classpath = packagedCallerRuntime
            mainClass.set(spec.entryPoint)
            standardOutput = output
            errorOutput = errors
            isIgnoreExitValue = true
            doFirst {
                output.reset()
                errors.reset()
                data.get().asFile.delete()
                report.get().asFile.delete()
                receipts.values.forEach { it.delete() }
                executionIdentities.clear()
                receipts.keys.forEach { kind ->
                    val identity =
                        if (kind == "core") coreCoverageIdentity.get().asFile
                        else vendorCoverageIdentity.get().asFile
                    executionIdentities[kind] = coverageSha(identity)
                }
                val options = agentOptions.get().asFile
                options.parentFile.mkdirs()
                options.writeText(
                    data.get().asFile.absolutePath +
                        "\nfalse\nfalse\nfalse\nfalse\nkotlinxmlsigner\\.(?!verification\\.).*\nnl\\.adaptivity\\.xmlutil\\.core\\.KtXmlReader.*\n",
                )
                jvmArgs(
                    "-javaagent:${intellijAgent.singleFile.absolutePath}=${options.absolutePath}",
                )
            }
            doLast {
                val text = output.toString(Charsets.UTF_8)
                val stderr = errors.toString(Charsets.UTF_8)
                log.get().asFile.parentFile.mkdirs()
                log.get()
                    .asFile
                    .writeText("nativeExit=${executionResult.get().exitValue}\n$text\n$stderr")
                report.get().asFile.writeText(text)
                check(
                    !hasCoverageWarning(text + stderr),
                ) {
                    "Coverage collection warning remains blocking."
                }
                validateCoverageCorpus(text, spec, executionResult.get().exitValue, isRaw)
                if (spec.taskName == "runXmlReferenceContracts") {
                    val result =
                        JsonSlurper().parseText(text) as? Map<*, *>
                            ?: error("Reference capability report is not an object.")
                    validateReferenceAuditBinding(result, currentReferenceAuditBinding())
                }
                check(data.get().asFile.isFile && data.get().asFile.length() > 0) {
                    "Coverage data missing or empty."
                }
                receipts.forEach { (kind, receipt) ->
                    val identity =
                        if (kind == "core") coreCoverageIdentity.get().asFile
                        else vendorCoverageIdentity.get().asFile
                    check(coverageSha(identity) == executionIdentities.getValue(kind)) {
                        "Coverage identity changed during execution; old data cannot be rebound."
                    }
                    writeCoverageProperties(
                        receipt,
                        mapOf(
                            "schema" to "coverage-receipt-v1",
                            "corpus" to spec.matrix,
                            "identity" to executionIdentities.getValue(kind),
                            "data" to data.get().asFile.invariantSeparatorsPath,
                            "dataSha256" to coverageSha(data.get().asFile),
                            "log" to log.get().asFile.invariantSeparatorsPath,
                            "logSha256" to coverageSha(log.get().asFile),
                        ),
                    )
                }
                logger.lifecycle(
                    "${spec.matrix}: collection verified; raw conformance failures retained=$isRaw",
                )
            }
        }
    primaryCollectors.add(task)
    return task
}

val commonIds =
    listOf("D" to 33, "N" to 30, "L" to 3)
        .flatMap { (prefix, count) -> (1..count).map { prefix + it.toString().padStart(2, '0') } }
        .toSet()

registerPrimaryCollector(
    CoverageCorpus(
        "collectContracts",
        "kotlinxmlsigner.verification.MainKt",
        "canonical-document-v2",
        commonIds,
    ),
)

boundaryCorpora.forEach { registerPrimaryCollector(it) }

val rawIds =
    (listOf(
                "A" to 5,
                "B" to 7,
                "V" to 1,
                "S" to 15,
                "N" to 20,
                "G" to 2,
                "T" to 3,
                "D" to 4,
                "L" to 12,
                "U" to 3,
                "Q" to 8,
                "QA" to 10,
            )
            .flatMap { (prefix, count) ->
                (1..count).map { prefix + it.toString().padStart(2, '0') }
            } +
            listOf("F" to 16, "B" to 14).flatMap { (prefix, count) ->
                (1..count).flatMap { index ->
                    listOf("STRING", "READER").map { adapter ->
                        prefix + index.toString().padStart(2, '0') + "_" + adapter
                    }
                }
            })
        .toSet()
val rawSpec =
    CoverageCorpus(
        "collectRawObservations",
        "kotlinxmlsigner.verification.coverage.raw.RawParserObservations",
        "xmlutil-patch-quality-150-v1",
        rawIds,
    )

registerPrimaryCollector(rawSpec, isRaw = true)

val rawJacocoData = layout.buildDirectory.file("jacoco/raw150.exec")
val collectRawJacoco =
    tasks.register<JavaExec>("collectRawObservationsJaCoCo") {
        group = "verification"
        description =
            "Collects the same150 raw observations for JaCoCo, with all14 known failures visible."
        dependsOn(tasks.classes)
        classpath = packagedCallerRuntime
        mainClass.set(rawSpec.entryPoint)
        val captured = ByteArrayOutputStream()
        val errors = ByteArrayOutputStream()
        standardOutput = captured
        errorOutput = errors
        isIgnoreExitValue = true
        doFirst {
            captured.reset()
            errors.reset()
            rawJacocoData.get().asFile.delete()
        }
        doLast {
            val text = captured.toString(Charsets.UTF_8)
            val stderr = errors.toString(Charsets.UTF_8)
            layout.buildDirectory
                .file("reports/contracts/raw150-jacoco-stderr.log")
                .get()
                .asFile
                .apply {
                    parentFile.mkdirs()
                    writeText(stderr)
                }
            check(!hasCoverageWarning(text + stderr)) {
                "Raw JaCoCo collection emitted a blocking warning."
            }
            val report =
                layout.buildDirectory.file("reports/contracts/raw150-jacoco.json").get().asFile
            report.parentFile.mkdirs()
            report.writeText(text)
            validateCoverageCorpus(text, rawSpec, executionResult.get().exitValue, isRaw = true)
            check(rawJacocoData.get().asFile.isFile && rawJacocoData.get().asFile.length() > 0) {
                "Raw JaCoCo data missing."
            }
            logger.lifecycle(
                "Raw JaCoCo collection complete:136PASS/14FAIL; conformance remains failed.",
            )
        }
    }

jacoco.applyTo(collectRawJacoco.get())

collectRawJacoco.configure {
    extensions.configure<JacocoTaskExtension> {
        destinationFile = rawJacocoData.get().asFile
        includes = listOf("nl.adaptivity.xmlutil.core.KtXmlReader*")
    }
}

vendorCoverageReport.configure {
    dependsOn(collectRawJacoco)
    executionData(rawJacocoData)
}

for (kind in listOf("core", "vendor")) {
    val title = kind.replaceFirstChar { it.uppercaseChar() }
    val identity = if (kind == "core") coreCoverageIdentity else vendorCoverageIdentity
    val xml = layout.buildDirectory.file("reports/intellij/$kind.xml")
    val summary = layout.buildDirectory.file("reports/intellij/$kind.properties")
    val log = layout.buildDirectory.file("reports/intellij/$kind-report.log")
    val reporter =
        tasks.register<JavaExec>("intellij${title}CoverageReport") {
            group = "verification"
            dependsOn(primaryCollectors)
            classpath = packagedCallerRuntime + intellijReporter
            mainClass.set("kotlinxmlsigner.verification.coverage.CoverageReportMain")
            val captured = ByteArrayOutputStream()
            standardOutput = captured
            errorOutput = captured
            isIgnoreExitValue = true
            doFirst {
                captured.reset()
                xml.get().asFile.delete()
                summary.get().asFile.delete()
                setArgs(
                    listOf(
                        identity.get().asFile.absolutePath,
                        xml.get().asFile.absolutePath,
                        summary.get().asFile.absolutePath,
                    ) + primaryReceipts.getValue(kind).map { it.absolutePath },
                )
            }
            doLast {
                log.get().asFile.parentFile.mkdirs()
                val text = captured.toString(Charsets.UTF_8)
                log.get().asFile.writeText(text)
                logger.lifecycle(text)
                check(
                    executionResult.get().exitValue == 0 &&
                        !Regex("(?im)(?:^|\\s)(?:warning|warn)(?::|\\s)").containsMatchIn(text),
                ) {
                    "Coverage reporter failed or emitted warnings."
                }
                check(xml.get().asFile.isFile && summary.get().asFile.isFile) {
                    "Coverage report or summary missing."
                }
            }
        }
    tasks.register("intellij${title}CoverageVerify") {
        group = "verification"
        dependsOn(reporter)
        doLast {
            val values =
                Properties().apply { summary.get().asFile.reader(Charsets.UTF_8).use { load(it) } }
            check(
                values.getProperty("schema") == "coverage-summary-v1" &&
                    values.getProperty("kind") == kind &&
                    values.getProperty("identitySha256") == coverageSha(identity.get().asFile) &&
                    values.getProperty("xmlSha256") == coverageSha(xml.get().asFile),
            ) {
                "Coverage summary identity does not match measured inputs/output."
            }
            val lineCovered = values.getProperty("lineCovered").toLong()
            val lineTotal = values.getProperty("lineTotal").toLong()
            val branchCovered = values.getProperty("branchCovered").toLong()
            val branchTotal = values.getProperty("branchTotal").toLong()
            check(
                lineTotal > 0 &&
                    branchTotal > 0 &&
                    lineCovered in 0..lineTotal &&
                    branchCovered in 0..branchTotal,
            ) {
                "Coverage counters are empty or invalid."
            }
            check(
                values.getProperty("requiredLinePercent") == "95" &&
                    values.getProperty("requiredBranchPercent") == "90" &&
                    values.getProperty("linePass") == "true" &&
                    values.getProperty("branchPass") == "true" &&
                    lineCovered.toBigInteger() * 100.toBigInteger() >=
                        lineTotal.toBigInteger() * 95.toBigInteger() &&
                    branchCovered.toBigInteger() * 100.toBigInteger() >=
                        branchTotal.toBigInteger() * 90.toBigInteger(),
            ) {
                "IntelliJ $kind coverage failed95%/90%."
            }
        }
    }
}

val checkCoverageSources =
    tasks.register<JavaExec>("checkCoverageSources") {
        group = "verification"
        description =
            "Validate core source identity and reject missing or overlapping source roots."
        dependsOn(prepareCoverageIdentities)
        inputs.file(coreCoverageIdentity)
        inputs.files(coreKotlinRoots)
        classpath = sourceSets.main.get().runtimeClasspath + intellijReporter
        mainClass.set("kotlinxmlsigner.verification.coverage.CoverageSourceCheck")
        doFirst {
            setArgs(
                listOf(coreCoverageIdentity.get().asFile.absolutePath, temporaryDir.absolutePath),
            )
        }
    }

val coverageIntegrityCheck =
    tasks.register<JavaExec>("coverageIntegrityCheck") {
        group = "verification"
        description =
            "Requires15 nonempty integrity controls, including corrupt native-success data."
        dependsOn(primaryCollectors)
        classpath = packagedCallerRuntime + intellijReporter
        mainClass.set("kotlinxmlsigner.verification.coverage.CoverageIntegrityControls")
        val captured = ByteArrayOutputStream()
        standardOutput = captured
        errorOutput = captured
        isIgnoreExitValue = true
        doFirst {
            captured.reset()
            setArgs(
                listOf(
                    coreCoverageIdentity.get().asFile.absolutePath,
                    vendorCoverageIdentity.get().asFile.absolutePath,
                    primaryReceipts.getValue("core").first().absolutePath,
                    primaryReceipts.getValue("vendor").last().absolutePath,
                    layout.buildDirectory
                        .dir("coverage-integrity-controls")
                        .get()
                        .asFile
                        .absolutePath,
                ),
            )
        }
        doLast {
            val text = captured.toString(Charsets.UTF_8)
            val log =
                layout.buildDirectory.file("reports/intellij/integrity-controls.log").get().asFile
            log.parentFile.mkdirs()
            log.writeText(text)
            logger.lifecycle(text)
            check(
                executionResult.get().exitValue == 0 &&
                    !Regex("(?im)(?:^|\\s)(?:warning|warn)(?::|\\s)").containsMatchIn(text),
            ) {
                "Coverage integrity controls failed or emitted an unclassified warning."
            }
            val lines = text.lineSequence().filter { it.startsWith("{") }.toList()
            check(lines.size == 1) { "Integrity report missing or duplicated." }
            val result =
                JsonSlurper().parseText(lines.single()) as? Map<*, *>
                    ?: error("Integrity report is not an object.")
            check(
                result["completed"] == true &&
                    result["allPassed"] == true &&
                    result["matrix"] == "coverage-integrity-v2" &&
                    result["total"] == 16,
            ) {
                "Coverage integrity controls are incomplete."
            }
            val ids =
                layout.buildDirectory
                    .file("coverage-integrity-controls/controls.txt")
                    .get()
                    .asFile
                    .readLines()
            check(ids.size == 16 && ids.distinct().size == 16) {
                "Integrity controls are empty or duplicate."
            }
        }
    }

val coverageEngineComparison =
    tasks.register("coverageEngineComparison") {
        group = "verification"
        description =
            "Retains native counter differences on the same classes, source ownership and corpora."
        dependsOn(
            "vendorPatchCoverageSummary",
            "runtimeCoverageReport",
            "intellijCoreCoverageReport",
            "intellijVendorCoverageReport",
        )
        doLast {
            val legacy =
                JsonSlurper().parse(vendorDeltaJson.get().asFile) as? Map<*, *>
                    ?: error("JaCoCo comparison summary missing.")
            val oldRows =
                legacy["lines"] as? List<*> ?: error("JaCoCo owned line observations missing.")
            val oldIds = oldRows.map { row ->
                ((row as? Map<*, *>)?.get("line") as? Number)?.toString()?.toIntOrNull()
                    ?: error("JaCoCo owned line identifier invalid.")
            }
            val nativeXml = layout.buildDirectory.file("reports/intellij/vendor.xml").get().asFile
            val factory = javax.xml.parsers.DocumentBuilderFactory.newInstance()
            factory.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true)
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            factory.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, "")
            factory.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
            factory.isXIncludeAware = false
            factory.isExpandEntityReferences = false
            val document = factory.newDocumentBuilder().parse(nativeXml)
            val allSources = document.getElementsByTagName("sourcefile")
            val sources =
                (0 until allSources.length)
                    .map { allSources.item(it) }
                    .filter {
                        it.attributes.getNamedItem("name")?.nodeValue == "KtXmlReader.kt" &&
                            it.parentNode.attributes.getNamedItem("name")?.nodeValue ==
                                "nl/adaptivity/xmlutil/core"
                    }
            check(sources.size == 1) { "IntelliJ comparison source absent or duplicated." }
            val children = sources.single().childNodes
            val rows =
                (0 until children.length)
                    .map { children.item(it) }
                    .filter { it.nodeName == "line" }
                    .map { node ->
                        fun attribute(key: String): Int =
                            node.attributes.getNamedItem(key).nodeValue.toInt()
                        mapOf(
                            "line" to attribute("nr"),
                            "missedInstructions" to attribute("mi"),
                            "coveredInstructions" to attribute("ci"),
                            "missedBranches" to attribute("mb"),
                            "coveredBranches" to attribute("cb"),
                        )
                    }
                    .filter {
                        it.getValue("line") in oldIds &&
                            it.getValue("missedInstructions") + it.getValue("coveredInstructions") >
                                0
                    }
            val currentIds = rows.map { it.getValue("line") }
            check(
                oldIds.size == 51 &&
                    oldIds.distinct().size == 51 &&
                    currentIds.size == 51 &&
                    currentIds.distinct().size == 51 &&
                    oldIds.toSet() == currentIds.toSet(),
            ) {
                "Coverage engines did not measure the same exact51 owned source-line IDs."
            }
            val summaries =
                listOf("core", "vendor").associateWith { kind ->
                    Properties()
                        .apply {
                            layout.buildDirectory
                                .file("reports/intellij/$kind.properties")
                                .get()
                                .asFile
                                .reader(Charsets.UTF_8)
                                .use { load(it) }
                        }
                        .entries
                        .associate { it.key.toString() to it.value.toString() }
                }
            val legacyCoreXml =
                layout.buildDirectory
                    .file("reports/jacoco/runtimeCoverageReport/runtimeCoverageReport.xml")
                    .get()
                    .asFile
            val legacyFactory = javax.xml.parsers.DocumentBuilderFactory.newInstance()
            legacyFactory.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true)
            legacyFactory.setFeature(
                "http://apache.org/xml/features/nonvalidating/load-external-dtd",
                false,
            )
            legacyFactory.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, "")
            legacyFactory.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
            legacyFactory.isXIncludeAware = false
            legacyFactory.isExpandEntityReferences = false
            val legacyCoreDocument = legacyFactory.newDocumentBuilder().parse(legacyCoreXml)
            val nativeCounters = legacyCoreDocument.documentElement.childNodes
            val counterRows =
                (0 until nativeCounters.length)
                    .map { nativeCounters.item(it) }
                    .filter { it.nodeName == "counter" }
            val counterKinds = counterRows.map { it.attributes.getNamedItem("type").nodeValue }
            check(
                counterKinds.distinct().size == counterKinds.size &&
                    counterKinds.containsAll(listOf("LINE", "BRANCH")),
            ) {
                "JaCoCo core counters are absent or duplicate."
            }
            val legacyCore = counterRows.associate { node ->
                val covered = node.attributes.getNamedItem("covered").nodeValue.toLong()
                val missed = node.attributes.getNamedItem("missed").nodeValue.toLong()
                check(covered >= 0 && missed >= 0 && Math.addExact(covered, missed) > 0) {
                    "JaCoCo native counter is invalid or empty."
                }
                node.attributes.getNamedItem("type").nodeValue to
                    mapOf("covered" to covered, "missed" to missed)
            }
            val result =
                mapOf(
                    "completed" to true,
                    "schema" to "coverage-engine-comparison-v1",
                    "sameOwnedSourceLineIds" to oldIds.sorted(),
                    "jacocoVersion" to libs.versions.jacoco.get(),
                    "intellijVersion" to libs.versions.intellij.coverage.get(),
                    "jacocoVendor" to legacy,
                    "jacocoCore" to legacyCore,
                    "jacocoCoreXmlSha256" to coverageSha(legacyCoreXml),
                    "intellij" to summaries,
                    "intellijVendorLines" to rows,
                    "rawObservations" to
                        "Same150 observations,136PASS/14FAIL/native1; raw XML conformance remains failed.",
                    "interpretation" to
                        "Native intrinsic filters/counting differ; no manual counter adjustment, denominator equalization or performance ranking.",
                )
            val report =
                layout.buildDirectory.file("reports/intellij/engine-comparison.json").get().asFile
            report.parentFile.mkdirs()
            report.writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)))
        }
    }

val intellijCoverageAggregate =
    tasks.register("intellijCoverageAggregateVerify") {
        group = "verification"
        description =
            "Requires95%/90% for the aggregate of all owned Kotlin and maintained-patch code."
        dependsOn("intellijCoreCoverageVerify", "intellijVendorCoverageVerify")
        doLast {
            val components =
                listOf("core", "vendor").map { kind ->
                    Properties().apply {
                        layout.buildDirectory
                            .file("reports/intellij/$kind.properties")
                            .get()
                            .asFile
                            .reader(Charsets.UTF_8)
                            .use { load(it) }
                    }
                }
            fun total(key: String): Long =
                components.fold(0L) { sum, properties ->
                    Math.addExact(sum, properties.getProperty(key).toLong())
                }
            val lines = total("lineCovered")
            val allLines = total("lineTotal")
            val branches = total("branchCovered")
            val allBranches = total("branchTotal")
            check(
                allLines > 0 &&
                    allBranches > 0 &&
                    lines in 0..allLines &&
                    branches in 0..allBranches,
            ) {
                "Aggregate coverage is empty or invalid."
            }
            val linePass =
                lines.toBigInteger() * 100.toBigInteger() >=
                    allLines.toBigInteger() * 95.toBigInteger()
            val branchPass =
                branches.toBigInteger() * 100.toBigInteger() >=
                    allBranches.toBigInteger() * 90.toBigInteger()
            writeCoverageProperties(
                layout.buildDirectory.file("reports/intellij/aggregate.properties").get().asFile,
                mapOf(
                    "schema" to "coverage-aggregate-v1",
                    "components" to "core,vendor-modified-lines",
                    "lineCovered" to lines.toString(),
                    "lineTotal" to allLines.toString(),
                    "branchCovered" to branches.toString(),
                    "branchTotal" to allBranches.toString(),
                    "linePass" to linePass.toString(),
                    "branchPass" to branchPass.toString(),
                    "requiredLinePercent" to "95",
                    "requiredBranchPercent" to "90",
                ),
            )
            check(linePass && branchPass) { "Aggregate coverage failed95%/90%." }
        }
    }

data class ReferenceAuditBinding(
    val source: String,
    val androidClasses: String,
    val hostClasses: String,
    val dependencies: String,
)

// Opaque proof hashes refer to reviewed capability evidence. Current inputs are independently
// hashed here so a previously reviewed proof cannot silently qualify changed source or classes.
fun validateReferenceAuditBinding(report: Map<*, *>, actual: ReferenceAuditBinding) {
    check(report["closedResolverAudit"] == "HASH_BOUND") {
        "The required reference capability audit is pending."
    }
    val sha256 = Regex("[0-9a-f]{64}")
    val proof =
        report["closedResolverAuditSha256"] as? String
            ?: error("The capability proof hash is absent.")
    check(sha256.matches(proof)) { "The capability proof hash is malformed." }
    val expected =
        mapOf(
            "closedResolverSourceSha256" to actual.source,
            "closedResolverAndroidClassesSha256" to actual.androidClasses,
            "closedResolverHostClassesSha256" to actual.hostClasses,
            "closedResolverDependenciesSha256" to actual.dependencies,
        )
    expected.forEach { (field, fingerprint) ->
        val declared = report[field] as? String ?: error("Capability binding field absent: $field")
        check(sha256.matches(declared) && declared == fingerprint) {
            "Capability evidence does not bind the current inputs: $field"
        }
    }
}

fun referenceFingerprint(entries: List<Pair<String, String>>): String {
    check(entries.isNotEmpty() && entries.map { it.first }.distinct().size == entries.size) {
        "Capability input manifest is empty or contains duplicate names."
    }
    val digest = MessageDigest.getInstance("SHA-256")
    entries
        .sortedBy { it.first }
        .forEach { (name, hash) ->
            check(name.isNotEmpty() && name.none { it in "\t\r\n\\" }) {
                "Capability input manifest contains an invalid name."
            }
            digest.update("$name\t$hash\n".toByteArray(Charsets.UTF_8))
        }
    return HexFormat.of().formatHex(digest.digest())
}

fun referenceFileHash(input: File): String {
    check(input.isFile && input.length() > 0) {
        "Capability input is absent or empty: ${input.name}"
    }
    return coverageSha(input)
}

fun referenceFileFingerprint(entries: List<Pair<String, File>>): String =
    referenceFingerprint(entries.map { (name, input) -> name to referenceFileHash(input) })

fun currentReferenceAuditBinding(): ReferenceAuditBinding {
    val checkpointSource =
        rootProject.file(
            "verification/src/main/kotlin/kotlinxmlsigner/verification/XmlReferenceProbeSession.kt",
        )
    val sources =
        coreSourceInventory().toList() +
            ("kotlinxmlsigner/verification/XmlReferenceProbeSession.kt" to checkpointSource)
    val android =
        ZipFile(packagedCoreJar.get().asFile).use { archive ->
            archive
                .entries()
                .asSequence()
                .filter { it.name.endsWith(".class") }
                .map { entry ->
                    val hash =
                        archive.getInputStream(entry).use { stream ->
                            HexFormat.of()
                                .formatHex(
                                    MessageDigest.getInstance("SHA-256")
                                        .digest(stream.readAllBytes()),
                                )
                        }
                    entry.name to hash
                }
                .toList()
        }
    val checkpointClass = "kotlinxmlsigner/verification/XmlReferenceProbeSessions.class"
    val hostRoot = layout.buildDirectory.dir("classes/kotlin/main").get().asFile
    val host =
        android +
            ("verification/$checkpointClass" to
                referenceFileHash(hostRoot.resolve(checkpointClass)))
    val manifest =
        JsonSlurper()
            .parse(
                packagedArtifactManifest.get().asFile,
            ) as Map<*, *>
    check(manifest["schema"] == "kxs-android-consumer-artifacts-v1") {
        "Current packaged artifact inputs required."
    }
    val requiredLeaves =
        setOf(
            "org.jetbrains.kotlin:kotlin-stdlib",
            "org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm",
        )
    val libraries = manifest["runtimeLibraries"] as List<*>
    val leaves = libraries.mapNotNull { library ->
        val record = library as Map<*, *>
        val coordinate = record["coordinate"] as String
        if (coordinate.substringBeforeLast(':') !in requiredLeaves) {
            null
        } else {
            val implementation = record["implementation"] as Map<*, *>
            val input = File(implementation["path"] as String)
            check(input in packagedRuntimeJars.files) {
                "Capability leaf is outside the packaged runtime."
            }
            val hash = referenceFileHash(input)
            check(hash == implementation["sha256"]) { "Packaged capability leaf bytes differ." }
            coordinate to hash
        }
    }
    check(
        leaves.size == requiredLeaves.size &&
            leaves.map { it.first.substringBeforeLast(':') }.toSet() == requiredLeaves,
    ) {
        "The capability leaf dependency set is missing, duplicated or unexpected."
    }
    return ReferenceAuditBinding(
        source = referenceFileFingerprint(sources),
        androidClasses = referenceFingerprint(android),
        hostClasses = referenceFingerprint(host),
        dependencies =
            referenceFingerprint(
                leaves.map { (coordinate, hash) ->
                    coordinate.substringAfter(':').replace(':', '-') + ".jar" to hash
                },
            ),
    )
}

val referenceAuditBindingControls =
    tasks.register("referenceAuditBindingIntegrityControls") {
        group = "verification"
        description = "Rejects missing or stale reference capability proof bindings."
        doLast {
            val actual =
                ReferenceAuditBinding(
                    "1".repeat(64),
                    "2".repeat(64),
                    "3".repeat(64),
                    "4".repeat(64),
                )
            val valid =
                mapOf<String, Any>(
                    "closedResolverAudit" to "HASH_BOUND",
                    "closedResolverAuditSha256" to "5".repeat(64),
                    "closedResolverSourceSha256" to actual.source,
                    "closedResolverAndroidClassesSha256" to actual.androidClasses,
                    "closedResolverHostClassesSha256" to actual.hostClasses,
                    "closedResolverDependenciesSha256" to actual.dependencies,
                )
            validateReferenceAuditBinding(valid, actual)
            val rejected =
                linkedMapOf<String, Map<String, Any>>(
                    "pending" to (valid + ("closedResolverAudit" to "PENDING")),
                    "missing-proof" to (valid - "closedResolverAuditSha256"),
                    "malformed-proof" to (valid + ("closedResolverAuditSha256" to "invalid")),
                )
            val diagnostics =
                linkedMapOf(
                    "pending" to "audit is pending",
                    "missing-proof" to "hash is absent",
                    "malformed-proof" to "hash is malformed",
                )
            listOf("Source", "AndroidClasses", "HostClasses", "Dependencies").forEach { part ->
                val field = "closedResolver${part}Sha256"
                rejected["changed-$part"] = valid + (field to "6".repeat(64))
                rejected["missing-$part"] = valid - field
                diagnostics["changed-$part"] = field
                diagnostics["missing-$part"] = field
            }
            rejected.forEach { (id, report) ->
                val failure = runCatching {
                    validateReferenceAuditBinding(report, actual)
                }
                    .exceptionOrNull()
                check(
                    failure is IllegalStateException &&
                        failure.message?.contains(diagnostics.getValue(id)) == true,
                ) {
                    "Capability proof control did not produce its specific rejection: $id"
                }
            }
            val fixtureRoot =
                layout.buildDirectory.dir("reference-audit-binding-controls").get().asFile
            fixtureRoot.mkdirs()
            val first = fixtureRoot.resolve("first.bin").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val second = fixtureRoot.resolve("second.bin").apply { writeBytes(byteArrayOf(4, 5)) }
            val inputs = listOf("alpha.class" to first, "beta.class" to second)
            val fingerprint = referenceFileFingerprint(inputs)
            check(
                fingerprint == "920487b2df2065b643ea4e6ca259482c9f836320bd4f31cac475cf9d415fc393",
            ) {
                "The canonical capability manifest differs from the independently frozen byte vector."
            }
            check(referenceFileFingerprint(inputs.reversed()) == fingerprint)
            first.writeBytes(byteArrayOf(1, 2, 4))
            check(referenceFileFingerprint(inputs) != fingerprint)
            first.writeBytes(byteArrayOf(1, 2, 3))
            check(referenceFileFingerprint(inputs + ("gamma.class" to second)) != fingerprint)
            check(
                referenceFileFingerprint(listOf("renamed.class" to first, inputs[1])) !=
                    fingerprint,
            )
            val invalidManifests =
                mapOf(
                    "duplicate-name" to (inputs + inputs[0]),
                    "missing-file" to
                        listOf("missing.class" to fixtureRoot.resolve("absent.class")),
                    "invalid-name" to listOf("invalid\nname.class" to first),
                    "empty-manifest" to emptyList(),
                )
            invalidManifests.forEach { (id, entries) ->
                val failure = runCatching { referenceFileFingerprint(entries) }.exceptionOrNull()
                check(failure is IllegalStateException) {
                    "Invalid capability manifest was accepted: $id"
                }
            }
            val fingerprintControls =
                listOf(
                    "canonical-byte-vector",
                    "input-order",
                    "changed-bytes",
                    "added-file",
                    "renamed-file",
                ) + invalidManifests.keys
            val output =
                layout.buildDirectory
                    .file("reports/contracts/reference-audit-binding-integrity.json")
                    .get()
                    .asFile
            output.parentFile.mkdirs()
            output.writeText(
                JsonOutput.prettyPrint(
                    JsonOutput.toJson(
                        mapOf(
                            "completed" to true,
                            "allPassed" to true,
                            "matrix" to "reference-audit-binding-integrity-v1",
                            "controlCount" to rejected.size + 1 + fingerprintControls.size,
                            "controls" to listOf("valid") + rejected.keys + fingerprintControls,
                            "scope" to "Proof binding only; no product capability audit execution.",
                        ),
                    ),
                ),
            )
        }
    }

tasks.register("referenceAuditInputFingerprint") {
    group = "verification"
    description = "Records current capability audit inputs without approving their behavior."
    dependsOn(tasks.classes, ":core:compileReleaseKotlin")
    doLast {
        val actual = currentReferenceAuditBinding()
        val output =
            layout.buildDirectory
                .file("reports/contracts/reference-audit-current-inputs.json")
                .get()
                .asFile
        output.parentFile.mkdirs()
        output.writeText(
            JsonOutput.prettyPrint(
                JsonOutput.toJson(
                    mapOf(
                        "completed" to true,
                        "schema" to "reference-capability-input-fingerprint-v1",
                        "algorithm" to
                            "SHA-256 of ordinal-sorted relative name, TAB, lowercase raw-file SHA-256, LF; UTF-8 without BOM",
                        "sourceSha256" to actual.source,
                        "androidClassesSha256" to actual.androidClasses,
                        "hostClassesSha256" to actual.hostClasses,
                        "dependenciesSha256" to actual.dependencies,
                        "capabilityQualified" to false,
                        "scope" to
                            "Input identity only; a reviewed compiled capability audit remains mandatory.",
                    ),
                ),
            ),
        )
    }
}

listOf("runXmlReferenceContracts", "runXmlReferenceContractsIntelliJ").forEach { name ->
    tasks.named(name) {
        dependsOn(referenceAuditBindingControls, ":core:compileReleaseKotlin")
    }
}

val unpackPackagedProduct =
    tasks.register<Sync>("unpackPackagedProduct") {
        dependsOn(exportPackagedInputs)
        from(zipTree(packagedCoreJar)) { include("**/*.class") }
        into(packagedProductClasses)
    }

tasks.withType<JavaExec>().configureEach {
    if (name !in isolatedXmlCheckNames && name != checkCoverageSources.name) {
        dependsOn(compilePackagedCallers)
    }
}

tasks.named("runtimeCoverageReport") { dependsOn(unpackPackagedProduct) }

// The audited declaration is compiled separately to preserve the callback bytes inspected by R70.
// Only its three explicit class entries replace the PENDING bootstrap declaration.
val generatedR70Root =
    providers
        .gradleProperty("r70DeclarationDirectory")
        .map { directory ->
            val requested = File(directory)
            check(requested.isAbsolute) {
                "An explicit R70 declaration directory must be absolute."
            }
            val selected = requested.toPath().toAbsolutePath().normalize()
            val buildRoot =
                rootProject.layout.buildDirectory.get().asFile.toPath().toAbsolutePath().normalize()
            check(selected != buildRoot && selected.startsWith(buildRoot)) {
                "An explicit R70 declaration directory must stay inside the project build root."
            }
            var ancestor: Path? = selected
            while (ancestor != null) {
                val attributes =
                    try {
                        Files.readAttributes(
                            ancestor,
                            BasicFileAttributes::class.java,
                            LinkOption.NOFOLLOW_LINKS,
                        )
                    } catch (_: NoSuchFileException) {
                        null
                    }
                check(
                    attributes == null ||
                        (attributes.isDirectory &&
                            !attributes.isSymbolicLink &&
                            !attributes.isOther),
                ) {
                    "R70 declaration ancestors must be ordinary directories without reparse points."
                }
                ancestor = ancestor.parent
            }
            rootProject.layout.projectDirectory.dir(selected.toString())
        }
        .orElse(rootProject.layout.buildDirectory.dir("generated/verification-audit/r70"))
val generatedR70Source = generatedR70Root.map {
    it.file("kotlinxmlsigner/verification/XmlReferenceProbeAudit.kt")
}
val r70Declaration = sourceSets.create("r70Declaration")
val validateGeneratedR70Proof =
    tasks.register<Exec>("validateGeneratedR70Proof") {
        group = "verification"
        description =
            "Revalidates the exact local R70 declaration and all transitive live proof inputs."
        dependsOn(exportPackagedInputs)
        inputs.file(generatedR70Root.map { it.file("declaration-receipt.json") })
        inputs.files(rootProject.fileTree("tooling/verification-audit"))
        commandLine(
            "pwsh",
            "-NoLogo",
            "-NoProfile",
            "-File",
            rootProject.file("tooling/verification-audit/Validate-R70Proof.ps1"),
            "-DeclarationReceipt",
            generatedR70Root.get().file("declaration-receipt.json").asFile,
            "-ArtifactManifest",
            packagedArtifactManifest.get().asFile,
        )
    }

kotlin.sourceSets.named(r70Declaration.name) {
    kotlin.setSrcDirs(listOf(generatedR70Root))
    kotlin.include("kotlinxmlsigner/verification/XmlReferenceProbeAudit.kt")
}

r70Declaration.compileClasspath = files(packagedRuntimeJars)

tasks.named<KotlinJvmCompile>(r70Declaration.getCompileTaskName("kotlin")) {
    dependsOn(exportPackagedInputs, validateGeneratedR70Proof)
    compilerOptions.moduleName.set("KotlinXmlSigner:verification")
    inputs.file(generatedR70Root.map { it.file("declaration-receipt.json") })
    doFirst {
        check(generatedR70Source.get().asFile.isFile) { "Fresh R70 declaration is required." }
        val receipt =
            JsonSlurper()
                .parse(
                    generatedR70Root.get().file("declaration-receipt.json").asFile,
                ) as Map<*, *>
        val declaration = receipt["source"] as Map<*, *>
        val proof = receipt["proof"] as Map<*, *>
        check(coverageSha(generatedR70Source.get().asFile) == declaration["sha256"])
        check(coverageSha(File(proof["path"] as String)) == proof["sha256"])
        check(receipt["templateMustBeExcluded"] == true)
    }
}

val r70ReplacementClasses =
    listOf(
        "kotlinxmlsigner/verification/XmlReferenceAuditStatus.class",
        "kotlinxmlsigner/verification/XmlReferenceAuditEvidence.class",
        "kotlinxmlsigner/verification/XmlReferenceProbeAudit.class",
    )
val admittedInternalCallers =
    tasks.register<Zip>("packageAdmittedInternalCallers") {
        group = "verification"
        dependsOn(tasks.classes, r70Declaration.classesTaskName)
        archiveFileName.set("admitted-internal-callers.jar")
        destinationDirectory.set(layout.buildDirectory.dir("qualified-callers"))
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
        duplicatesStrategy = DuplicatesStrategy.FAIL
        from(sourceSets.main.get().output) { exclude(r70ReplacementClasses) }
        from(r70Declaration.output) { include(r70ReplacementClasses) }
        doFirst {
            val emitted =
                fileTree(layout.buildDirectory.dir("classes/kotlin/r70Declaration")) {
                        include("**/*.class")
                    }
                    .files
                    .map {
                        it.relativeTo(
                                layout.buildDirectory
                                    .dir("classes/kotlin/r70Declaration")
                                    .get()
                                    .asFile,
                            )
                            .invariantSeparatorsPath
                    }
                    .toSet()
            check(emitted == r70ReplacementClasses.toSet()) {
                "Generated R70 declaration class scope differs."
            }
        }
        doLast {
            val original = layout.buildDirectory.dir("classes/kotlin/main").get().asFile
            val replacement =
                layout.buildDirectory.dir("classes/kotlin/r70Declaration").get().asFile
            val files = original.walkTopDown().filter { it.isFile }.toList()
            val hasConstructorProbe =
                opcCoverageScope?.second?.get("internalSignatureLimits") == true
            val constructorProbe =
                original.resolve(
                    "kotlinxmlsigner/qualification/limits/SignatureLimitConstructorProbeKt.class",
                )
            val fiscalClassCount =
                if (opcCoverageScope?.second?.get("fiscalExpandedBinding") != null) 22 else 0
            val odfClassCount = if (as4OdfCollector || odfReadCollector) 3 else 0
            val expectedClassCount =
                845 + (if (hasConstructorProbe) 1 else 0) + fiscalClassCount + odfClassCount
            check(
                constructorProbe.isFile == hasConstructorProbe &&
                    files.count { it.extension == "class" } == expectedClassCount &&
                    files.count { it.extension == "kotlin_module" } == 1 &&
                    files.size == expectedClassCount + 1,
            ) {
                "Bootstrap caller ownership differs from the declared class/metadata scope."
            }
            val expected = files.associate { file ->
                val relative = file.relativeTo(original).invariantSeparatorsPath
                relative to
                    coverageSha(
                        if (relative in r70ReplacementClasses) replacement.resolve(relative)
                        else file,
                    )
            }
            ZipFile(archiveFile.get().asFile).use { archive ->
                val entries = archive.entries().asSequence().filter { !it.isDirectory }.toList()
                check(
                    entries.size == files.size && entries.map { it.name }.toSet() == expected.keys,
                ) {
                    "Admitted caller archive has extra, duplicate or missing resources."
                }
                entries.forEach { entry ->
                    val hash =
                        archive.getInputStream(entry).use { stream ->
                            HexFormat.of()
                                .formatHex(
                                    MessageDigest.getInstance("SHA-256")
                                        .digest(stream.readAllBytes()),
                                )
                        }
                    check(hash == expected.getValue(entry.name)) {
                        "Admitted caller archive changes a preserved resource or declaration class."
                    }
                }
            }
        }
    }

if (providers.gradleProperty("r70DeclarationDirectory").isPresent) {
    val referenceRuntime =
        files(
            admittedInternalCallers.flatMap { it.archiveFile },
            poolSourceSets.filterKeys { it != "internal" }.values.map { it.output },
            packagedCoreJar,
            packagedRuntimeJars,
        )
    listOf("runXmlReferenceContracts", "runXmlReferenceContractsIntelliJ").forEach { name ->
        tasks.named<JavaExec>(name) {
            dependsOn(admittedInternalCallers)
            classpath = referenceRuntime
        }
    }
}

val jacocoRuntimeAgentFile = layout.buildDirectory.file("agents/jacocoagent.jar")
val stageJacocoRuntimeAgent =
    tasks.register("stageJacocoRuntimeAgent") {
        inputs.files(configurations.named("jacocoAgent"))
        outputs.file(jacocoRuntimeAgentFile)
        doLast {
            val selected = configurations.getByName("jacocoAgent").singleFile
            val output = jacocoRuntimeAgentFile.get().asFile
            ZipFile(selected).use { archive ->
                val entries =
                    archive.entries().asSequence().filter { it.name == "jacocoagent.jar" }.toList()
                check(entries.size == 1) {
                    "The locked JaCoCo distribution must contain one runtime agent."
                }
                output.parentFile.mkdirs()
                archive.getInputStream(entries.single()).use { input ->
                    output.outputStream().use { input.copyTo(it) }
                }
            }
            JarFile(output).use { jar ->
                val premain = jar.manifest.mainAttributes.getValue("Premain-Class")
                check(
                    premain != null &&
                        Regex("org\\.jacoco\\.agent\\.rt\\.internal_[A-Za-z0-9]+\\.PreMain")
                            .matches(premain),
                ) {
                    "The extracted JaCoCo JAR is not its native runtime agent."
                }
            }
        }
    }

tasks.register("exportPackagedCallerInputs") {
    group = "verification"
    description =
        "Exports current caller/source identities after the local R70 declaration is compiled."
    dependsOn(compilePackagedCallers, admittedInternalCallers, stageJacocoRuntimeAgent)
    val output = layout.buildDirectory.file("${coreVerificationPrefix}reports/caller-inputs.json")
    inputs.file(sourceManifestFile)
    if (as4PoolsEnabled) {
        dependsOn(requireNotNull(as4BridgeArchive))
        inputs.file(requireNotNull(as4BridgeJar))
        inputs.files(as4SourceSets.values.map { it.output })
    }
    inputs.files(allCallerOutputs, admittedInternalCallers.flatMap { it.archiveFile })
    inputs.files(
        envelopingPublic.output,
        detachedPublic.output,
        multiReferencePublic.output,
        multiSignaturePublic.output,
        packagedRuntimeJars,
    )
    inputs.file(envelopingSourceManifest)
    inputs.file(detachedSourceManifest)
    inputs.file(multiReferenceSourceManifest)
    inputs.file(multiSignatureSourceManifest)
    inputs.file(generatedR70Source)
    inputs.file(packagedCoreJar)
    inputs.files(intellijAgent, jacocoRuntimeAgentFile)
    inputs.files(sourceSets.main.get().compileClasspath)
    outputs.file(output)
    doLast {
        fun record(path: File): Map<String, Any> =
            mapOf(
                "path" to path.absolutePath,
                "bytes" to path.length(),
                "sha256" to coverageSha(path),
            )
        readEnvelopingSources()
        readDetachedSources()
        readMultiReferenceSources()
        readMultiSignatureSources()
        val memberships = curatedSourceRecords.map { it as Map<*, *> }
        val groupedSources = memberships.groupBy { it["path"] as String }
        val expectedMemberships =
            (opcCoverageScope?.second?.get("sourceMemberships") as? Int) ?: 261
        val expectedUniqueSources = (opcCoverageScope?.second?.get("sources") as? Int) ?: 257
        check(
            memberships.size == expectedMemberships && groupedSources.size == expectedUniqueSources,
        ) {
            "The caller pools differ from the selected source inventory."
        }
        val sharedSources = groupedSources.filterValues { it.size > 1 }
        check(sharedSources.keys == setOf("verification/src/main/kotlin/$envelopingKeySource")) {
            "Only the explicitly shared paired-key loader may belong to five isolated pools."
        }
        val sharedMemberships = sharedSources.values.single()
        check(
            sharedMemberships.size == 5 &&
                sharedMemberships.map { it["pool"] }.toSet() ==
                    setOf(
                        "ecdsa-engine-paired",
                        "enveloping",
                        "detached",
                        "multireference",
                        "multisignature",
                    ) &&
                sharedMemberships.map { it["sha256"] }.toSet().size == 1,
        ) {
            "Shared paired-key loader identity or isolated pool membership differs."
        }
        val exportedSourceSets =
            poolSourceSets +
                linkedMapOf(
                    "enveloping" to envelopingPublic,
                    "detached" to detachedPublic,
                    "multireference" to multiReferencePublic,
                    "multisignature" to multiSignaturePublic,
                ) +
                as4SourceSets
        val pools = exportedSourceSets.map { (name, sourceSet) ->
            val internal = name == "internal"
            val archive = internal || name == "as4-bridge"
            val container =
                when {
                    internal -> admittedInternalCallers.get().archiveFile.get().asFile
                    name == "as4-bridge" -> requireNotNull(as4BridgeJar).get().asFile
                    name == "public" && opcPublicCallerOutput != null ->
                        opcPublicCallerOutput.get().asFile
                    else ->
                        layout.buildDirectory.dir("classes/kotlin/${sourceSet.name}").get().asFile
                }
            val resources =
                if (archive)
                    ZipFile(container).use { zip ->
                        zip.entries()
                            .asSequence()
                            .filter { !it.isDirectory }
                            .map { entry ->
                                val hash =
                                    zip.getInputStream(entry).use { stream ->
                                        HexFormat.of()
                                            .formatHex(
                                                MessageDigest.getInstance("SHA-256")
                                                    .digest(stream.readAllBytes()),
                                            )
                                    }
                                mapOf(
                                    "resource" to entry.name,
                                    "bytes" to entry.size,
                                    "sha256" to hash,
                                )
                            }
                            .toList()
                    }
                else
                    container
                        .walkTopDown()
                        .filter { it.isFile }
                        .map { path ->
                            mapOf(
                                "resource" to path.relativeTo(container).invariantSeparatorsPath,
                                "bytes" to path.length(),
                                "sha256" to coverageSha(path),
                            )
                        }
                        .toList()
            val sources =
                curatedSourceRecords
                    .map { it as Map<*, *> }
                    .filter { it["pool"] == name }
                    .map { source ->
                        val original = rootProject.file(source["path"] as String)
                        record(
                            if (internal && original.name == "XmlReferenceProbeAudit.kt")
                                generatedR70Source.get().asFile
                            else original,
                        )
                    }
            mapOf(
                "name" to name,
                "kind" to if (archive) "JAR" else "DIRECTORY",
                "path" to container.absolutePath,
                "resources" to resources.sortedBy { it["resource"] as String },
                "sourceInputs" to sources,
                "friend" to
                    (name !in
                        setOf(
                            "public",
                            "enveloping",
                            "detached",
                            "multireference",
                            "multisignature",
                            "as4-transport",
                        )),
                "taskPath" to ":verification:${sourceSet.getCompileTaskName("kotlin")}",
                "analysisClasspath" to
                    (when (name) {
                            "as4-bridge",
                            "as4-transport" -> sourceSet.compileClasspath.files.toList()
                            "enveloping",
                            "detached",
                            "multireference",
                            "multisignature" ->
                                listOf(packagedCoreJar.get().asFile) +
                                    packagedRuntimeJars.files.sortedBy { it.name }
                            else -> sourceSets.main.get().compileClasspath.files.toList()
                        })
                        .map(::record),
            ) + if (archive) record(container) else emptyMap()
        }
        val result =
            mapOf(
                "schema" to "kxs-packaged-caller-inputs-v1",
                "pools" to pools,
                "runtimeProfiles" to callerRuntimeProfiles,
                "productJar" to record(packagedCoreJar.get().asFile),
                "runtimeJars" to packagedRuntimeJars.files.sortedBy { it.name }.map(::record),
                "agents" to
                    mapOf(
                        "INTELLIJ" to record(intellijAgent.singleFile),
                        "JACOCO" to record(jacocoRuntimeAgentFile.get().asFile),
                    ),
                "analysisClasspath" to sourceSets.main.get().compileClasspath.files.map(::record),
                "qualification" to "SOURCE_AND_OUTPUT_IDENTITY_ONLY",
            ) +
                (if (as4OdfCollector) mapOf("as4OdfCollector" to true) else emptyMap()) +
                (if (as4OrdinaryCollector) mapOf("as4OrdinaryCollector" to true) else emptyMap()) +
                (if (odfReadCollector) mapOf("odfReadCollector" to true) else emptyMap()) +
                (if (fiscalStandaloneCollector) mapOf("fiscalStandaloneCollector" to true)
                else emptyMap()) +
                (if (fiscalProfile076Collector) mapOf("fiscalProfile076Collector" to true)
                else emptyMap())
        output.get().asFile.apply {
            parentFile.mkdirs()
            writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)) + "\n")
        }
    }
}

val coverageNativeChecks =
    tasks.register<JavaCompile>("compileCoverageNativeChecks") {
        group = "verification"
        dependsOn(admittedInternalCallers)
        source(rootProject.file("tooling/coverage-reporting/src/kxscoverageqa/NativeChecks.java"))
        classpath =
            files(
                admittedInternalCallers.flatMap { it.archiveFile },
                packagedCoreJar,
                packagedRuntimeJars,
                intellijReporter,
                configurations.named("jacocoAnt"),
            )
        destinationDirectory.set(layout.buildDirectory.dir("coverage-native-checks"))
        javaCompiler.set(
            javaToolchains.compilerFor { languageVersion.set(JavaLanguageVersion.of(27)) },
        )
        options.release.set(27)
        options.encoding = "UTF-8"
        options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
    }

tasks.register("exportCoverageToolInputs") {
    group = "verification"
    description = "Exports selected reporter APIs and freshly compiled native integrity controls."
    dependsOn(coverageNativeChecks)
    val output = layout.buildDirectory.file("reports/coverage-tool-inputs.json")
    val reportingPackage = rootProject.file("tooling/coverage-reporting/package-manifest.json")
    inputs.files(intellijReporter, configurations.named("jacocoAnt"))
    inputs.files(coverageNativeChecks.flatMap { it.destinationDirectory })
    inputs.file(reportingPackage)
    outputs.file(output)
    doLast {
        fun record(path: File): Map<String, Any> =
            mapOf(
                "path" to path.absolutePath,
                "bytes" to path.length(),
                "sha256" to coverageSha(path),
            )
        val classesRoot = coverageNativeChecks.get().destinationDirectory.get().asFile
        val classes = classesRoot.walkTopDown().filter { it.isFile }.toList()
        check(classes.size == 2 && classes.all { it.extension == "class" }) {
            "Expected the exact two-class native reporter-control program."
        }
        val result =
            mapOf(
                "schema" to "kxs-native-coverage-tools-v1",
                "intellijVersion" to libs.versions.intellij.coverage.get(),
                "jacocoVersion" to libs.versions.jacoco.get(),
                "intellijLibraries" to intellijReporter.files.sortedBy { it.name }.map(::record),
                "jacocoLibraries" to
                    configurations.getByName("jacocoAnt").files.sortedBy { it.name }.map(::record),
                "nativeChecksDirectory" to classesRoot.absolutePath,
                "nativeChecksResources" to
                    classes.map {
                        record(it) +
                            ("resource" to it.relativeTo(classesRoot).invariantSeparatorsPath)
                    },
                "nativeChecksSource" to
                    record(
                        rootProject.file(
                            "tooling/coverage-reporting/src/kxscoverageqa/NativeChecks.java",
                        ),
                    ),
                "reportingPackage" to record(reportingPackage),
                "nativeControlsExecuted" to false,
            )
        output.get().asFile.apply {
            parentFile.mkdirs()
            writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)) + "\n")
        }
    }
}

for (kind in listOf("core", "vendor")) {
    tasks.register<JacocoReport>(
        "matched${kind.replaceFirstChar(Char::uppercaseChar)}JacocoReport",
    ) {
        group = "verification"
        description =
            "Generates native JaCoCo comparison XML from every trace in the selected coverage registry."
        val collection = providers.gradleProperty("matchedCollectionRoot").map { file(it) }
        val target = providers.gradleProperty("matchedReportRoot").map { file(it) }
        val registry = JsonSlurper().parse(coreRegistryFile.asFile) as Map<*, *>
        val groups = (registry["groups"] as List<*>).map { (it as Map<*, *>)["group"] as String }
        val expectedGroups = (opcCoverageScope?.second?.get("groupsPerEngine") as? Int) ?: 37
        check(groups.size == expectedGroups && groups.distinct().size == expectedGroups)
        executionData.setFrom(
            collection.map { directory ->
                groups.map { directory.resolve("native/JACOCO/$it.exec") }
            },
        )
        classDirectories.setFrom(intellijInputRoot.map { it.dir("$kind/classes") })
        sourceDirectories.setFrom(intellijInputRoot.map { it.dir("$kind/sources") })
        inputs.file(coreRegistryFile)
        inputs.file(if (kind == "core") coreCoverageIdentity else vendorCoverageIdentity)
        reports {
            xml.required.set(true)
            xml.outputLocation.set(layout.file(target.map { it.resolve("JACOCO/$kind.xml") }))
            html.required.set(false)
            csv.required.set(false)
        }
        doFirst {
            val nativeFiles = groups.map { collection.get().resolve("native/JACOCO/$it.exec") }
            check(nativeFiles.all { it.isFile && it.length() > 0 }) {
                "Current matched native traces are missing."
            }
            check(
                fileTree(collection.get().resolve("native/JACOCO")) { include("*") }
                    .files
                    .toSet() == nativeFiles.toSet(),
            ) {
                "Extra, old or partial native traces cannot enter the matched report."
            }
        }
    }
}
