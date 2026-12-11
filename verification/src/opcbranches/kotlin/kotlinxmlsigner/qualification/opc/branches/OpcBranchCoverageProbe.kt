package kotlinxmlsigner.qualification.opc.branches

import java.io.File
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.OpcPackageOpenException
import kotlinxmlsigner.OpcPackageOpenRejection
import kotlinxmlsigner.OpcPackageVerifier
import kotlinxmlsigner.OpcPartCoverage
import kotlinxmlsigner.OpcVerificationRejection
import kotlinxmlsigner.XmlSignatureCheckState

internal object OpcBranchCoverageProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        val cases = valid + invalidManifest + invalidSelectors + invalidMetadata
        check(arguments.size == cases.size + 1)
        val encodedKey = File(arguments.first()).readBytes()
        val signer = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(encodedKey))
        val fixtures = cases.zip(arguments.drop(1).map(::File)).toMap()
        check(fixtures.all { (id, file) -> file.name == "$id.package" })
        val sample = SignedPackages(fixtures, signer)
        for (case in valid) {
            sample.assertVerified(case)
            pass(case)
        }
        for (case in invalidManifest) {
            sample.assertVerificationRejected(case, OpcVerificationRejection.MANIFEST_REJECTED)
            pass(case)
        }
        for (case in invalidSelectors) {
            sample.assertVerificationRejected(
                case,
                OpcVerificationRejection.PACKAGE_METADATA_REJECTED,
            )
            pass(case)
        }
        for (case in invalidMetadata) {
            sample.assertMetadataRejected(case)
            pass(case)
        }
    }

    private fun pass(case: String) =
        System.out.println(case.uppercase().replace(oldChar = '-', newChar = '_'))
}

private class SignedPackages(
    private val fixtures: Map<String, File>,
    private val signer: PublicKey,
) {
    private val verifier = OpcPackageVerifier()

    private suspend fun open(case: String) = verifier.open(fixtures.getValue(case))

    suspend fun assertVerified(case: String) {
        val packageValue = open(case)
        val result = packageValue.verify(packageValue.signatures().single(), signer)
        check(result.integrity == XmlSignatureCheckState.VALID && result.rejection == null) {
            "Unexpected result for $case: ${result.rejection?.name.orEmpty()}"
        }
        val content = checkNotNull(result.content)
        check(content.verifiedReferences().map { it.partName to it.coverage } == expectedReferences)
        check(
            checkNotNull(content.copyWholePart("/doc.xml")).decodeToString() ==
                "<doc>Original</doc>",
        )
        check(content.copyWholePart(RELATIONSHIP_PART) == null)
        check("/metadata/guides.xml" in content.unreferencedParts())
    }

    suspend fun assertVerificationRejected(case: String, reason: OpcVerificationRejection) {
        val packageValue = open(case)
        val result = packageValue.verify(packageValue.signatures().single(), signer)
        check(result.integrity == XmlSignatureCheckState.NOT_EVALUATED && result.content == null) {
            case
        }
        check(result.rejection == reason) {
            "Unexpected manifest result for $case: ${result.rejection?.name.orEmpty()}"
        }
    }

    suspend fun assertMetadataRejected(case: String) {
        try {
            open(case)
            error("Expected metadata rejection for $case")
        } catch (failure: OpcPackageOpenException) {
            check(failure.reason == OpcPackageOpenRejection.METADATA_REJECTED) { case }
        }
    }
}

private const val RELATIONSHIP_PART = "/metadata/_rels/records.xml.rels"
private val expectedReferences =
    listOf(
        "/doc.xml" to OpcPartCoverage.WHOLE_PART,
        "/_rels/.rels" to OpcPartCoverage.RELATIONSHIP_SELECTION,
        "/properties.xml" to OpcPartCoverage.CANONICAL_XML,
        RELATIONSHIP_PART to OpcPartCoverage.RELATIONSHIP_SELECTION,
    )
private val valid = listOf("relationship-group", "empty-selection", "digest-comments")
private val invalidManifest =
    listOf(
        "manifest-attribute",
        "empty-manifest",
        "reference-element",
        "reference-attribute",
        "missing-uri",
        "missing-media-query",
        "relative-uri",
        "other-media-query",
        "digest-field-count",
        "digest-field-order",
        "digest-method-attribute",
        "digest-value-attribute",
        "digest-value-child",
        "empty-chain",
        "chain-attribute",
        "canonical-parameters",
        "canonical-algorithm",
    )
private val invalidSelectors =
    listOf(
        "selector-element",
        "empty-selectors",
        "selector-attribute",
        "selector-name",
    )
private val invalidMetadata =
    listOf(
        "relationship-extra-attribute",
        "relationship-incomplete",
        "relationship-unsupported-mode",
        "relationship-empty-type",
    )
