package kotlinxmlsigner.verification.certificate

import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.OfflineTimestampPathAssessor
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequest
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator

private const val REPRESENTATION_FIXTURES = 6
private const val REPRESENTATION_CASES = 8
private const val IMPRINT_BYTES = 32
private const val POLICY = "1.2.3.4"

internal object RunPathRepresentationCorpus {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        val (variants, base) = loadPairedPathCorpora(arguments, REPRESENTATION_FIXTURES)
        val leaf = base.getValue("N_TSA.der")
        val path = listOf(leaf, base.getValue("N_INTER.der"))
        val response =
            TimestampResponseAuthenticator()
                .authenticate(
                    encodedResponse = base.getValue("N_TSA.response"),
                    expectedRequest =
                        TimestampRequest(
                            algorithm = TimestampDigestAlgorithm.SHA_256,
                            digest = ByteArray(IMPRINT_BYTES),
                            requestedPolicy = POLICY,
                        ),
                    signerCertificates = listOf(leaf),
                    acceptedPolicies = setOf(POLICY),
                )
        check(response is AuthenticatedTimestampResponse)
        val root = base.getValue("N_ROOT.der")
        val assessor = OfflineTimestampPathAssessor()
        val date = Instant.parse("2026-06-01T00:00:00Z")
        val rows =
            representationCases(variants, root).map { (id, anchor) ->
                val result =
                    assessor.assess(
                        authenticated = response,
                        orderedPath = path,
                        explicitAnchors = listOf(anchor),
                        validationTime = date,
                    )
                val selected = result.acceptedAnchorDer
                check(!result.isTrustedEvidence && !result.isXadesTimestampEligible)
                if (result.path == OfflinePathStatus.PATH_ACCEPTED) {
                    check(checkNotNull(selected).contentEquals(anchor))
                } else {
                    check(selected == null)
                }
                val outcome = if (selected != null) "ANCHOR_SELECTED" else "NO_ANCHOR"
                "$id\t${result.path}_$outcome"
            }
        System.out.println(orderedReport(rows, REPRESENTATION_CASES))
    }
}

private fun representationCases(
    variants: Map<String, ByteArray>,
    root: ByteArray,
): List<Pair<String, ByteArray>> =
    listOf(
        "P054.signed-v3-canonical-options" to root,
        "P054.unsupported-version" to variants.getValue("UNSUPPORTED_VERSION.der"),
        "P054.explicit-default-version" to variants.getValue("EXPLICIT_DEFAULT_VERSION.der"),
        "P054.duplicated-extension-wrapper" to
            variants.getValue("DUPLICATED_EXTENSION_WRAPPER.der"),
        "P054.wrong-extension-wrapper-child" to
            variants.getValue("WRONG_EXTENSION_WRAPPER_CHILD.der"),
        "P056.signed-whole-second-utc" to root,
        "P056.fractional-generalized-validity" to
            variants.getValue("FRACTIONAL_GENERALIZED_VALIDITY.der"),
        "P056.generalized-for-utc-range" to variants.getValue("GENERALIZED_FOR_UTC_RANGE.der"),
    )
