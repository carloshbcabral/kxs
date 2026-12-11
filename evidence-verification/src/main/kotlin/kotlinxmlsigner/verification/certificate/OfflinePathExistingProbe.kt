package kotlinxmlsigner.verification.certificate

import java.security.Provider
import java.security.Security
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.evidence.certificate.OfflinePathResult
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.OfflineTimestampPathAssessor
import kotlinxmlsigner.evidence.certificate.OfflineUnassessed
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.verification.TimestampResponseCertificates
import kotlinxmlsigner.verification.TimestampResponseVectors1
import kotlinxmlsigner.verification.responseAuthenticate

private const val PARENT_COUNT = 74
private const val DER_LENGTH_PREFIX_END = 4

internal object OfflinePathExistingProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.contentEquals(arrayOf("--case-manifest"))) {
            System.out.println(
                OfflinePathExistingCases.all().joinToString("\n") { case ->
                    listOf(
                            case.id,
                            case.input.name,
                            case.date.toString(),
                            case.expected.name,
                            "NEX",
                        )
                        .joinToString("\t")
                },
            )
        } else {
            require(arguments.isEmpty()) { "The offline path probe accepts only --case-manifest." }
            val report = runOfflinePathExistingProbe()
            System.out.println(report)
            check(report.startsWith("""{"completed":true,"allExecutedPassed":true,""")) {
                "An executed offline path case failed."
            }
        }
    }
}

/**
 * Executes the existing-public-DER slice of the common74-parent matrix.
 *
 * Unimplemented parents remain explicitly NEX; this runner never declares the whole matrix complete
 * or claims Android qualification from a host run.
 */
public suspend fun runOfflinePathExistingProbe(): String {
    val response = responseAuthenticate(TimestampResponseVectors1.values.first())
    check(response is AuthenticatedTimestampResponse) { "The seed response did not authenticate." }
    val cases = OfflinePathExistingCases.all()
    check(cases.map { it.id }.toSet().size == cases.size) { "Duplicate offline path subcase." }
    val observations = cases.map { observe(it, response) }
    val parents = (1..PARENT_COUNT).map { "P" + it.toString().padStart(3, '0') }
    val parentRows =
        parents.joinToString(",") { parent ->
            val children = observations.filter { it.id.substringBefore('.') == parent }
            val status =
                when {
                    children.isEmpty() -> "NEX"
                    children.all { it.isPassed } -> "PASS"
                    else -> "FAIL"
                }
            """{"id":"$parent","status":"$status"}"""
        }
    val rows =
        observations.joinToString(",") { row ->
            """{"id":"${row.id}","status":"${if (row.isPassed) "PASS" else "FAIL"}","observation":"${row.observation}"}"""
        }
    val isAllPassed = observations.all { it.isPassed }
    return """{"completed":true,"allExecutedPassed":$isAllPassed,"matrixComplete":false,"scope":"existing-public-DER path-only slice; revocation/time unassessed","executedSubcases":${observations.size},"parents":[$parentRows],"cases":[$rows]}"""
}

private data class PathObservation(val id: String, val isPassed: Boolean, val observation: String)

private class PathCaseAssertionException(message: String) : IllegalStateException(message)

private fun pathCaseCheck(condition: Boolean, message: () -> String) {
    if (!condition) throw PathCaseAssertionException(message())
}

private suspend fun observe(
    case: ExistingPathCase,
    response: AuthenticatedTimestampResponse,
): PathObservation =
    try {
        val before = Security.getProviders()
        val material = inputs(case.input)
        val result =
            OfflineTimestampPathAssessor()
                .assess(
                    authenticated = response,
                    orderedPath = material.first,
                    explicitAnchors = material.second,
                    validationTime = case.date,
                )
        pathCaseCheck(result.path == case.expected) {
            "Path status differs from the frozen expectation."
        }
        pathCaseCheck(result.validationTime == case.date) { "The explicit caller date changed." }
        pathCaseCheck(result.responseDer.contentEquals(response.responseDer)) {
            "Response identity changed."
        }
        pathCaseCheck(result.signerCertificateDer.contentEquals(response.signerCertificateDer)) {
            "Signer identity changed."
        }
        checkTrustAxes(result)
        checkAnchor(result)
        checkSpecialCase(case.input, result, before)
        PathObservation(case.id, true, result.path.name)
    } catch (failure: PathCaseAssertionException) {
        PathObservation(case.id, false, failure.javaClass.simpleName)
    }

private fun checkSpecialCase(
    input: ExistingPathInput,
    result: OfflinePathResult,
    before: Array<Provider>,
) {
    when (input) {
        ExistingPathInput.DETACHED_RESULT -> {
            checkDetached(result)
        }
        ExistingPathInput.PROVIDER_IDENTITIES -> {
            val after = Security.getProviders()
            pathCaseCheck(
                before.size == after.size &&
                    before.indices.all { index -> before[index] === after[index] },
            ) {
                "Providers changed."
            }
        }
        ExistingPathInput.DIRECT,
        ExistingPathInput.ROOT_AND_UNRELATED,
        ExistingPathInput.UNRELATED_AND_ROOT,
        ExistingPathInput.NO_ANCHORS,
        ExistingPathInput.EMPTY_PATH,
        ExistingPathInput.UNRELATED_ONLY,
        ExistingPathInput.DIFFERENT_LEAF,
        ExistingPathInput.LEAF_ANCHOR,
        ExistingPathInput.ANCHOR_IN_PATH,
        ExistingPathInput.DUPLICATE_PATH,
        ExistingPathInput.DUPLICATE_ANCHOR,
        ExistingPathInput.EMPTY_ANCHOR,
        ExistingPathInput.EMPTY_LEAF,
        ExistingPathInput.TRAILING_ANCHOR,
        ExistingPathInput.NONCANONICAL_ANCHOR,
        ExistingPathInput.UNASSESSED_AXES -> {}
    }
}

private data class ExistingCertificateBytes(
    val signer: ByteArray,
    val root: ByteArray,
    val unrelated: ByteArray,
)

private fun inputs(input: ExistingPathInput): Pair<List<ByteArray>, List<ByteArray>> {
    val material =
        ExistingCertificateBytes(
            signer = TimestampResponseCertificates.signer(),
            root = TimestampResponseCertificates.root(),
            unrelated = TimestampResponseCertificates.unrelated(),
        )
    return pathInput(input, material) to anchorInput(input, material)
}

private fun pathInput(
    input: ExistingPathInput,
    material: ExistingCertificateBytes,
): List<ByteArray> =
    when (input) {
        ExistingPathInput.EMPTY_PATH -> emptyList()
        ExistingPathInput.DIFFERENT_LEAF -> listOf(material.root)
        ExistingPathInput.ANCHOR_IN_PATH -> listOf(material.signer, material.root)
        ExistingPathInput.DUPLICATE_PATH -> listOf(material.signer, material.signer.copyOf())
        ExistingPathInput.EMPTY_LEAF -> listOf(byteArrayOf())
        ExistingPathInput.DIRECT,
        ExistingPathInput.ROOT_AND_UNRELATED,
        ExistingPathInput.UNRELATED_AND_ROOT,
        ExistingPathInput.NO_ANCHORS,
        ExistingPathInput.UNRELATED_ONLY,
        ExistingPathInput.LEAF_ANCHOR,
        ExistingPathInput.DUPLICATE_ANCHOR,
        ExistingPathInput.EMPTY_ANCHOR,
        ExistingPathInput.TRAILING_ANCHOR,
        ExistingPathInput.NONCANONICAL_ANCHOR,
        ExistingPathInput.DETACHED_RESULT,
        ExistingPathInput.PROVIDER_IDENTITIES,
        ExistingPathInput.UNASSESSED_AXES -> listOf(material.signer)
    }

private fun anchorInput(
    input: ExistingPathInput,
    material: ExistingCertificateBytes,
): List<ByteArray> =
    when (input) {
        ExistingPathInput.ROOT_AND_UNRELATED -> listOf(material.root, material.unrelated)
        ExistingPathInput.UNRELATED_AND_ROOT -> listOf(material.unrelated, material.root)
        ExistingPathInput.NO_ANCHORS -> emptyList()
        ExistingPathInput.UNRELATED_ONLY,
        ExistingPathInput.DIFFERENT_LEAF -> listOf(material.unrelated)
        ExistingPathInput.LEAF_ANCHOR -> listOf(material.signer)
        ExistingPathInput.DUPLICATE_ANCHOR -> listOf(material.root, material.root.copyOf())
        ExistingPathInput.EMPTY_ANCHOR -> listOf(byteArrayOf())
        ExistingPathInput.TRAILING_ANCHOR -> listOf(material.root + byteArrayOf(0))
        ExistingPathInput.NONCANONICAL_ANCHOR -> listOf(noncanonicalLength(material.root))
        ExistingPathInput.DIRECT,
        ExistingPathInput.EMPTY_PATH,
        ExistingPathInput.ANCHOR_IN_PATH,
        ExistingPathInput.DUPLICATE_PATH,
        ExistingPathInput.EMPTY_LEAF,
        ExistingPathInput.DETACHED_RESULT,
        ExistingPathInput.PROVIDER_IDENTITIES,
        ExistingPathInput.UNASSESSED_AXES -> listOf(material.root)
    }

private fun noncanonicalLength(root: ByteArray): ByteArray {
    check(
        root.size > DER_LENGTH_PREFIX_END && root[0] == 0x30.toByte() && root[1] == 0x82.toByte(),
    ) {
        "The frozen root does not have its declared DER length header."
    }
    // Intentional one-byte corruption, not an alternate ASN.1 encoder or repaired certificate.
    return root.copyOf().also { it[1] = 0x80.toByte() }
}

private fun checkAnchor(result: OfflinePathResult) {
    val actual = result.acceptedAnchorDer
    if (result.path == OfflinePathStatus.PATH_ACCEPTED) {
        pathCaseCheck(
            actual != null && actual.contentEquals(TimestampResponseCertificates.root()),
        ) {
            "The accepted anchor is not the explicit matching root."
        }
    } else {
        pathCaseCheck(actual == null) { "A rejected path exposes an accepted anchor." }
    }
}

private fun checkTrustAxes(result: OfflinePathResult) {
    pathCaseCheck(result.revocation == OfflineUnassessed.NOT_ASSESSED) {
        "Revocation was silently accepted."
    }
    pathCaseCheck(result.time == OfflineUnassessed.NOT_ASSESSED) {
        "Trusted time was silently accepted."
    }
    pathCaseCheck(!result.isTrustedEvidence && !result.isXadesTimestampEligible) {
        "Path success promoted evidence trust."
    }
}

private fun checkDetached(result: OfflinePathResult) {
    val originalResponse = result.responseDer
    val originalSigner = result.signerCertificateDer
    val originalAnchor = checkNotNull(result.acceptedAnchorDer)
    result.responseDer.fill(0)
    result.signerCertificateDer.fill(0)
    checkNotNull(result.acceptedAnchorDer).fill(0)
    pathCaseCheck(result.responseDer.contentEquals(originalResponse)) {
        "Response getter leaked its storage."
    }
    pathCaseCheck(result.signerCertificateDer.contentEquals(originalSigner)) {
        "Signer getter leaked its storage."
    }
    pathCaseCheck(checkNotNull(result.acceptedAnchorDer).contentEquals(originalAnchor)) {
        "Anchor getter leaked its storage."
    }
}
