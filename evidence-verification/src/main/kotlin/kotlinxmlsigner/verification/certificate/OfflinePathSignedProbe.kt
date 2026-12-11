package kotlinxmlsigner.verification.certificate

import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.OfflineTimestampPathAssessor
import kotlinxmlsigner.evidence.certificate.OfflineUnassessed
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequest
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator

private const val SIGNED_PARENT_COUNT = 74
private const val PUBLIC_ARTIFACT_LIMIT = 128
private const val PUBLIC_ARTIFACT_BYTES = 32_768

/**
 * Runs the signed-certificate slice using one previously frozen public corpus on every platform.
 * The caller supplies public DER only; this code never reads or generates private keys.
 */
public suspend fun runOfflinePathSignedProbe(publicCorpus: Map<String, ByteArray>): String {
    require(publicCorpus.size <= PUBLIC_ARTIFACT_LIMIT) { "Public path corpus count exceeded." }
    val corpus = publicCorpus.mapValues { (_, bytes) ->
        require(bytes.isNotEmpty() && bytes.size <= PUBLIC_ARTIFACT_BYTES) {
            "Public path artifact size exceeded."
        }
        bytes.copyOf()
    }
    val cases = OfflinePathSignedCases.all()
    check(cases.map { it.id }.toSet().size == cases.size) { "Duplicate signed path subcase." }
    val results = cases.map { signedObservation(it, corpus) }
    val parents = (1..SIGNED_PARENT_COUNT).map { "P" + it.toString().padStart(3, '0') }
    val parentRows =
        parents.joinToString(",") { parent ->
            val children = results.filter { it.id.substringBefore('.') == parent }
            val status =
                when {
                    children.isEmpty() -> "NEX"
                    children.all { it.isPassed } -> "PASS"
                    else -> "FAIL"
                }
            """{"id":"$parent","status":"$status"}"""
        }
    val rows =
        results.joinToString(",") {
            """{"id":"${it.id}","status":"${if (it.isPassed) "PASS" else "FAIL"}","observation":"${it.observation}"}"""
        }
    val isAllPassed = results.all { it.isPassed }
    return """{"completed":true,"allExecutedPassed":$isAllPassed,"matrixComplete":false,"scope":"frozen signed RSA-SHA256 chain slice; path only","executedSubcases":${results.size},"parents":[$parentRows],"cases":[$rows]}"""
}

private data class SignedPathObservation(
    val id: String,
    val isPassed: Boolean,
    val observation: String,
)

private class SignedPathCaseAssertionException(message: String) : IllegalStateException(message)

private fun signedPathCaseCheck(condition: Boolean, message: () -> String) {
    if (!condition) throw SignedPathCaseAssertionException(message())
}

private suspend fun signedObservation(
    case: SignedPathCase,
    corpus: Map<String, ByteArray>,
): SignedPathObservation =
    try {
        val response = authenticated(case.signer, corpus)
        val date = Instant.parse("2026-06-01T00:00:00Z")
        val anchor = corpus.getValue("${case.anchor}.der")
        val result =
            OfflineTimestampPathAssessor()
                .assess(
                    authenticated = response,
                    orderedPath = case.path.map { corpus.getValue("$it.der") },
                    explicitAnchors = listOf(anchor),
                    validationTime = date,
                )
        signedPathCaseCheck(result.path == case.expected) {
            "Signed path status differs from its frozen expectation."
        }
        signedPathCaseCheck(result.validationTime == date) { "Signed path caller date changed." }
        if (case.expected == OfflinePathStatus.PATH_ACCEPTED) {
            signedPathCaseCheck(result.acceptedAnchorDer.contentEquals(anchor)) {
                "Selected explicit anchor changed."
            }
        } else {
            signedPathCaseCheck(result.acceptedAnchorDer == null) {
                "Rejected signed path has an accepted anchor."
            }
        }
        signedPathCaseCheck(result.responseDer.contentEquals(response.responseDer)) {
            "Signed response evidence changed."
        }
        signedPathCaseCheck(
            result.signerCertificateDer.contentEquals(response.signerCertificateDer),
        ) {
            "Signed certificate evidence changed."
        }
        signedPathCaseCheck(
            result.revocation == OfflineUnassessed.NOT_ASSESSED &&
                result.time == OfflineUnassessed.NOT_ASSESSED,
        ) {
            "Unassessed trust axis changed."
        }
        signedPathCaseCheck(!result.isTrustedEvidence && !result.isXadesTimestampEligible) {
            "Signed path silently granted trust."
        }
        SignedPathObservation(case.id, true, result.path.name)
    } catch (failure: SignedPathCaseAssertionException) {
        SignedPathObservation(case.id, false, failure.javaClass.simpleName)
    }

private suspend fun authenticated(
    signer: String,
    corpus: Map<String, ByteArray>,
): AuthenticatedTimestampResponse {
    val result =
        TimestampResponseAuthenticator()
            .authenticate(
                encodedResponse = corpus.getValue("$signer.response"),
                expectedRequest =
                    TimestampRequest(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digest = ByteArray(32),
                    ),
                signerCertificates = listOf(corpus.getValue("$signer.der")),
                acceptedPolicies = setOf("1.2.3.4"),
            )
    check(result is AuthenticatedTimestampResponse) {
        "Fresh signed response did not authenticate."
    }
    return result
}
