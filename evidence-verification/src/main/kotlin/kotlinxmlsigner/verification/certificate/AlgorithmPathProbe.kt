package kotlinxmlsigner.verification.certificate

import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.OfflinePathResult
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.OfflineTimestampPathAssessor
import kotlinxmlsigner.evidence.certificate.OfflineUnassessed
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequest
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator

private const val ALGORITHM_ARTIFACTS = 36
private const val ALGORITHM_ARTIFACT_BYTES = 16_384
private const val ALGORITHM_CASES = 30
private const val ALGORITHM_PARENTS = 74
private const val ALGORITHM_PARENT_DIGITS = 3
private const val ALGORITHM_DIGEST_BYTES = 32

/** Same immutable corpus and declared outcomes must be used on host and Android. */
public suspend fun runOfflinePathAlgorithmProbe(publicCorpus: Map<String, ByteArray>): String {
    require(publicCorpus.size == ALGORITHM_ARTIFACTS) { "Unexpected algorithm corpus membership." }
    val corpus = publicCorpus.mapValues { (_, bytes) ->
        require(bytes.size in 1..ALGORITHM_ARTIFACT_BYTES) {
            "Algorithm artifact exceeds its byte limit."
        }
        bytes.copyOf()
    }
    val cases = AlgorithmPathCases.all()
    check(cases.size == ALGORITHM_CASES && cases.map { it.id }.toSet().size == ALGORITHM_CASES) {
        "Algorithm case manifest changed."
    }
    val observations = cases.map { case -> observeAlgorithm(case, corpus) }
    val parentRows =
        (1..ALGORITHM_PARENTS).joinToString(",") { index ->
            val parent = "P" + index.toString().padStart(ALGORITHM_PARENT_DIGITS, '0')
            val children = observations.filter { it.id.substringBefore('.') == parent }
            val state =
                when {
                    children.isEmpty() -> "NEX"
                    children.all { it.isPassed } -> "PASS"
                    else -> "FAIL"
                }
            """{"id":"$parent","status":"$state"}"""
        }
    val rows =
        observations.joinToString(",") { row ->
            """{"id":"${row.id}","status":"${if (row.isPassed) "PASS" else "FAIL"}","observation":"${row.observation}"}"""
        }
    val isAllPassed = observations.all { it.isPassed }
    return """{"completed":true,"allExecutedPassed":$isAllPassed,"matrixComplete":false,"scope":"certificate signature algorithms and identifier parameters only","executedSubcases":30,"parents":[$parentRows],"cases":[$rows]}"""
}

private data class AlgorithmObservation(
    val id: String,
    val isPassed: Boolean,
    val observation: String,
)

private suspend fun observeAlgorithm(
    case: AlgorithmPathCase,
    corpus: Map<String, ByteArray>,
): AlgorithmObservation {
    val response =
        TimestampResponseAuthenticator()
            .authenticate(
                encodedResponse = corpus.getValue("A_TSA.response"),
                expectedRequest =
                    TimestampRequest(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digest = ByteArray(ALGORITHM_DIGEST_BYTES),
                    ),
                signerCertificates = listOf(corpus.getValue("A_TSA.der")),
                acceptedPolicies = setOf("1.2.3.4"),
            )
    check(response is AuthenticatedTimestampResponse) {
        "Algorithm seed response did not authenticate."
    }
    val date = Instant.parse("2026-06-01T00:00:00Z")
    val anchor = corpus.getValue("A_${case.root.name}_ROOT.der")
    val result =
        OfflineTimestampPathAssessor()
            .assess(
                authenticated = response,
                orderedPath =
                    listOf(
                        corpus.getValue("A_TSA.der"),
                        corpus.getValue("${case.certificate}.der"),
                    ),
                explicitAnchors = listOf(anchor),
                validationTime = date,
            )
    val expectedAnchor = if (case.expected == OfflinePathStatus.PATH_ACCEPTED) anchor else null
    val isPassed =
        result.path == case.expected &&
            hasExpectedEvidence(
                result = result,
                response = response,
                date = date,
                anchor = expectedAnchor,
            ) &&
            hasUnassessedAxes(result)
    return AlgorithmObservation(case.id, isPassed, result.path.name)
}

private fun hasExpectedEvidence(
    result: OfflinePathResult,
    response: AuthenticatedTimestampResponse,
    date: Instant,
    anchor: ByteArray?,
): Boolean =
    result.validationTime == date &&
        result.responseDer.contentEquals(response.responseDer) &&
        result.signerCertificateDer.contentEquals(response.signerCertificateDer) &&
        result.acceptedAnchorDer.contentEquals(anchor)

private fun hasUnassessedAxes(result: OfflinePathResult): Boolean =
    result.revocation == OfflineUnassessed.NOT_ASSESSED &&
        result.time == OfflineUnassessed.NOT_ASSESSED &&
        !result.isTrustedEvidence &&
        !result.isXadesTimestampEligible
