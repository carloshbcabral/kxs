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

private const val HARDENING_ARTIFACTS = 22
private const val HARDENING_ARTIFACT_BYTES = 16_384
private const val HARDENING_CASES = 17
private const val HARDENING_PARENTS = 74
private const val HARDENING_PARENT_DIGITS = 3
private const val HARDENING_DIGEST_BYTES = 32

/** Same immutable corpus and declared outcomes must be used on host and Android. */
public suspend fun runOfflinePathHardeningProbe(publicCorpus: Map<String, ByteArray>): String {
    require(publicCorpus.size == HARDENING_ARTIFACTS) { "Unexpected hardening corpus membership." }
    val corpus = publicCorpus.mapValues { (_, bytes) ->
        require(bytes.size in 1..HARDENING_ARTIFACT_BYTES) {
            "Hardening artifact exceeds its byte limit."
        }
        bytes.copyOf()
    }
    val cases = HardeningPathCases.all()
    check(cases.size == HARDENING_CASES && cases.map { it.id }.toSet().size == HARDENING_CASES) {
        "Hardening case manifest changed."
    }
    val observations = cases.map { case -> observeHardening(case, corpus) }
    val parentRows =
        (1..HARDENING_PARENTS).joinToString(",") { index ->
            val parent = "P" + index.toString().padStart(HARDENING_PARENT_DIGITS, '0')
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
    return """{"completed":true,"allExecutedPassed":$isAllPassed,"matrixComplete":false,"scope":"unsupported explicit-anchor constraints and EC point bounds only","executedSubcases":17,"parents":[$parentRows],"cases":[$rows]}"""
}

private data class HardeningObservation(
    val id: String,
    val isPassed: Boolean,
    val observation: String,
)

private suspend fun observeHardening(
    case: HardeningPathCase,
    corpus: Map<String, ByteArray>,
): HardeningObservation {
    val response =
        TimestampResponseAuthenticator()
            .authenticate(
                encodedResponse = corpus.getValue("${case.signer}.response"),
                expectedRequest =
                    TimestampRequest(
                        algorithm = TimestampDigestAlgorithm.SHA_256,
                        digest = ByteArray(HARDENING_DIGEST_BYTES),
                    ),
                signerCertificates = listOf(corpus.getValue("${case.signer}.der")),
                acceptedPolicies = setOf("1.2.3.4"),
            )
    check(response is AuthenticatedTimestampResponse) {
        "Hardening seed response did not authenticate."
    }
    val date = Instant.parse("2026-06-01T00:00:00Z")
    val anchor = corpus.getValue("${case.anchor}.der")
    val result =
        OfflineTimestampPathAssessor()
            .assess(
                authenticated = response,
                orderedPath = listOf(corpus.getValue("${case.signer}.der")),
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
    return HardeningObservation(case.id, isPassed, result.path.name)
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
