package kotlinxmlsigner.verification.certificate

import java.security.MessageDigest
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.EmbeddedTimestampPathAssessment
import kotlinxmlsigner.evidence.certificate.OfflineCrlChronology
import kotlinxmlsigner.evidence.certificate.OfflineCrlRejection
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.OfflineTimestampPathAssessor
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator

private const val FIXTURE_COUNT = 8
private const val ROOT_CERTIFICATE_FIXTURE = 3
private const val TOKEN_FIXTURE = 4
private const val TSA_CRL_FIXTURE = 5
private const val INTERMEDIATE_CRL_FIXTURE = 6
private const val LATER_CRL_FIXTURE = 7

internal suspend fun observeEmbeddedCrlChronology(fixtures: List<ByteArray>): List<String> {
    require(fixtures.size == FIXTURE_COUNT)
    return EmbeddedCrlChronologyCases(fixtures).observe()
}

private class EmbeddedCrlChronologyCases(private val fixtures: List<ByteArray>) {
    private val tsa = fixtures[1]
    private val intermediate = fixtures[2]
    private val root = fixtures[ROOT_CERTIFICATE_FIXTURE]
    private val leafList = fixtures[TSA_CRL_FIXTURE]
    private val caList = fixtures[INTERMEDIATE_CRL_FIXTURE]
    private val generatedAt = Instant.parse("2026-11-21T13:16:42Z")
    private val assessor = OfflineTimestampPathAssessor()

    suspend fun observe(): List<String> {
        val evidence = authenticatedTimestamp()
        val certificates = listOf(tsa, intermediate)
        val assessed =
            assessor.assessEmbedded(
                authenticated = evidence,
                orderedPath = certificates,
                explicitAnchors = listOf(root),
                validationTime = generatedAt,
            )
        check(assessed.status == OfflinePathStatus.PATH_ACCEPTED)
        val leaf = observeLeaf(assessed)
        val terminal = observeTerminal(assessed)
        val later = observeLater(assessed)
        val wrongIssuer = observeWrongIssuer(assessed)
        val withoutAnchors =
            assessor.assessEmbedded(
                authenticated = evidence,
                orderedPath = certificates,
                explicitAnchors = emptyList(),
                validationTime = generatedAt,
            )
        return listOf(
            leaf,
            terminal,
            later,
            wrongIssuer,
            observeUnavailable(assessed, withoutAnchors),
        )
    }

    private suspend fun authenticatedTimestamp() =
        TimestampResponseAuthenticator()
            .authenticateEmbedded(
                tokenDer = fixtures[TOKEN_FIXTURE],
                canonicalInput = fixtures[0],
                acceptedPolicies = setOf("1.2.3.4"),
                signerCertificates = listOf(tsa),
            )

    private suspend fun observeLeaf(assessed: EmbeddedTimestampPathAssessment): String {
        val leaf = assessor.inspectEmbeddedCrlChronology(assessed, 0, leafList)
        val dates = checkNotNull(leaf.chronology) as OfflineCrlChronology.Observed
        check(leaf.assessment === assessed && leaf.pathIndex == 0)
        check(dates.identity.crlSha256 == hash(leafList))
        check(dates.identity.targetCertificateSha256 == hash(tsa))
        check(dates.identity.issuerCertificateSha256 == hash(intermediate))
        check(dates.targetEntryDate == null)
        return "LEAF_CHRONOLOGY_USES_PATH_ISSUER"
    }

    private suspend fun observeTerminal(assessed: EmbeddedTimestampPathAssessment): String {
        val terminal = assessor.inspectEmbeddedCrlChronology(assessed, 1, caList)
        val dates = checkNotNull(terminal.chronology) as OfflineCrlChronology.Observed
        check(terminal.assessment === assessed && terminal.pathIndex == 1)
        check(dates.identity.crlSha256 == hash(caList))
        check(dates.identity.targetCertificateSha256 == hash(intermediate))
        check(dates.identity.issuerCertificateSha256 == hash(root))
        return "TERMINAL_CERTIFICATE_USES_EXPLICIT_ANCHOR_AS_ISSUER"
    }

    private suspend fun observeLater(assessed: EmbeddedTimestampPathAssessment): String {
        val later = Instant.parse("2026-11-21T13:16:43Z")
        val future = assessor.inspectEmbeddedCrlChronology(assessed, 0, fixtures[LATER_CRL_FIXTURE])
        val dates = checkNotNull(future.chronology) as OfflineCrlChronology.Observed
        check(dates.targetEntryDate == later && later > assessed.validationTime)
        return "LATER_SIGNED_CHRONOLOGY_RETAINS_ORIGINAL_PATH_DATE"
    }

    private suspend fun observeWrongIssuer(assessed: EmbeddedTimestampPathAssessment): String {
        val wrong = assessor.inspectEmbeddedCrlChronology(assessed, 0, caList)
        val rejection = checkNotNull(wrong.chronology) as OfflineCrlChronology.Rejected
        check(rejection.reason == OfflineCrlRejection.ISSUER_MISMATCH)
        return "OTHER_PATH_POSITION_ISSUER_IS_REJECTED"
    }

    private suspend fun observeUnavailable(
        assessed: EmbeddedTimestampPathAssessment,
        withoutAnchors: EmbeddedTimestampPathAssessment,
    ): String {
        val unassessed = assessor.inspectEmbeddedCrlChronology(withoutAnchors, 0, leafList)
        check(unassessed.assessment === withoutAnchors && unassessed.chronology == null)
        requireIllegalIndex(assessed, index = 2)
        requireIllegalIndex(assessed, index = -1)
        return "UNACCEPTED_PATH_AND_NONCERTIFICATE_INDICES_ARE_DISTINCT"
    }

    private suspend fun requireIllegalIndex(assessed: EmbeddedTimestampPathAssessment, index: Int) {
        try {
            assessor.inspectEmbeddedCrlChronology(assessed, index, leafList)
        } catch (_: IllegalArgumentException) {
            return
        }
        error("Expected an invalid path index: $index")
    }
}

private fun hash(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
