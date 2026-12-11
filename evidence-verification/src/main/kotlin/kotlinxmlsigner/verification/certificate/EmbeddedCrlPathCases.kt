package kotlinxmlsigner.verification.certificate

import java.security.MessageDigest
import kotlin.time.Duration
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.EmbeddedTimestampPathAssessment
import kotlinxmlsigner.evidence.certificate.EmbeddedTimestampRevocationAssessment
import kotlinxmlsigner.evidence.certificate.OfflineCrlChronology
import kotlinxmlsigner.evidence.certificate.OfflineCrlResult
import kotlinxmlsigner.evidence.certificate.OfflineCrlUnavailableReason
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.OfflineTimestampPathAssessor
import kotlinxmlsigner.evidence.certificate.OfflineUnassessed
import kotlinxmlsigner.evidence.certificate.TimestampCertificateStatusSources
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator

internal suspend fun observeEmbeddedCrlPath(
    fixtures: Map<String, ByteArray>,
    unrelatedAnchor: ByteArray,
): List<String> = EmbeddedCrlPathCases(fixtures, unrelatedAnchor).observe()

private class EmbeddedCrlPathCases(
    fixtures: Map<String, ByteArray>,
    private val unrelatedAnchor: ByteArray,
) {
    private val canonical = fixtures.getValue("CANONICAL_INPUT.xml")
    private val token = fixtures.getValue("TIMESTAMP_TOKEN.der")
    private val tsa = fixtures.getValue("TSA.der")
    private val issuer = fixtures.getValue("ISSUER.der")
    private val root = fixtures.getValue("ROOT.der")
    private val list = fixtures.getValue("CRL_REVOKED.der")
    private val thisUpdate = Instant.parse("2026-11-21T13:16:43Z")
    private val nextUpdate = Instant.parse("2026-11-28T13:16:43Z")
    private val assessor = OfflineTimestampPathAssessor()
    private val authenticator = TimestampResponseAuthenticator()

    suspend fun observe(): List<String> {
        observeAnchorSelection()
        observeUnresolvedPath()
        observeApplicableCopies()
        observeWindow(thisUpdate - 1.nanoseconds, OfflineCrlUnavailableReason.FUTURE_LIST)
        observeWindow(nextUpdate, OfflineCrlUnavailableReason.STALE_LIST)
        return listOf(
            "EXACT_EXPLICIT_ANCHOR_SELECTED_AND_COPIED_IN_EITHER_ORDER",
            "SIGNED_CRL_DOES_NOT_REPLACE_UNRESOLVED_PATH_ANCHOR",
            "SIGNED_REVOCATION_AT_THIS_UPDATE_WITH_DETACHED_ISSUER_BOUND_EVIDENCE",
            "SIGNED_CHRONOLOGY_RETAINED_ONE_NS_BEFORE_CRL_APPLICABILITY",
            "SIGNED_CHRONOLOGY_RETAINED_AT_EXCLUSIVE_CRL_NEXT_UPDATE",
        )
    }

    private suspend fun observeAnchorSelection() {
        val anchors = listOf(unrelatedAnchor, root)
        for (order in listOf(anchors, anchors.reversed())) {
            val path = accept(thisUpdate, order)
            checkNotNull(path.acceptedAnchorDer).fill(0)
            check(checkNotNull(path.acceptedAnchorDer).contentEquals(root))
            check(path.revocation == OfflineUnassessed.NOT_ASSESSED)
            check(path.time == OfflineUnassessed.NOT_ASSESSED)
        }
    }

    private suspend fun observeUnresolvedPath() {
        val path = pathAt(thisUpdate, listOf(unrelatedAnchor))
        check(path.status == OfflinePathStatus.UNRESOLVED_ISSUER && path.acceptedAnchorDer == null)
        val result = status(path, list)
        check(result.pathAssessment === path && !result.isAssessed && result.certificates.isEmpty())
    }

    private suspend fun observeApplicableCopies() {
        val path = accept(thisUpdate)
        val provided = list.copyOf()
        val result = status(path, provided)
        provided.fill(0)
        check(result.isAssessed && result.pathAssessment === path)
        val (target, terminal) = result.certificates
        check(result.certificates.size == 2 && target.pathIndex == 0 && terminal.pathIndex == 1)
        target.certificateDer.fill(0)
        target.issuerCertificateDer.fill(0)
        terminal.issuerCertificateDer.fill(0)
        check(
            target.certificateDer.contentEquals(tsa) &&
                target.issuerCertificateDer.contentEquals(issuer),
        )
        check(
            terminal.certificateDer.contentEquals(issuer) &&
                terminal.issuerCertificateDer.contentEquals(root),
        )
        check(
            target.crlSourceSha256 == sha256(list) &&
                target.ocsp == null &&
                target.ocspSourceSha256 == null,
        )
        check(
            terminal.crl == null &&
                terminal.crlSourceSha256 == null &&
                terminal.ocspSourceSha256 == null,
        )
        val revoked = target.crl
        check(revoked is OfflineCrlResult.Revoked && revoked.revocationTime == thisUpdate)
        check(revoked.evaluationTime == thisUpdate && revoked.nextUpdate == nextUpdate)
    }

    private suspend fun observeWindow(at: Instant, reason: OfflineCrlUnavailableReason) {
        val path = accept(at)
        val timeline = assessor.inspectEmbeddedCrlChronology(path, 0, list)
        check(timeline.assessment === path)
        val chronology = timeline.chronology
        check(chronology is OfflineCrlChronology.Observed)
        check(chronology.thisUpdate == thisUpdate && chronology.nextUpdate == nextUpdate)
        check(chronology.targetEntryDate == thisUpdate && chronology.issuedWithinIssuerValidity)
        check(
            !chronology.hasEntriesAfterThisUpdate && chronology.identity.crlSha256 == sha256(list),
        )
        val result = status(path, list)
        check(result.isAssessed && result.pathAssessment === path && path.validationTime == at)
        val selected = result.certificates.first()
        val unavailable = selected.crl
        check(unavailable is OfflineCrlResult.Unavailable && unavailable.reason == reason)
        check(unavailable.evaluationTime == at && unavailable.thisUpdate == thisUpdate)
        check(
            unavailable.nextUpdate == nextUpdate &&
                selected.crlSourceSha256 == chronology.identity.crlSha256,
        )
    }

    private suspend fun accept(
        at: Instant,
        anchors: List<ByteArray> = listOf(root),
    ): EmbeddedTimestampPathAssessment {
        val path = pathAt(at, anchors)
        check(path.status == OfflinePathStatus.PATH_ACCEPTED && path.validationTime == at)
        return path
    }

    private suspend fun pathAt(
        at: Instant,
        anchors: List<ByteArray>,
    ): EmbeddedTimestampPathAssessment {
        val authenticated =
            authenticator.authenticateEmbedded(
                tokenDer = token,
                canonicalInput = canonical,
                acceptedPolicies = setOf("1.2.3.4"),
                signerCertificates = listOf(tsa),
            )
        return assessor.assessEmbedded(
            authenticated = authenticated,
            orderedPath = listOf(tsa, issuer),
            explicitAnchors = anchors,
            validationTime = at,
        )
    }

    private suspend fun status(
        path: EmbeddedTimestampPathAssessment,
        bytes: ByteArray,
    ): EmbeddedTimestampRevocationAssessment =
        assessor.assessEmbeddedRevocation(
            assessment = path,
            sources = listOf(TimestampCertificateStatusSources(0, crlDer = bytes)),
            maximumOcspAge = Duration.ZERO,
        )

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
}
