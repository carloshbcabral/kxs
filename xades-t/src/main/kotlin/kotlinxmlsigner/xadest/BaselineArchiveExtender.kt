package kotlinxmlsigner.xadest

import kotlin.time.Duration
import kotlin.time.Instant
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlBaselineArchiveMaterial
import kotlinxmlsigner.XmlBaselineArchiveTarget
import kotlinxmlsigner.XmlBaselineArchiveTimestamp
import kotlinxmlsigner.XmlTimestampLimits
import kotlinxmlsigner.evidence.certificate.CertificateStatusRequirementResult
import kotlinxmlsigner.evidence.certificate.OfflineCrlResult
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.OfflineTimestampPathAssessor
import kotlinxmlsigner.evidence.certificate.RequiredRevocationSources
import kotlinxmlsigner.evidence.certificate.TimestampCertificateStatusSources
import kotlinxmlsigner.evidence.certificate.TimestampClaimRelation
import kotlinxmlsigner.evidence.certificate.compareTimeTo
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator

private const val MAXIMUM_ARCHIVE_ROLE_CERTIFICATE_BYTES = 16_384
private const val MAXIMUM_ARCHIVE_ROLE_POLICY_LENGTH = 128

/** Archive TSA identity, accepted policy and trust anchor provided independently of the XML. */
@Suppress("LibraryEntitiesShouldNotBePublic", "UseDataClass")
public class BaselineArchiveTsaRole(
    signerDer: ByteArray,
    anchorDer: ByteArray,
    /** Policy identifier required in the authenticated token for this TSA role. */
    public val timestampPolicy: String,
) {
    init {
        require(signerDer.size in 1..MAXIMUM_ARCHIVE_ROLE_CERTIFICATE_BYTES) {
            "ARCHIVE_ROLE_CERT_SIZE"
        }
        require(anchorDer.size in 1..MAXIMUM_ARCHIVE_ROLE_CERTIFICATE_BYTES) {
            "ARCHIVE_ROLE_CERT_SIZE"
        }
        require(timestampPolicy.length in 1..MAXIMUM_ARCHIVE_ROLE_POLICY_LENGTH) {
            "ARCHIVE_ROLE_POLICY"
        }
    }

    internal val signer: ByteArray = signerDer.copyOf()
    internal val anchor: ByteArray = anchorDer.copyOf()
}

/** Issuance boundary, optional prior archive role and XML work limits. */
// Keep the ordinary public configuration ABI without generated copy/component members.
@Suppress("LibraryEntitiesShouldNotBePublic", "UseDataClass")
public class BaselineArchiveOptions(
    /** Upper bound on each authenticated archive token's asserted generation instant. */
    public val noLaterThan: Instant,
    /** Required prior archive TSA role for one renewal. */
    public val previousRole: BaselineArchiveTsaRole? = null,
    /** Bounds for the exact XML capture, append and reopening. */
    public val limits: XmlTimestampLimits = XmlTimestampLimits(),
)

/**
 * Offline append for the single-signature, direct-CRL archive profile. The selected earlier B-T
 * timestamp and B-LT evidence receive structural inspection. Each archive is authenticated with its
 * caller-declared TSA role at its token time. Strict chronology applies between archive stamps.
 * Establishing signer trust, B-T trust and application admission are separate operations.
 */
@Suppress("LibraryEntitiesShouldNotBePublic")
public object BaselineArchiveExtender {
    /** Structurally appends a pre-issued archive and authenticates every reopened archive. */
    public suspend fun appendBaselineLta(
        target: XmlBaselineArchiveTarget,
        candidate: XmlBaselineArchiveMaterial,
        candidateRole: BaselineArchiveTsaRole,
        options: BaselineArchiveOptions,
    ): String =
        appendOnWorker(
            target = target,
            candidate = candidate,
            candidateRole = candidateRole,
            options = options,
        )

    private suspend fun appendOnWorker(
        target: XmlBaselineArchiveTarget,
        candidate: XmlBaselineArchiveMaterial,
        candidateRole: BaselineArchiveTsaRole,
        options: BaselineArchiveOptions,
        workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): String =
        withContext(workerDispatcher) {
            ensureActive()
            require(candidate.matchesIssuerDer(candidateRole.anchor)) { "ARCHIVE_TSA_ISSUER_ROLE" }
            val roles = listOfNotNull(options.previousRole, candidateRole)
            val attachment =
                target.attachUnassessedArchive(
                    candidate,
                    previousArchiveExpected = options.previousRole != null,
                    limits = options.limits,
                )
            val reopened = attachment.unassessedArchives
            check(reopened.size == roles.size) { "ARCHIVE_APPEND_COUNT" }
            var previous: Instant? = null
            for ((stamp, role) in reopened.zip(roles)) {
                ensureActive()
                val issued = authenticate(stamp, role, options.noLaterThan)
                val earlier = previous
                require(earlier == null || issued > earlier) { "ARCHIVE_TIMESTAMP_ORDER" }
                previous = issued
            }
            ensureActive()
            attachment.unassessedXml
        }

    private suspend fun authenticate(
        stamp: XmlBaselineArchiveTimestamp,
        role: BaselineArchiveTsaRole,
        noLaterThan: Instant,
    ): Instant {
        val evidence = checkNotNull(stamp.validationData) { "ARCHIVE_TSA_EVIDENCE" }
        val issuer = evidence.copyCertificates().single()
        require(issuer.contentEquals(role.anchor)) { "ARCHIVE_TSA_ISSUER_ROLE" }
        require(evidence.copyOcspResponses().isEmpty()) { "ARCHIVE_TSA_UNSUPPORTED_OCSP" }
        val crl = evidence.copyCrls().singleOrNull() ?: error("ARCHIVE_TSA_CRL_MISSING")
        val token =
            TimestampResponseAuthenticator()
                .authenticateEmbedded(
                    tokenDer = stamp.copyTokens().single(),
                    canonicalInput = stamp.copyCanonicalInput(),
                    acceptedPolicies = setOf(role.timestampPolicy),
                    signerCertificates = listOf(role.signer),
                )
        val issued = token.generationTime.instant
        require(token.compareTimeTo(issued).generationTimeRelation == TimestampClaimRelation.AT) {
            "ARCHIVE_TIME_PRECISION"
        }
        require(issued <= noLaterThan) { "ARCHIVE_TIMESTAMP_AFTER_LIMIT" }
        require(token.signerCertificateDer.contentEquals(role.signer)) { "ARCHIVE_TSA_SIGNER_ROLE" }
        val assessor = OfflineTimestampPathAssessor()
        val path =
            assessor.assessEmbedded(
                authenticated = token,
                orderedPath = listOf(role.signer),
                explicitAnchors = listOf(role.anchor),
                validationTime = issued,
            )
        require(
            path.status == OfflinePathStatus.PATH_ACCEPTED &&
                checkNotNull(path.acceptedAnchorDer).contentEquals(issuer),
        ) {
            "ARCHIVE_TSA_PATH"
        }
        val status =
            assessor.assessEmbeddedRevocation(
                path,
                listOf(TimestampCertificateStatusSources(0, crlDer = crl)),
                Duration.ZERO,
            )
        val leaf = status.certificates.single()
        require(
            leaf.certificateDer.contentEquals(role.signer) &&
                leaf.issuerCertificateDer.contentEquals(issuer),
        ) {
            "ARCHIVE_TSA_STATUS_ROLE"
        }
        val direct = leaf.crl
        require(direct is OfflineCrlResult.NotListed && direct.evaluationTime == issued) {
            "ARCHIVE_TSA_STATUS"
        }
        val evaluation =
            assessor.evaluateEmbeddedRequirements(status, listOf(RequiredRevocationSources.CRL))
        require(evaluation.certificates.single() == CertificateStatusRequirementResult.SATISFIED) {
            "ARCHIVE_TSA_STATUS"
        }
        return issued
    }
}
