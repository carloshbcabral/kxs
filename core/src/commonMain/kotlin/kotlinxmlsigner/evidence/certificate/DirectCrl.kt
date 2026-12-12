package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant
import kotlinxmlsigner.internal.certificate.CertificatePathStatus
import kotlinxmlsigner.internal.certificate.CertificateSignatures
import kotlinxmlsigner.internal.certificate.PathCertificate
import kotlinxmlsigner.internal.certificate.certificateDer
import kotlinxmlsigner.internal.certificate.rejectPath
import kotlinxmlsigner.internal.certificate.requireConstraint
import kotlinxmlsigner.internal.crypto.ReferenceDigests
import kotlinxmlsigner.internal.crypto.Sha2

internal class CapturedDirectCrl(
    val crl: ByteArray,
    val target: ByteArray,
    val issuer: ByteArray,
) {
    fun identify(checkpoint: () -> Unit): OfflineCrlEvidenceIdentity {
        val digests = ReferenceDigests(checkpoint = checkpoint)
        return OfflineCrlEvidenceIdentity(
            crlSha256 = digests.digest(Sha2.SHA_256, crl).toHexString(),
            targetCertificateSha256 = digests.digest(Sha2.SHA_256, target).toHexString(),
            issuerCertificateSha256 = digests.digest(Sha2.SHA_256, issuer).toHexString(),
        )
    }
}

/** Both signatures have been verified with the caller-selected issuer. No chain is implied. */
internal class DirectCrl
private constructor(
    private val wire: DirectCrlWire,
    private val issuer: PathCertificate,
    private val entry: CrlEntry?,
) {
    private val validity = issuer.validity.notBefore..issuer.validity.notAfter
    private val hasFutureEntries = wire.entries.values.any { it.date > wire.issued }

    fun chronology(identity: OfflineCrlEvidenceIdentity): OfflineCrlChronology.Observed =
        OfflineCrlChronology.Observed(
            identity = identity,
            thisUpdate = wire.issued,
            nextUpdate = wire.expires,
            targetEntryDate = entry?.date,
            hasEntriesAfterThisUpdate = hasFutureEntries,
            issuedWithinIssuerValidity = wire.issued in validity,
        )

    fun assess(at: Instant): OfflineCrlResult {
        val reason = unavailable(at)
        val issued = wire.issued
        if (reason != null) {
            return OfflineCrlResult.Unavailable(
                reason = reason,
                evaluationTime = at,
                thisUpdate = issued,
                nextUpdate = wire.expires,
            )
        }
        val expires = checkNotNull(wire.expires)
        return if (entry == null) {
            OfflineCrlResult.NotListed(
                evaluationTime = at,
                thisUpdate = issued,
                nextUpdate = expires,
            )
        } else {
            OfflineCrlResult.Revoked(
                evaluationTime = at,
                thisUpdate = issued,
                nextUpdate = expires,
                revocationTime = entry.date,
                revocationReason = entry.reason,
            )
        }
    }

    private fun unavailable(at: Instant): OfflineCrlUnavailableReason? {
        val expires = wire.expires
        return when {
            wire.issued > at -> OfflineCrlUnavailableReason.FUTURE_LIST
            expires == null -> OfflineCrlUnavailableReason.MISSING_NEXT_UPDATE
            expires <= wire.issued || hasFutureEntries ->
                OfflineCrlUnavailableReason.INCONSISTENT_TIMELINE
            at >= expires -> OfflineCrlUnavailableReason.STALE_LIST
            at !in validity || wire.issued !in validity ->
                OfflineCrlUnavailableReason.SIGNER_OUTSIDE_VALIDITY
            else -> null
        }
    }

    fun reference(
        at: Instant,
        identify: () -> OfflineCrlEvidenceIdentity,
    ): OfflineCrlReferenceAssessment {
        val result = assess(at)
        val identity =
            if (result is OfflineCrlResult.Revoked || result is OfflineCrlResult.NotListed) {
                OfflineCrlReferenceIdentity(
                    source = identify(),
                    issuer = issuer.envelope.fields[SUBJECT].derEncoded,
                    thisUpdate = wire.issued,
                    numberHex = wire.numberHex,
                )
            } else {
                null
            }
        return OfflineCrlReferenceAssessment(result, identity)
    }

    companion object {
        private const val SUBJECT = 4
        private const val VERSION_THREE = 3

        fun authenticate(input: CapturedDirectCrl, checkpoint: () -> Unit): DirectCrl {
            val wire = DirectCrlReader.read(input.crl, checkpoint)
            val issuer =
                PathCertificate.read(
                    bytes = input.issuer,
                    isAnchor = true,
                    checkpoint = checkpoint,
                ) { element ->
                    DirectCrlReader.checkWire(element, checkpoint)
                }
            // The required CA BasicConstraints extension is legal only on a v3 certificate.
            requireConstraint(issuer.extensions.isCa)
            requireConstraint(
                permitsDirectCrlIssuerUsage(VERSION_THREE, issuer.extensions.keyUsage()),
            )
            if (wire.issuer != issuer.subject) rejectPath(CertificatePathStatus.UNRESOLVED_ISSUER)
            if (issuer.isEcKey) rejectPath(CertificatePathStatus.UNSUPPORTED_ALGORITHM)
            val signatures = CertificateSignatures(checkpoint = checkpoint)
            if (
                !signatures.verifyRsaSha256(
                    issuer = issuer.spki,
                    input = wire.signed,
                    signature = wire.signature,
                )
            ) {
                rejectPath(CertificatePathStatus.INVALID_SIGNATURE)
            }
            val target =
                PathCertificate.read(
                    bytes = input.target,
                    isAnchor = false,
                    checkpoint = checkpoint,
                ) { element ->
                    DirectCrlReader.checkWire(element, checkpoint)
                }
            if (target.issuer != issuer.subject) rejectPath(CertificatePathStatus.UNRESOLVED_ISSUER)
            if (!target.canUse(issuer) || !signatures.verifySigned(target.envelope, issuer.spki)) {
                rejectPath(CertificatePathStatus.INVALID_SIGNATURE)
            }
            val serial = certificateDer { DirectCrlReader.serial(target.envelope.fields.first()) }
            checkpoint()
            return DirectCrl(wire, issuer, wire.entries[serial])
        }
    }
}
