package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.ResponseWireGuard
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampStructureLimits
import kotlinxmlsigner.evidence.timestamp.response.rejectResponse
import kotlinxmlsigner.internal.certificate.CertificateSignatureException
import kotlinxmlsigner.internal.certificate.CertificateSignatureRejection
import kotlinxmlsigner.internal.certificate.CertificateSignatures
import kotlinxmlsigner.internal.certificate.PathCertificate

private const val CERT_SIGN = 5
private const val OCSP_SIGNING = "1.3.6.1.5.5.7.3.9"
private const val NO_CHECK = "1.3.6.1.5.5.7.48.1.5"

/** One operation, one captured target and issuer, and no implicit trust. */
internal class OcspAuthentication(
    private val input: CapturedOcspEvidence,
    private val policy: OfflineOcspPolicy,
    private val checkpoint: () -> Unit,
) {
    private val signatures = CertificateSignatures(checkpoint = checkpoint)
    private val limits = TimestampStructureLimits()

    fun assess(basic: BasicOcspResponse): OfflineOcspReferenceAssessment {
        val issuer = certificate(input.issuer, isIssuer = true)
        val target = certificate(input.target, isIssuer = false)
        val isBound =
            OcspCertIdBinding.matches(
                response = basic,
                targetCertificate = target.envelope,
                issuerCertificate = issuer.envelope,
                checkpoint = checkpoint,
            )
        return when {
            !isBound -> rejected(OfflineOcspRejection.CERTIFICATE_ID_MISMATCH)
            !issuerMatches(target, issuer) -> rejected(OfflineOcspRejection.ISSUER_MISMATCH)
            !signedBy(target, issuer) -> rejected(OfflineOcspRejection.INVALID_EVIDENCE)
            else ->
                authenticate(basic, issuer) { id, delegate ->
                    evaluate(
                        issuer = issuer,
                        id = id,
                        delegate = delegate,
                        data = OcspStatusDataReader.read(basic, checkpoint),
                    )
                }
        }
    }

    private fun authenticate(
        basic: BasicOcspResponse,
        issuer: PathCertificate,
        verified: (OcspResponder, PathCertificate?) -> OfflineOcspReferenceAssessment,
    ): OfflineOcspReferenceAssessment {
        val id = OcspResponder.read(basic.data)
        val embedded = basic.certificates.map { certificate(it, isIssuer = false) }
        val isDirect = id.matches(issuer, checkpoint)
        if (isDirect && verifies(issuer, basic)) return verified(id, null)
        val matches = embedded.filter { id.matches(it, checkpoint) }
        val candidate = matches.singleOrNull()
        return when {
            matches.size > 1 -> rejected(OfflineOcspRejection.AMBIGUOUS_RESPONDER)
            candidate == null && !isDirect -> rejected(OfflineOcspRejection.RESPONDER_MISMATCH)
            candidate == null || !verifies(candidate, basic) ->
                rejected(OfflineOcspRejection.INVALID_SIGNATURE)
            else -> verified(id, candidate)
        }
    }

    private fun evaluate(
        issuer: PathCertificate,
        id: OcspResponder,
        delegate: PathCertificate?,
        data: OcspStatusData,
    ): OfflineOcspReferenceAssessment {
        val failure = delegate?.let { responder ->
            delegateFailure(
                candidate = responder,
                issuer = issuer,
                producedAt = data.producedAt,
                at = policy.evaluationTime,
            )
        }
        if (failure != null) return OfflineOcspReferenceAssessment(failure, null)
        val temporal =
            OcspIssuerStatusAssessment.evaluate(data, issuer.validity, policy.toTimingPolicy())
        checkpoint()
        return if (temporal == null) {
            OfflineOcspReferenceAssessment(
                data.applicable(policy.evaluationTime),
                input.identify(id, data.producedAt, checkpoint),
            )
        } else {
            rejected(temporal.reason())
        }
    }

    private fun certificate(der: ByteArray, isIssuer: Boolean): PathCertificate =
        PathCertificate.read(der, isAnchor = isIssuer, checkpoint = checkpoint) { root ->
            ResponseWireGuard.check(root, limits, checkpoint)
        }

    private fun issuerMatches(child: PathCertificate, issuer: PathCertificate): Boolean {
        val usage = issuer.extensions.keyUsage()
        return issuer.extensions.isCa &&
            (usage == null || usage.getOrNull(CERT_SIGN) == true) &&
            child.issuer == issuer.subject
    }

    private fun signedBy(child: PathCertificate, issuer: PathCertificate): Boolean =
        try {
            child.canUse(issuer) && signatures.verifySigned(child.envelope, issuer.spki)
        } catch (failure: CertificateSignatureException) {
            if (failure.reason != CertificateSignatureRejection.INVALID_SIGNATURE_ENCODING) {
                throw failure
            }
            false
        }

    private fun verifies(signer: PathCertificate, basic: BasicOcspResponse): Boolean {
        if (signer.isEcKey) rejectResponse(TimestampResponseRejection.UNSUPPORTED_ALGORITHM)
        return signatures.verifyRsaSha256(
            issuer = signer.spki,
            input = basic.data.derEncoded,
            signature = basic.signature,
        )
    }

    private fun delegateFailure(
        candidate: PathCertificate,
        issuer: PathCertificate,
        producedAt: Instant,
        at: Instant,
    ): OfflineOcspResult? {
        return when {
            !issuerMatches(candidate, issuer) ||
                !signedBy(candidate, issuer) ||
                !candidate.permitsOcsp() ->
                OfflineOcspResult.Rejected(OfflineOcspRejection.RESPONDER_UNAUTHORIZED)
            !issuer.validFor(producedAt, at) || !candidate.validFor(producedAt, at) ->
                OfflineOcspResult.Rejected(OfflineOcspRejection.SIGNER_OUTSIDE_VALIDITY)
            !candidate.noCheck() ->
                OfflineOcspResult.Unavailable(
                    OfflineOcspUnavailableReason.RESPONDER_REVOCATION_REQUIRED,
                )
            else -> null
        }
    }
}

private fun PathCertificate.permitsOcsp(): Boolean {
    val usage = extensions.keyUsage()
    return !extensions.isCa &&
        extensions.hasOnlyUsageConstraints() &&
        (usage == null || usage.first()) &&
        OCSP_SIGNING in extensions.purposes.orEmpty()
}

private fun PathCertificate.noCheck(): Boolean {
    val value = extensions[NO_CHECK] ?: return false
    if (value.tag != Asn1Element.Tag.NULL || value.contentLengthLong != 0L) {
        rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
    }
    return true
}

private fun PathCertificate.validFor(producedAt: Instant, at: Instant): Boolean {
    val interval = validity.notBefore..validity.notAfter
    return producedAt in interval && at in interval
}

private fun OcspTemporalRejection.reason(): OfflineOcspRejection =
    when (this) {
        OcspTemporalRejection.FUTURE_EVIDENCE -> OfflineOcspRejection.FUTURE_EVIDENCE
        OcspTemporalRejection.INCONSISTENT_TIMELINE -> OfflineOcspRejection.INCONSISTENT_TIMELINE
        OcspTemporalRejection.STALE_EVIDENCE -> OfflineOcspRejection.STALE_EVIDENCE
        OcspTemporalRejection.ISSUER_OUTSIDE_VALIDITY ->
            OfflineOcspRejection.SIGNER_OUTSIDE_VALIDITY
    }

private fun OcspStatusData.applicable(evaluationTime: Instant): OfflineOcspResult.Applicable =
    OfflineOcspResult.Applicable(
        status =
            when (status) {
                OcspCertificateStatus.GOOD -> OfflineOcspStatus.GOOD
                OcspCertificateStatus.REVOKED -> OfflineOcspStatus.REVOKED
                OcspCertificateStatus.UNKNOWN -> OfflineOcspStatus.UNKNOWN
            },
        evaluationTime = evaluationTime,
        data = this,
    )
