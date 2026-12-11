package kotlinxmlsigner.evidence.certificate

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.cert.CRLReason
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509CRLEntry
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal
import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.responseSecurity

internal sealed interface DirectCrlStatus {
    data object NotListed : DirectCrlStatus

    data class Revoked(val effectiveAt: Instant, val reason: CRLReason?) : DirectCrlStatus

    data class Unavailable(val reason: OfflineCrlUnavailableReason) : DirectCrlStatus
}

internal data class DirectCrlObservation(
    val status: DirectCrlStatus,
    val thisUpdate: Instant,
    val nextUpdate: Instant?,
    val referenceFields: DirectCrlReferenceFields?,
)

internal data class DirectCrlReferenceFields(val issuer: X500Principal, val number: BigInteger?)

/** Evaluates an authenticated direct complete list at the caller's exact instant. */
internal object DirectCrlStatusAssessment {
    fun assess(
        evidence: CapturedDirectCrl,
        evaluationTime: Instant,
        checkpoint: () -> Unit,
        capturesReferenceFields: Boolean = false,
    ): DirectCrlObservation {
        val (signed, targetSerial, data) =
            admit(
                crlDer = evidence.crl,
                targetDer = evidence.target,
                issuerDer = evidence.issuer,
                checkpoint = checkpoint,
                capturesReferenceFields = capturesReferenceFields,
            )
        val unavailable = evaluateWindow(data, signed.issuerValidity, evaluationTime)
        val status =
            if (unavailable != null) {
                DirectCrlStatus.Unavailable(unavailable)
            } else {
                val payload =
                    signed.payload as? DirectCrlPayload.Platform
                        ?: rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
                val entries = checkEntries(payload.crl, data, checkpoint)
                val match = entries[targetSerial]
                if (match == null) {
                    DirectCrlStatus.NotListed
                } else {
                    val time = data.entries.getValue(match.serialNumber)
                    DirectCrlStatus.Revoked(effectiveAt = time, reason = match.revocationReason)
                }
            }
        val referenceFields =
            if (capturesReferenceFields && status !is DirectCrlStatus.Unavailable) {
                DirectCrlReferenceFields(
                    issuer = signed.issuerCertificate.subjectX500Principal,
                    number =
                        data.extensions?.let {
                            DirectCrlDataReader.referenceNumber(it, checkpoint)
                        },
                )
            } else {
                null
            }
        return DirectCrlObservation(
            status = status,
            thisUpdate = data.thisUpdate,
            nextUpdate = data.nextUpdate,
            referenceFields = referenceFields,
        )
    }

    fun inspect(
        crlDer: ByteArray,
        targetDer: ByteArray,
        issuerDer: ByteArray,
        checkpoint: () -> Unit,
    ): DirectCrlTimeline {
        val (signed, targetSerial, data) =
            admit(
                crlDer = crlDer,
                targetDer = targetDer,
                issuerDer = issuerDer,
                checkpoint = checkpoint,
            )
        val payload = signed.payload
        if (payload is DirectCrlPayload.Platform) checkEntries(payload.crl, data, checkpoint)
        val validity = signed.issuerValidity
        return DirectCrlTimeline(
            thisUpdate = data.thisUpdate,
            nextUpdate = data.nextUpdate,
            targetEntryDate = data.entries[targetSerial],
            hasEntriesAfterThisUpdate = data.entries.values.any { it > data.thisUpdate },
            issuedWithinIssuerValidity = data.thisUpdate in validity.notBefore..validity.notAfter,
        )
    }

    private fun admit(
        crlDer: ByteArray,
        targetDer: ByteArray,
        issuerDer: ByteArray,
        checkpoint: () -> Unit,
        capturesReferenceFields: Boolean = false,
    ): AuthenticatedTargetCrl {
        checkpoint()
        if (targetDer.size > CERTIFICATE_BYTES) rejectPath(OfflinePathStatus.INPUT_LIMIT)
        val signed = DirectCrlAuthentication.read(crlDer, issuerDer, checkpoint)
        val target = targetCertificate(targetDer, signed.issuerCertificate, checkpoint)
        val data =
            when (val payload = signed.payload) {
                is DirectCrlPayload.Platform ->
                    DirectCrlDataReader.read(payload.crl, checkpoint, capturesReferenceFields)
                        .also {
                            checkUpdateAgreement(payload.crl, it)
                        }
                is DirectCrlPayload.WithoutNextUpdate -> payload.data
            }
        return AuthenticatedTargetCrl(
            signed = signed,
            targetSerial = target.serialNumber,
            data = data,
        )
    }

    private data class AuthenticatedTargetCrl(
        val signed: AuthenticatedDirectCrl,
        val targetSerial: BigInteger,
        val data: DirectCrlData,
    )

    private fun targetCertificate(
        bytes: ByteArray,
        issuer: X509Certificate,
        checkpoint: () -> Unit,
    ): X509Certificate {
        val native =
            NativePathCertificateReader.read(bytes, isAnchor = false, checkpoint = checkpoint)
        val certificate = nativePath {
            responseSecurity(TimestampResponseRejection.INVALID_RESPONSE) {
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(bytes))
            }
        }
        if (certificate !is X509Certificate || !certificate.encoded.contentEquals(bytes)) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        if (certificate.issuerX500Principal != issuer.subjectX500Principal) {
            rejectPath(OfflinePathStatus.UNRESOLVED_ISSUER)
        }
        CertificatePublicKeyPolicy.agreement(native.key, certificate.publicKey, checkpoint)
        NativeCertificateValidity.agreement(native.validity, certificate)
        checkpoint()
        nativePath(OfflinePathStatus.INVALID_SIGNATURE) {
            responseSecurity(TimestampResponseRejection.INVALID_SIGNATURE) {
                certificate.verify(issuer.publicKey)
            }
        }
        checkpoint()
        return certificate
    }

    private fun checkUpdateAgreement(crl: X509CRL, data: DirectCrlData) {
        val issued = instant(crl.thisUpdate)
        val expires = crl.nextUpdate?.let(::instant)
        if (issued != data.thisUpdate || expires != data.nextUpdate) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
    }

    private fun evaluateWindow(
        data: DirectCrlData,
        issuer: CertificateValidity,
        at: Instant,
    ): OfflineCrlUnavailableReason? {
        val expires = data.nextUpdate
        val interval = issuer.notBefore..issuer.notAfter
        return when {
            data.thisUpdate > at -> OfflineCrlUnavailableReason.FUTURE_LIST
            expires == null -> OfflineCrlUnavailableReason.MISSING_NEXT_UPDATE
            expires <= data.thisUpdate || data.entries.values.any { it > data.thisUpdate } ->
                OfflineCrlUnavailableReason.INCONSISTENT_TIMELINE
            at >= expires -> OfflineCrlUnavailableReason.STALE_LIST
            at !in interval || data.thisUpdate !in interval ->
                OfflineCrlUnavailableReason.SIGNER_OUTSIDE_VALIDITY
            else -> null
        }
    }

    private fun checkEntries(
        crl: X509CRL,
        data: DirectCrlData,
        checkpoint: () -> Unit,
    ): Map<BigInteger, X509CRLEntry> {
        val platform = crl.revokedCertificates.orEmpty()
        val indexed = platform.associateBy { it.serialNumber }
        if (indexed.size != platform.size || indexed.keys != data.entries.keys) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        for ((serial, entry) in indexed) {
            checkpoint()
            if (instant(entry.revocationDate) != data.entries.getValue(serial)) {
                rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
            }
            if (
                entry.getExtensionValue(DirectCrlExtensions.CERTIFICATE_ISSUER) != null ||
                    entry.hasUnsupportedCriticalExtension() ||
                    entry.revocationReason == CRLReason.REMOVE_FROM_CRL
            ) {
                rejectPath(OfflinePathStatus.UNSUPPORTED_CONFIGURATION)
            }
        }
        return indexed
    }

    private fun instant(value: Date): Instant = Instant.fromEpochMilliseconds(value.time)
}

internal data class DirectCrlTimeline(
    val thisUpdate: Instant,
    val nextUpdate: Instant?,
    val targetEntryDate: Instant?,
    val hasEntriesAfterThisUpdate: Boolean,
    val issuedWithinIssuerValidity: Boolean,
)
