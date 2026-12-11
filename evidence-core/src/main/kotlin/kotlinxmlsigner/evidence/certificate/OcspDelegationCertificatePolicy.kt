package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.encoding.readNull
import java.io.ByteArrayInputStream
import java.security.SignatureException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.BASIC_CONSTRAINTS_EXTENSION
import kotlinxmlsigner.evidence.timestamp.response.EKU_EXTENSION
import kotlinxmlsigner.evidence.timestamp.response.KEY_USAGE_EXTENSION
import kotlinxmlsigner.evidence.timestamp.response.ResponseDer
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.rejectResponse
import kotlinxmlsigner.evidence.timestamp.response.responseNative
import kotlinxmlsigner.evidence.timestamp.response.responseSecurity

internal enum class OcspDelegationCertificateResult {
    WRONG_ISSUER,
    INVALID_RESPONDER_PURPOSE,
    OUTSIDE_VALIDITY,
    RESPONDER_REVOCATION_REQUIRED,
    NO_CHECK_DELEGATION_VALID,
}

internal data class OcspDelegationTimes(val producedAt: Instant, val evaluationTime: Instant)

/** Checks a candidate delegation certificate against the explicitly selected issuer. */
internal object OcspDelegationCertificatePolicy {
    private const val OCSP_SIGNING: String = "1.3.6.1.5.5.7.3.9"
    private const val NO_CHECK: String = "1.3.6.1.5.5.7.48.1.5"
    private const val DIGITAL_SIGNATURE: Int = 0
    private const val KEY_CERT_SIGN: Int = 5
    private const val NULL_DER_BYTES: Int = 2
    private val extensionsTag = ResponseDer.context(3uL, isConstructed = true)
    private val acceptedCriticalExtensions =
        setOf(EKU_EXTENSION, KEY_USAGE_EXTENSION, BASIC_CONSTRAINTS_EXTENSION)

    fun assess(
        issuerDer: ByteArray,
        responderDer: ByteArray,
        times: OcspDelegationTimes,
        checkpoint: () -> Unit,
    ): OcspDelegationCertificateResult {
        val issuer = certificate(issuerDer, isIssuer = true, checkpoint = checkpoint)
        val responder = certificate(responderDer, isIssuer = false, checkpoint = checkpoint)
        val result =
            when {
                !directlyIssued(
                    responder = responder.certificate,
                    issuer = issuer.certificate,
                    checkpoint = checkpoint,
                ) -> OcspDelegationCertificateResult.WRONG_ISSUER
                !responderPurpose(responder.certificate) ->
                    OcspDelegationCertificateResult.INVALID_RESPONDER_PURPOSE
                !issuer.validity.includes(times) || !responder.validity.includes(times) ->
                    OcspDelegationCertificateResult.OUTSIDE_VALIDITY
                !noCheck(responder.der) ->
                    OcspDelegationCertificateResult.RESPONDER_REVOCATION_REQUIRED
                else -> OcspDelegationCertificateResult.NO_CHECK_DELEGATION_VALID
            }
        checkpoint()
        return result
    }

    private fun certificate(
        bytes: ByteArray,
        isIssuer: Boolean,
        checkpoint: () -> Unit,
    ): PathCertificate {
        checkpoint()
        if (bytes.isEmpty() || bytes.size > CERTIFICATE_BYTES) {
            rejectResponse(TimestampResponseRejection.CERTIFICATE_LIMIT)
        }
        val native =
            NativePathCertificateReader.read(bytes, isAnchor = isIssuer, checkpoint = checkpoint)
        val platform =
            responseSecurity(TimestampResponseRejection.INVALID_RESPONSE) {
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(bytes))
            }
        if (platform !is X509Certificate || !platform.encoded.contentEquals(bytes)) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        CertificatePublicKeyPolicy.agreement(native.key, platform.publicKey, checkpoint)
        NativeCertificateValidity.agreement(native.validity, platform)
        return PathCertificate(der = bytes, certificate = platform, validity = native.validity)
    }

    private fun directlyIssued(
        responder: X509Certificate,
        issuer: X509Certificate,
        checkpoint: () -> Unit,
    ): Boolean {
        val usage = issuer.keyUsage
        val hasSigningUsage = usage == null || usage.getOrNull(KEY_CERT_SIGN) == true
        if (
            issuer.basicConstraints < 0 ||
                !hasSigningUsage ||
                responder.issuerX500Principal != issuer.subjectX500Principal
        ) {
            return false
        }
        checkpoint()
        return responseSecurity(TimestampResponseRejection.INVALID_RESPONSE) {
            try {
                responder.verify(issuer.publicKey)
                true
            } catch (failure: SignatureException) {
                preserveFatal(failure)
                false
            }
        }
    }

    private fun responderPurpose(responder: X509Certificate): Boolean {
        val critical = responder.criticalExtensionOIDs.orEmpty()
        val usage = responder.keyUsage
        val hasSignatureUsage = usage == null || usage.getOrNull(DIGITAL_SIGNATURE) == true
        val eku =
            responseSecurity(TimestampResponseRejection.INVALID_RESPONSE) {
                responder.extendedKeyUsage.orEmpty()
            }
        val hasAllowedConstraints =
            responder.basicConstraints < 0 && critical.all { it in acceptedCriticalExtensions }
        return hasAllowedConstraints && hasSignatureUsage && OCSP_SIGNING in eku
    }

    private fun noCheck(der: ByteArray): Boolean {
        val tbs = ResponseDer.sequence(ResponseDer.sequence(parse(der)).first())
        val wrapper = tbs.singleOrNull { it.tag == extensionsTag } ?: return false
        val entries = ResponseDer.sequence(ResponseDer.single(wrapper.asStructure().children))
        val matches =
            entries.map(ResponseDer::sequence).filter { fields ->
                val oid =
                    fields.firstOrNull()
                        ?: rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
                ResponseDer.oid(oid) == NO_CHECK
            }
        if (matches.isNotEmpty()) {
            val fields =
                matches.singleOrNull()
                    ?: rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
            checkNoCheckValue(fields)
        }
        return matches.isNotEmpty()
    }

    private fun checkNoCheckValue(fields: List<Asn1Element>) {
        if (fields.size != 2) rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        val inner =
            ResponseDer.octets(
                fields.last(),
                NULL_DER_BYTES,
                TimestampResponseRejection.INVALID_RESPONSE,
            )
        if (inner.size != NULL_DER_BYTES) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        responseNative(TimestampResponseRejection.INVALID_RESPONSE) {
            parse(inner).asPrimitive().readNull()
        }
    }

    private fun parse(bytes: ByteArray): Asn1Element =
        responseNative(TimestampResponseRejection.INVALID_DER) {
            Asn1Element.parse(bytes, limit = bytes.size.toLong())
        }

    private fun CertificateValidity.includes(times: OcspDelegationTimes): Boolean {
        val interval = notBefore..notAfter
        return times.producedAt in interval && times.evaluationTime in interval
    }
}
