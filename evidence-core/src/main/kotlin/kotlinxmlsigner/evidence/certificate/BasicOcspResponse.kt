package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.evidence.timestamp.response.AlgorithmIdentifier
import kotlinxmlsigner.evidence.timestamp.response.ResponseAlgorithms
import kotlinxmlsigner.evidence.timestamp.response.ResponseDer
import kotlinxmlsigner.evidence.timestamp.response.ResponseWireGuard
import kotlinxmlsigner.evidence.timestamp.response.TimestampCertificateLimits
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampStructureLimits
import kotlinxmlsigner.evidence.timestamp.response.rejectResponse
import kotlinxmlsigner.evidence.timestamp.response.responseNative

/** Unauthenticated signature material from a structurally bounded basic response. */
internal class BasicOcspResponse(
    private val responseDataDer: ByteArray,
    val signatureAlgorithm: AlgorithmIdentifier,
    private val signature: ByteArray,
    private val certificates: List<ByteArray>,
    private val responderId: Asn1Element? = null,
) {
    fun copyResponseDataDer(): ByteArray = responseDataDer.copyOf()

    fun copySignature(): ByteArray = signature.copyOf()

    fun copyCertificates(): List<ByteArray> = certificates.map { it.copyOf() }

    // Only the authenticated projection requests this signed field.
    fun referenceResponder(): OcspReferenceResponder =
        OcspIssuerAuthentication.referenceResponder(
            responderId ?: rejectResponse(TimestampResponseRejection.INVALID_RESPONSE),
        )
}

/** Decodes only the outer BasicOCSPResponse syntax and retains the signed DER. */
internal object BasicOcspResponseReader {
    private const val BASIC_BYTES: Int = 65_536
    private const val REQUIRED_FIELDS: Int = 3
    private const val WITH_CERTIFICATES: Int = 4
    private const val SIGNATURE_BYTES: Int = 1024
    private const val SIGNATURE_CONTENT_BYTES: Long = SIGNATURE_BYTES + 1L
    private val certificateTag = ResponseDer.context(0uL, isConstructed = true)
    private val structureLimits = TimestampStructureLimits()
    private val certificateLimits = TimestampCertificateLimits()

    fun read(envelope: OcspResponseEnvelope.Basic, checkpoint: () -> Unit): BasicOcspResponse =
        read(envelope, retainsResponderId = false, checkpoint = checkpoint)

    fun read(
        envelope: OcspResponseEnvelope.Basic,
        retainsResponderId: Boolean,
        checkpoint: () -> Unit,
    ): BasicOcspResponse {
        checkpoint()
        val wire = envelope.copyDer()
        if (wire.size > BASIC_BYTES) rejectResponse(TimestampResponseRejection.TOKEN_LIMIT)
        val root =
            responseNative(TimestampResponseRejection.INVALID_DER) {
                Asn1Element.parse(wire, limit = wire.size.toLong())
            }
        ResponseWireGuard.check(root, structureLimits, checkpoint)
        if (!root.derEncoded.contentEquals(wire)) {
            rejectResponse(TimestampResponseRejection.INVALID_DER)
        }
        val fields = ResponseDer.sequence(root)
        if (
            fields.size !in REQUIRED_FIELDS..WITH_CERTIFICATES ||
                fields.first().tag != Asn1Element.Tag.SEQUENCE
        ) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val responseData = fields.first()
        return BasicOcspResponse(
            responseDataDer = responseData.derEncoded,
            signatureAlgorithm = ResponseAlgorithms.identifier(fields[1]),
            signature = signature(fields[2]),
            certificates =
                fields.getOrNull(REQUIRED_FIELDS)?.let { certificates(it, checkpoint) }.orEmpty(),
            responderId =
                if (retainsResponderId) ResponseDer.sequence(responseData).firstOrNull() else null,
        )
    }

    private fun signature(field: Asn1Element): ByteArray {
        if (
            field.tag != Asn1Element.Tag.BIT_STRING ||
                field.contentLengthLong > SIGNATURE_CONTENT_BYTES
        ) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val bits =
            responseNative(TimestampResponseRejection.INVALID_DER) {
                field.asPrimitive().asAsn1BitString()
            }
        if (bits.numPaddingBits != 0.toByte() || bits.bitCarryingBytes.isEmpty()) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        return bits.bitCarryingBytes
    }

    private fun certificates(field: Asn1Element, checkpoint: () -> Unit): List<ByteArray> {
        val wrapped = ResponseDer.structure(field, certificateTag)
        val certificates = ResponseDer.sequence(ResponseDer.single(wrapped.children))
        if (certificates.size !in 1..certificateLimits.maxCertificates) {
            rejectResponse(TimestampResponseRejection.CERTIFICATE_LIMIT)
        }
        var total = 0L
        return certificates.map { certificate ->
            checkpoint()
            if (certificate.tag != Asn1Element.Tag.SEQUENCE) {
                rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
            }
            total += certificate.overallLengthLong
            if (total > certificateLimits.maxTotalCertificateBytes) {
                rejectResponse(TimestampResponseRejection.CERTIFICATE_LIMIT)
            }
            ResponseDer.encoded(
                certificate,
                certificateLimits.maxCertificateBytes,
                TimestampResponseRejection.CERTIFICATE_LIMIT,
            )
        }
    }
}
