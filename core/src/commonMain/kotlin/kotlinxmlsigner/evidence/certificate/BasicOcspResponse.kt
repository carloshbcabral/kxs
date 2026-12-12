package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.asAsn1BitString
import kotlinxmlsigner.evidence.timestamp.response.ResponseAlgorithms
import kotlinxmlsigner.evidence.timestamp.response.ResponseDer
import kotlinxmlsigner.evidence.timestamp.response.TimestampCertificateLimits
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampStructureLimits
import kotlinxmlsigner.evidence.timestamp.response.rejectResponse
import kotlinxmlsigner.evidence.timestamp.response.responseNative

/** Unauthenticated signature material from a structurally bounded basic response. */
internal class BasicOcspResponse(
    val data: Asn1Element,
    val signature: ByteArray,
    val certificates: List<ByteArray>,
) {
    fun copyResponseDataDer(): ByteArray = data.derEncoded.copyOf()
}

/** Decodes only the outer BasicOCSPResponse syntax and retains the signed DER. */
internal object BasicOcspResponseReader {
    private const val RSA_SHA256 = "1.2.840.113549.1.1.11"
    private const val REQUIRED_FIELDS: Int = 3
    private const val WITH_CERTIFICATES: Int = 4
    private const val SIGNATURE_BYTES: Int = 1024
    private const val SIGNATURE_CONTENT_BYTES: Long = SIGNATURE_BYTES + 1L
    private val certificateTag = ResponseDer.context(0uL, isConstructed = true)
    private val structureLimits = TimestampStructureLimits()
    private val certificateLimits = TimestampCertificateLimits()

    fun read(envelope: OcspResponseEnvelope.Basic, checkpoint: () -> Unit): BasicOcspResponse {
        val wire = envelope.copyDer()
        if (wire.size > BASIC_OCSP_BYTES) rejectResponse(TimestampResponseRejection.TOKEN_LIMIT)
        val fields = ocspSequence(wire, structureLimits, checkpoint)
        if (
            fields.size !in REQUIRED_FIELDS..WITH_CERTIFICATES ||
                fields.first().tag != Asn1Element.Tag.SEQUENCE
        ) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val algorithm = ResponseAlgorithms.identifier(fields[1])
        if (algorithm.oid != RSA_SHA256) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_ALGORITHM)
        }
        ResponseAlgorithms.nullOrAbsent(algorithm)
        return BasicOcspResponse(
            data = fields.first(),
            signature = signature(fields[2]),
            certificates =
                fields.getOrNull(REQUIRED_FIELDS)?.let { certificates(it, checkpoint) }.orEmpty(),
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
