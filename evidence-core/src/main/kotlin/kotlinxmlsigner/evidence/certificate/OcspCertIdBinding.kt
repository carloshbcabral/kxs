package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.evidence.timestamp.response.ResponseAlgorithms
import kotlinxmlsigner.evidence.timestamp.response.ResponseDer
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.rejectResponse
import kotlinxmlsigner.evidence.timestamp.response.responseNative

/** Compares the certificate identifier carried by the one response in the current profile. */
internal object OcspCertIdBinding {
    private const val REQUIRED_RESPONSE_FIELDS: Int = 3
    private const val RESPONSE_EXTENSION_FIELDS: Int = 4
    private const val SINGLE_RESPONSE_MAX_FIELDS: Int = 5
    private const val CERT_ID_FIELDS: Int = 4
    private const val HASH_BYTES: Int = 32
    private const val SERIAL_BYTES: Long = 20
    private const val SHA256: String = "2.16.840.1.101.3.4.2.1"
    private val version = ResponseDer.context(0uL, isConstructed = true)
    private val responderName = ResponseDer.context(1uL, isConstructed = true)
    private val responderKey = ResponseDer.context(2uL, isConstructed = true)
    private val responseExtensions = ResponseDer.context(1uL, isConstructed = true)

    fun matches(
        response: BasicOcspResponse,
        targetCertificate: ByteArray,
        issuerCertificate: ByteArray,
        checkpoint: () -> Unit,
    ): Boolean {
        val element = certificateId(response.copyResponseDataDer())
        val actual = read(element, checkpoint)
        val expected =
            responseNative(TimestampResponseRejection.INVALID_RESPONSE) {
                OcspSha256Request.certificateId(
                    targetCertificate = targetCertificate,
                    issuerCertificate = issuerCertificate,
                    checkpoint = checkpoint,
                )
            }
        return actual.matches(expected)
    }

    private fun certificateId(responseData: ByteArray): Asn1Element {
        val data = ResponseDer.sequence(parse(responseData))
        if (data.firstOrNull()?.tag == version) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_VERSION)
        }
        if (data.size !in REQUIRED_RESPONSE_FIELDS..RESPONSE_EXTENSION_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val responder = data.first().tag
        if (
            (responder != responderName && responder != responderKey) ||
                data[1].tag != Asn1Element.Tag.TIME_GENERALIZED
        ) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val extensions = data.getOrNull(REQUIRED_RESPONSE_FIELDS)
        if (extensions != null && extensions.tag != responseExtensions) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val response = ResponseDer.sequence(ResponseDer.single(ResponseDer.sequence(data[2])))
        if (response.size !in REQUIRED_RESPONSE_FIELDS..SINGLE_RESPONSE_MAX_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        return response.first()
    }

    private fun read(element: Asn1Element, checkpoint: () -> Unit): CertificateIdValues {
        checkpoint()
        val fields = ResponseDer.sequence(element)
        if (fields.size != CERT_ID_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val algorithm = ResponseAlgorithms.identifier(fields.first())
        if (algorithm.oid != SHA256) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_ALGORITHM)
        }
        ResponseAlgorithms.nullOrAbsent(algorithm)
        val serial = fields.last()
        if (serial.tag != Asn1Element.Tag.INT || serial.contentLengthLong > SERIAL_BYTES) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val number = ResponseDer.integer(serial)
        if (number.sign != Asn1Integer.Sign.POSITIVE || number.isZero()) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        return CertificateIdValues(
            nameHash = hash(fields[1]),
            keyHash = hash(fields[2]),
            serial = serial.derEncoded,
        )
    }

    private fun hash(element: Asn1Element): ByteArray {
        val bytes =
            ResponseDer.octets(element, HASH_BYTES, TimestampResponseRejection.INVALID_RESPONSE)
        if (bytes.size != HASH_BYTES) rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        return bytes
    }

    private fun parse(bytes: ByteArray): Asn1Element =
        responseNative(TimestampResponseRejection.INVALID_DER) {
            Asn1Element.parse(bytes, limit = bytes.size.toLong())
        }

    private class CertificateIdValues(
        private val nameHash: ByteArray,
        private val keyHash: ByteArray,
        private val serial: ByteArray,
    ) {
        fun matches(expected: OcspSha256CertId): Boolean =
            expected.matches(nameHash = nameHash, keyHash = keyHash, serialDer = serial)
    }
}
