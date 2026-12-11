package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.toIntOrNull
import kotlinxmlsigner.evidence.timestamp.response.ResponseDer
import kotlinxmlsigner.evidence.timestamp.response.ResponseWireGuard
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampStructureLimits
import kotlinxmlsigner.evidence.timestamp.response.rejectResponse
import kotlinxmlsigner.evidence.timestamp.response.responseNative

private const val MALFORMED_REQUEST_STATUS: Int = 1
private const val INTERNAL_ERROR_STATUS: Int = 2
private const val TRY_LATER_STATUS: Int = 3
private const val SIGNATURE_REQUIRED_STATUS: Int = 5
private const val UNAUTHORIZED_STATUS: Int = 6

internal enum class OcspProcessingFailure(val wireValue: Int) {
    MALFORMED_REQUEST(MALFORMED_REQUEST_STATUS),
    INTERNAL_ERROR(INTERNAL_ERROR_STATUS),
    TRY_LATER(TRY_LATER_STATUS),
    SIGNATURE_REQUIRED(SIGNATURE_REQUIRED_STATUS),
    UNAUTHORIZED(UNAUTHORIZED_STATUS),
}

internal sealed interface OcspResponseEnvelope {
    data class Failed(val status: OcspProcessingFailure) : OcspResponseEnvelope

    class Basic(private val der: ByteArray) : OcspResponseEnvelope {
        fun copyDer(): ByteArray = der.copyOf()
    }
}

/** Reads the OCSP processing result and selects the basic response syntax. */
internal object OcspResponseEnvelopeReader {
    private const val ENVELOPE_BYTES: Int = 131_072
    private const val BASIC_BYTES: Int = 65_536
    private const val RESPONSE_FIELDS: Int = 2
    private const val BASIC_OID: String = "1.3.6.1.5.5.7.48.1.1"
    private val statusTag = Asn1Element.Tag(10uL, constructed = false)
    private val responseBytesTag = ResponseDer.context(0uL, isConstructed = true)
    private val limits = TimestampStructureLimits(maxDepth = 5, maxNodes = 8)

    /** The caller owns a bounded snapshot and must authenticate any returned basic response. */
    fun read(bytes: ByteArray, checkpoint: () -> Unit): OcspResponseEnvelope {
        checkpoint()
        if (bytes.size > ENVELOPE_BYTES) {
            rejectResponse(TimestampResponseRejection.INPUT_LIMIT)
        }
        val root =
            responseNative(TimestampResponseRejection.INVALID_DER) {
                Asn1Element.parse(bytes, limit = bytes.size.toLong())
            }
        ResponseWireGuard.check(root, limits, checkpoint)
        if (!root.derEncoded.contentEquals(bytes)) {
            rejectResponse(TimestampResponseRejection.INVALID_DER)
        }
        val fields = ResponseDer.sequence(root)
        if (fields.isEmpty() || fields.size > RESPONSE_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val status = status(fields.first())
        if (status == 0 && fields.size == RESPONSE_FIELDS) {
            return OcspResponseEnvelope.Basic(basicResponse(fields.last()))
        }
        if (status != 0 && fields.size == 1) {
            val failure =
                OcspProcessingFailure.entries.firstOrNull { it.wireValue == status }
                    ?: rejectResponse(TimestampResponseRejection.UNKNOWN_STATUS)
            return OcspResponseEnvelope.Failed(failure)
        }
        rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
    }

    private fun status(element: Asn1Element): Int {
        if (element.tag != statusTag || element.contentLengthLong != 1L) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        return responseNative(TimestampResponseRejection.INVALID_DER) {
            element.asPrimitive().decodeToAsn1Integer(assertTag = statusTag).toIntOrNull()
                ?: rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
    }

    private fun basicResponse(element: Asn1Element): ByteArray {
        val wrapper = ResponseDer.structure(element, responseBytesTag)
        val fields = ResponseDer.sequence(ResponseDer.single(wrapper.children))
        if (fields.size != RESPONSE_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        if (ResponseDer.oid(fields.first()) != BASIC_OID) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_CONTENT_TYPE)
        }
        return ResponseDer.octets(
                fields.last(),
                BASIC_BYTES,
                TimestampResponseRejection.TOKEN_LIMIT,
            )
            .also { if (it.isEmpty()) rejectResponse(TimestampResponseRejection.INVALID_RESPONSE) }
    }
}
