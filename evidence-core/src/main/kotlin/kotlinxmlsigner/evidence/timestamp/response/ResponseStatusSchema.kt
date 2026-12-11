package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.toIntOrNull

internal data class ParsedStatus(
    val status: TimestampResponseStatus,
    val messages: List<String>,
    val failures: Set<TimestampFailureInfo>,
)

internal object ResponseStatusSchema {
    private const val STATUS_FIELDS: Int = 3
    private const val FAILURE_BITS: Int = 26
    private const val UTF8_MAXIMUM_BYTES_PER_UNIT: Int = 4
    private val failureBits =
        mapOf(
            0 to TimestampFailureInfo.BAD_ALGORITHM,
            2 to TimestampFailureInfo.BAD_REQUEST,
            5 to TimestampFailureInfo.BAD_DATA_FORMAT,
            14 to TimestampFailureInfo.TIME_NOT_AVAILABLE,
            15 to TimestampFailureInfo.UNACCEPTED_POLICY,
            16 to TimestampFailureInfo.UNACCEPTED_EXTENSION,
            17 to TimestampFailureInfo.ADDITIONAL_INFO_NOT_AVAILABLE,
            25 to TimestampFailureInfo.SYSTEM_FAILURE,
        )

    fun read(element: Asn1Element, checkpoint: () -> Unit): ParsedStatus {
        val fields = ResponseDer.sequence(element)
        if (fields.isEmpty() || fields.size > STATUS_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val ordinal = ResponseDer.integer(fields.first()).toIntOrNull()
        val status =
            TimestampResponseStatus.entries.getOrNull(ordinal ?: -1)
                ?: rejectResponse(TimestampResponseRejection.UNKNOWN_STATUS)
        var index = 1
        val messages =
            if (fields.getOrNull(index)?.tag == Asn1Element.Tag.SEQUENCE) {
                index++
                messages(fields[index - 1], checkpoint)
            } else {
                emptyList()
            }
        val failures =
            if (fields.getOrNull(index)?.tag == Asn1Element.Tag.BIT_STRING) {
                index++
                failures(fields[index - 1], checkpoint)
            } else {
                emptySet()
            }
        if (index != fields.size) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        return ParsedStatus(status, messages, failures)
    }

    private fun messages(element: Asn1Element, checkpoint: () -> Unit): List<String> {
        val values = ResponseDer.sequence(element)
        if (values.isEmpty()) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val result = mutableListOf<String>()
        var characters = 0
        for (value in values) {
            checkpoint()
            if (value.tag != Asn1Element.Tag.STRING_UTF8) {
                rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
            }
            if (
                value.contentLengthLong > UTF8_MAXIMUM_BYTES_PER_UNIT.toLong() * STATUS_CHARACTERS
            ) {
                rejectResponse(TimestampResponseRejection.STATUS_LIMIT)
            }
            val text = ResponseStrings.read(value, Asn1Element.Tag.STRING_UTF8)
            characters += text.length
            if (characters > STATUS_CHARACTERS) {
                rejectResponse(TimestampResponseRejection.STATUS_LIMIT)
            }
            result.add(text)
        }
        return result
    }

    private fun failures(element: Asn1Element, checkpoint: () -> Unit): Set<TimestampFailureInfo> {
        if (element.contentLengthLong > FAILURE_BITS) {
            rejectResponse(TimestampResponseRejection.UNKNOWN_FAILURE_INFO)
        }
        val value =
            responseNative(TimestampResponseRejection.INVALID_DER) {
                element.asPrimitive().asAsn1BitString()
            }
        if (value.sizeBits > FAILURE_BITS) {
            rejectResponse(TimestampResponseRejection.UNKNOWN_FAILURE_INFO)
        }
        val bits = value.toBitSet()
        val result = mutableSetOf<TimestampFailureInfo>()
        for (index in 0 until value.sizeBits) {
            checkpoint()
            if (bits[index]) {
                result.add(
                    failureBits[index.toInt()]
                        ?: rejectResponse(TimestampResponseRejection.UNKNOWN_FAILURE_INFO),
                )
            }
        }
        // A named-bit-list DER value omits trailing zero bits.
        if (value.sizeBits > 0 && !bits[value.sizeBits - 1]) {
            rejectResponse(TimestampResponseRejection.INVALID_DER)
        }
        return result
    }
}
