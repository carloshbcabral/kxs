package kotlinxmlsigner.internal.reference

import java.nio.charset.CharacterCodingException

/**
 * One URI escaping reversal using the platform strict UTF-8 encoder/decoder, never form decoding.
 */
internal object XmlReferenceUri {
    private const val HEX_RADIX: Int = 16
    private const val BYTE_MASK: Int = 0xFF
    private const val TRIPLET: Int = 3

    fun map(value: String, work: XmlSelectionWork): String {
        XmlReferenceText.measure(
            text = value,
            maximum = work.limits.maxUriUtf8Bytes,
            limitReason = XmlReferenceRejection.REFERENCE_LIMIT,
            invalidReason = XmlReferenceRejection.MALFORMED_REFERENCE,
            checkpoint = work.checkpoint,
        )
        return buildString {
            var hasPendingSpace = false
            for (character in value) {
                work.selectionVisit()
                if (isWhitespace(character)) {
                    hasPendingSpace = isNotEmpty()
                } else {
                    if (hasPendingSpace) append(' ')
                    append(character)
                    hasPendingSpace = false
                }
            }
        }
    }

    fun decodeFragment(value: String, work: XmlSelectionWork): String {
        XmlReferenceText.measure(
            text = value,
            maximum = work.limits.maxUriUtf8Bytes,
            limitReason = XmlReferenceRejection.REFERENCE_LIMIT,
            invalidReason = XmlReferenceRejection.MALFORMED_REFERENCE,
            checkpoint = work.checkpoint,
        )
        val input = value.encodeToByteArray(throwOnInvalidSequence = true)
        val output = ByteArray(input.size)
        var source = 0
        var target = 0
        while (source < input.size) {
            work.selectionVisit()
            if (input[source].toInt() == '%'.code) {
                if (input.size - source < TRIPLET) {
                    rejectReference(XmlReferenceRejection.MALFORMED_REFERENCE)
                }
                val high = hex(input[source + 1])
                val low = hex(input[source + 2])
                output[target++] = (high * HEX_RADIX + low).toByte()
                source += TRIPLET
                work.decodedTriplet()
            } else output[target++] = input[source++]
        }
        return try {
            output.decodeToString(startIndex = 0, endIndex = target, throwOnInvalidSequence = true)
        } catch (_: CharacterCodingException) {
            rejectReference(XmlReferenceRejection.MALFORMED_REFERENCE)
        }
    }

    fun isWhitespace(character: Char): Boolean = character in " \t\r\n"

    private fun hex(value: Byte): Int {
        val character = (value.toInt() and BYTE_MASK).toChar()
        if (character !in '0'..'9' && character !in 'a'..'f' && character !in 'A'..'F') {
            rejectReference(XmlReferenceRejection.MALFORMED_REFERENCE)
        }
        return character.digitToInt(HEX_RADIX)
    }
}
