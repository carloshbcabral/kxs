package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

/** Decode owned bytes, including any BOM. XML preflight accounts for it before removal. */
internal enum class XmlWireEncoding(val declaration: String) {
    UTF8("UTF-8"),
    UTF16_BE("UTF-16BE"),
    UTF16_LE("UTF-16LE");

    fun decode(bytes: ByteArray, checkpoint: () -> Unit): String {
        val result = StringBuilder(minOf(a = bytes.size, b = CHUNK_UNITS))
        var offset = 0
        do {
            checkpoint()
            offset =
                when (this) {
                    UTF8 -> appendUtf8(bytes, offset, result)
                    UTF16_BE,
                    UTF16_LE -> appendUtf16(bytes, offset, result)
                }
        } while (offset < bytes.size)
        checkpoint()
        val text = result.toString()
        checkpoint()
        return text
    }

    private fun appendUtf8(bytes: ByteArray, start: Int, output: StringBuilder): Int {
        val end = utf8End(bytes, start)
        val text =
            try {
                bytes.decodeToString(
                    startIndex = start,
                    endIndex = end,
                    throwOnInvalidSequence = true,
                )
            } catch (_: CharacterCodingException) {
                malformed()
            }
        output.append(text)
        return end
    }

    // Only frame the range. The strict Kotlin decoder validates every byte in it.
    private fun utf8End(bytes: ByteArray, start: Int): Int {
        var end = start
        var remaining = CHUNK_UNITS
        while (end < bytes.size) {
            val lead = bytes[end].toInt() and OCTET_MASK
            val width =
                when {
                    lead < TWO_BYTE_START -> 1
                    lead < THREE_BYTE_START -> 2
                    lead < FOUR_BYTE_START -> THREE_BYTES
                    else -> FOUR_BYTES
                }
            val units = if (width == FOUR_BYTES) 2 else 1
            if (units > remaining) {
                checkPendingPrefix(bytes = bytes, offset = end, lead = lead, width = width)
                break
            }
            end += minOf(a = width, b = bytes.size - end)
            remaining -= units
        }
        return end
    }

    // Reject a truncated or impossible prefix before the next checkpoint. The final
    // continuation byte is consumed only when the scalar fits in the next chunk.
    private fun checkPendingPrefix(bytes: ByteArray, offset: Int, lead: Int, width: Int) {
        if (bytes.size - offset < width || lead in invalidLeads || lead > LAST_LEAD) malformed()
        if (width >= THREE_BYTES) {
            val second = bytes[offset + 1].toInt() and OCTET_MASK
            val allowed =
                when (lead) {
                    THREE_BYTE_START -> firstThreeContinuation
                    FOUR_BYTE_START -> firstFourContinuation
                    LAST_LEAD -> lastFourContinuation
                    else -> continuation
                }
            if (second !in allowed) malformed()
        }
        if (width == FOUR_BYTES && (bytes[offset + 2].toInt() and OCTET_MASK) !in continuation) {
            malformed()
        }
    }

    private fun appendUtf16(bytes: ByteArray, start: Int, output: StringBuilder): Int {
        var offset = start
        var remaining = CHUNK_UNITS
        while (offset < bytes.size) {
            val first = unit(bytes, offset)
            val second = trailingUnit(bytes, offset, first)
            val units = if (second == null) 1 else 2
            if (remaining < units) break
            output.append(first)
            if (second != null) output.append(second)
            offset += units * 2
            remaining -= units
        }
        return offset
    }

    private fun trailingUnit(bytes: ByteArray, offset: Int, first: Char): Char? {
        if (first.isLowSurrogate()) malformed()
        if (!first.isHighSurrogate()) return null
        val second = unit(bytes, offset + 2)
        if (!second.isLowSurrogate()) malformed()
        return second
    }

    private fun unit(bytes: ByteArray, offset: Int): Char {
        if (bytes.size - offset < 2) malformed()
        val first = bytes[offset].toInt() and OCTET_MASK
        val second = bytes[offset + 1].toInt() and OCTET_MASK
        return if (this == UTF16_BE) {
            ((first shl Byte.SIZE_BITS) or second).toChar()
        } else {
            ((second shl Byte.SIZE_BITS) or first).toChar()
        }
    }

    private fun malformed(): Nothing = throw XmlProcessingException(XmlRejection.MALFORMED_XML)

    private companion object {
        const val CHUNK_UNITS: Int = 2_048
        const val OCTET_MASK: Int = 0xFF
        const val TWO_BYTE_START: Int = 0xC0
        const val THREE_BYTE_START: Int = 0xE0
        const val FOUR_BYTE_START: Int = 0xF0
        const val LAST_LEAD: Int = 0xF4
        val invalidLeads: IntRange = 0x80..0xC1
        val continuation: IntRange = 0x80..0xBF
        val firstThreeContinuation: IntRange = 0xA0..0xBF
        val firstFourContinuation: IntRange = 0x90..0xBF
        val lastFourContinuation: IntRange = 0x80..0x8F
        const val THREE_BYTES: Int = 3
        const val FOUR_BYTES: Int = 4
    }
}
