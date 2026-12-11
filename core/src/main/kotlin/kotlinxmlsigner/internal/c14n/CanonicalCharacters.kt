package kotlinxmlsigner.internal.c14n

/** The supplied logical character sequence is not valid XML 1.0. */
internal class InvalidXmlCharacter :
    IllegalArgumentException("A character is forbidden by XML 1.0.")

/** The supplied string contains an unpaired UTF-16 surrogate. */
internal class InvalidUnicodeSequence :
    IllegalArgumentException("An unpaired UTF-16 surrogate was found.")

/** Canonical character output would exceed the caller's byte budget. */
internal class CanonicalOutputLimitExceeded :
    IllegalArgumentException("The canonical output byte limit was exceeded.")

/**
 * Encodes parsed XML 1.0 text and attribute values using the character rules of Canonical XML 1.0
 * section 2.3. This is not a parser or a complete canonicalizer.
 *
 * Input must be the logical value after XML parsing and input normalization. This helper does not
 * normalize Unicode or line endings. Attribute delimiters are not included. Output is UTF-8 without
 * a byte order mark.
 *
 * Each call validates and measures before allocating its result, then encodes bounded raw chunks
 * with the standard UTF-8 encoder. Invalid input or a byte budget failure returns no partial
 * output. Calls are independent and thread safe; each successful call returns a byte array owned by
 * its caller.
 */
internal object CanonicalCharacters {
    private const val RAW_CHUNK_UNITS: Int = 2048
    private const val SPACE_CODE_POINT: Int = 0x20
    private val ampersand: ByteArray = "&amp;".encodeToByteArray()
    private val lessThan: ByteArray = "&lt;".encodeToByteArray()
    private val greaterThan: ByteArray = "&gt;".encodeToByteArray()
    private val quotation: ByteArray = "&quot;".encodeToByteArray()
    private val tab: ByteArray = "&#x9;".encodeToByteArray()
    private val lineFeed: ByteArray = "&#xA;".encodeToByteArray()
    private val carriageReturn: ByteArray = "&#xD;".encodeToByteArray()

    /** Encodes a logical text value within [maxOutputBytes]. */
    fun text(value: String, maxOutputBytes: Int): ByteArray =
        encode(value, maxOutputBytes, attribute = false)

    /** Encodes a logical attribute value, without delimiters, within [maxOutputBytes]. */
    fun attribute(value: String, maxOutputBytes: Int): ByteArray =
        encode(value, maxOutputBytes, attribute = true)

    private fun encode(value: String, maxOutputBytes: Int, attribute: Boolean): ByteArray {
        require(maxOutputBytes >= 0) { "maxOutputBytes must be non-negative." }
        val result = ByteArray(measuredSize(value, maxOutputBytes, attribute))
        var index = 0
        var runStart = 0
        var outputOffset = 0
        while (index < value.length) {
            val character = value[index]
            val width = if (character in '\uD800'..'\uDBFF') 2 else 1
            val replacement = replacement(character, attribute)
            if (replacement != null) {
                outputOffset =
                    appendRaw(
                        value = value,
                        start = runStart,
                        end = index,
                        output = result,
                        offset = outputOffset,
                    )
                replacement.copyInto(result, outputOffset)
                outputOffset += replacement.size
                index += width
                runStart = index
            } else {
                index += width
                if (index - runStart >= RAW_CHUNK_UNITS) {
                    outputOffset =
                        appendRaw(
                            value = value,
                            start = runStart,
                            end = index,
                            output = result,
                            offset = outputOffset,
                        )
                    runStart = index
                }
            }
        }
        appendRaw(
            value = value,
            start = runStart,
            end = value.length,
            output = result,
            offset = outputOffset,
        )
        return result
    }

    private fun measuredSize(value: String, maximum: Int, attribute: Boolean): Int {
        var index = 0
        var size = 0
        while (index < value.length) {
            val character = value[index]
            val width = scalarWidth(value, index)
            val additional =
                replacement(character, attribute)?.size
                    ?: when {
                        width == 2 -> 4
                        character.code <= 0x7F -> 1
                        character.code <= 0x7FF -> 2
                        else -> 3
                    }
            if (additional > maximum - size) throw CanonicalOutputLimitExceeded()
            size += additional
            index += width
        }
        return size
    }

    private fun scalarWidth(value: String, index: Int): Int {
        val character = value[index]
        if (character in '\uD800'..'\uDBFF') {
            val next = value.getOrNull(index + 1)
            if (next == null || next !in '\uDC00'..'\uDFFF') throw InvalidUnicodeSequence()
            return 2
        }
        validateStandaloneCharacter(character)
        return 1
    }

    private fun validateStandaloneCharacter(character: Char): Unit {
        if (character in '\uDC00'..'\uDFFF') throw InvalidUnicodeSequence()
        if (isForbiddenXmlCharacter(character)) throw InvalidXmlCharacter()
    }

    private fun isForbiddenXmlCharacter(character: Char): Boolean {
        val isForbiddenControl =
            when (character) {
                '\t',
                '\n',
                '\r' -> false
                else -> character.code < SPACE_CODE_POINT
            }
        return isForbiddenControl || character == '\uFFFE' || character == '\uFFFF'
    }

    private fun replacement(character: Char, attribute: Boolean): ByteArray? =
        when (character) {
            '&' -> ampersand
            '<' -> lessThan
            '>' -> if (attribute) null else greaterThan
            '"' -> if (attribute) quotation else null
            '\t' -> if (attribute) tab else null
            '\n' -> if (attribute) lineFeed else null
            '\r' -> carriageReturn
            else -> null
        }

    private fun appendRaw(
        value: String,
        start: Int,
        end: Int,
        output: ByteArray,
        offset: Int,
    ): Int {
        if (start == end) return offset
        val bytes =
            value.encodeToByteArray(
                startIndex = start,
                endIndex = end,
                throwOnInvalidSequence = true,
            )
        bytes.copyInto(output, offset)
        return offset + bytes.size
    }
}
