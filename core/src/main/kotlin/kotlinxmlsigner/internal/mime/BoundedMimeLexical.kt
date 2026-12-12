package kotlinxmlsigner.internal.mime

import kotlinxmlsigner.internal.xml.xmlCodePointAt
import kotlinxmlsigner.internal.xml.xmlCodePointWidth

internal enum class BoundedMimeDisposition {
    SUPPORTED_LEXICAL_MINIMUM,
    LEXICAL_REJECTED,
    UNSUPPORTED,
    LIMIT_REJECTED,
    XML_BOUNDARY_REJECTED,
}

private const val XML_BASIC_START = 0x20
private const val XML_BASIC_END = 0xD7FF
private const val XML_HIGH_START = 0xE000
private const val XML_HIGH_END = 0xFFFD
private const val XML_SUPPLEMENTARY_START = 0x10000
private const val XML_SUPPLEMENTARY_END = 0x10FFFF
private const val FOLD_LINE_END_CHARACTERS = 2
private const val MIME_TSPECIALS = "()<>@,;:\\\"/[]?="

/** Lexical shape only: no registration, parameter interpretation or payload assurance. */
internal object BoundedMimeLexical {
    // Local decoded UTF-16 text policy, not a maximum imposed by RFC 2045.
    const val MAXIMUM_CHARACTERS: Int = 255

    fun classify(value: String): BoundedMimeDisposition =
        when {
            value.length > MAXIMUM_CHARACTERS -> BoundedMimeDisposition.LIMIT_REJECTED
            hasInvalidXmlCharacter(value) -> BoundedMimeDisposition.XML_BOUNDARY_REJECTED
            else -> MimeLexicalCursor(value).classify()
        }

    private fun hasInvalidXmlCharacter(value: String): Boolean {
        var index = 0
        while (index < value.length) {
            val point = value.xmlCodePointAt(index)
            if (!isXmlCharacter(point)) {
                return true
            }
            index += xmlCodePointWidth(point)
        }
        return false
    }

    private fun isXmlCharacter(point: Int): Boolean =
        isXmlWhitespace(point) || isXmlContentScalar(point)

    private fun isXmlWhitespace(point: Int): Boolean =
        point == '\t'.code || point == '\n'.code || point == '\r'.code

    private fun isXmlContentScalar(point: Int): Boolean =
        point in XML_BASIC_START..XML_BASIC_END ||
            point in XML_HIGH_START..XML_HIGH_END ||
            point in XML_SUPPLEMENTARY_START..XML_SUPPLEMENTARY_END
}

/** A bounded, nonrecursive scanner. It never rewrites the supplied signed text. */
private class MimeLexicalCursor(private val value: String) {
    private var index = 0
    private var isOutsideSubset = false
    private val delimitedText = DelimitedText()

    fun classify(): BoundedMimeDisposition =
        when {
            !mediaType() || !parameters() -> BoundedMimeDisposition.LEXICAL_REJECTED
            isOutsideSubset -> BoundedMimeDisposition.UNSUPPORTED
            else -> BoundedMimeDisposition.SUPPORTED_LEXICAL_MINIMUM
        }

    private fun mediaType(): Boolean {
        val hasType = token()
        return hasType && separator('/') && token()
    }

    private fun parameters(): Boolean {
        var isValid = true
        while (index < value.length && isValid) {
            isValid = cfws()
            if (isValid && index < value.length) {
                isValid = parameter()
            }
        }
        return isValid
    }

    private fun parameter(): Boolean = separator(';') && token() && parameterAssignment()

    private fun parameterAssignment(): Boolean = separator('=') && parameterValue()

    private fun token(): Boolean {
        if (!cfws()) {
            return false
        }
        val start = index
        while (index < value.length && MimeCharacterClasses.isTokenCharacter(value[index])) {
            index++
        }
        return index > start
    }

    private fun separator(expected: Char): Boolean {
        if (!cfws() || index == value.length || value[index] != expected) {
            return false
        }
        index++
        return true
    }

    private fun parameterValue(): Boolean {
        if (!cfws() || index == value.length) {
            return false
        }
        return if (value[index] == '"') delimitedText.quotedString() else token()
    }

    private fun cfws(): Boolean {
        var isValid = true
        var hasWhitespace = true
        while (index < value.length && isValid && hasWhitespace) {
            when (value[index]) {
                ' ',
                '\t' -> {
                    index++
                }
                '(' -> {
                    isValid = delimitedText.comment()
                }
                '\r' -> {
                    isValid = fold()
                }
                else -> {
                    hasWhitespace = false
                }
            }
        }
        return isValid
    }

    private fun fold(): Boolean {
        val hasFoldBoundary = index + FOLD_LINE_END_CHARACTERS < value.length
        val isValid =
            hasFoldBoundary &&
                value[index + 1] == '\n' &&
                MimeCharacterClasses.isLinearWhitespace(value[index + FOLD_LINE_END_CHARACTERS])
        if (isValid) {
            // RFC 822 folding exists, but its signed XML character mapping is not qualified here.
            isOutsideSubset = true
            index += FOLD_LINE_END_CHARACTERS
        }
        return isValid
    }

    private inner class DelimitedText {
        fun quotedString(): Boolean {
            var isClosed = false
            var isValid = true
            index++
            while (index < value.length && isValid && !isClosed) {
                if (value[index] == '"') {
                    index++
                    isClosed = true
                } else {
                    isValid = quotedContent()
                }
            }
            return isValid && isClosed
        }

        fun comment(): Boolean {
            var depth = 1
            var isValid = true
            index++
            while (index < value.length && isValid && depth > 0) {
                when (value[index]) {
                    '(' -> {
                        depth++
                        index++
                    }
                    ')' -> {
                        depth--
                        index++
                    }
                    else -> {
                        isValid = quotedContent()
                    }
                }
            }
            return isValid && depth == 0
        }

        private fun quotedContent(): Boolean =
            when (value[index]) {
                '\\' -> quotedPair()
                '\r' -> fold()
                else -> quotedCharacter()
            }

        private fun quotedPair(): Boolean {
            index++
            if (index == value.length) {
                return false
            }
            return quotedCharacter()
        }

        private fun quotedCharacter(): Boolean {
            val character = value[index]
            if (character > '\u007F') {
                return false
            }
            // Inherited ASCII controls need separate assessment; they are not ordinary CFWS.
            if ((character < ' ' && character != '\t') || character == '\u007F') {
                isOutsideSubset = true
            }
            index++
            return true
        }
    }
}

private object MimeCharacterClasses {
    fun isLinearWhitespace(character: Char): Boolean = character == ' ' || character == '\t'

    fun isTokenCharacter(character: Char): Boolean =
        character in '!'..'~' && character !in MIME_TSPECIALS
}
