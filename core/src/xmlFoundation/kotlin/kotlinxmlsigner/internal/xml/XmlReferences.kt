package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

/** Validates only predefined and numeric references, without producing replacement text. */
internal class XmlReferences(private val cursor: XmlLexicalCursor) {
    fun quotedValue(allowReferences: Boolean): String {
        val quote = cursor.source.getOrNull(cursor.index) ?: cursor.malformed()
        if (quote != '\'' && quote != '"') cursor.malformed()
        cursor.index++
        val start = cursor.index
        while (!cursor.peek(quote)) {
            when {
                cursor.peek('<') -> {
                    cursor.malformed()
                }
                cursor.peek('&') -> {
                    if (allowReferences) read() else cursor.malformed()
                }
                else -> {
                    cursor.advance()
                }
            }
        }
        val value = cursor.source.substring(startIndex = start, endIndex = cursor.index)
        cursor.index++
        return value
    }

    fun read() {
        cursor.requireCharacter('&')
        if (cursor.take('#')) {
            numericReference()
        } else {
            val entity = cursor.name(isQualified = false)
            cursor.requireCharacter(';')
            if (entity !in predefined) throw XmlProcessingException(XmlRejection.UNRESOLVED_ENTITY)
        }
    }

    private fun numericReference() {
        val radix = if (cursor.take('x')) HEXADECIMAL else DECIMAL
        var value = 0
        var hasDigit = false
        while (!cursor.peek(';')) {
            val character = cursor.source.getOrNull(cursor.index) ?: cursor.malformed()
            val digit = character.digitToIntOrNull(radix) ?: cursor.malformed()
            if (!isAsciiDigit(character)) cursor.malformed()
            if (value > (MAX_SCALAR - digit) / radix) {
                throw XmlProcessingException(XmlRejection.INVALID_CHARACTER)
            }
            value = value * radix + digit
            hasDigit = true
            cursor.advance()
        }
        if (!hasDigit) cursor.malformed()
        cursor.requireCharacter(';')
        if (!XmlInputPreflight.isXmlCharacter(value)) {
            throw XmlProcessingException(XmlRejection.INVALID_CHARACTER)
        }
    }

    private fun isAsciiDigit(character: Char): Boolean =
        character in '0'..'9' || character in 'a'..'f' || character in 'A'..'F'

    private companion object {
        const val MAX_SCALAR: Int = 0x10FFFF
        const val DECIMAL: Int = 10
        const val HEXADECIMAL: Int = 16
        val predefined: Set<String> = setOf("amp", "lt", "gt", "apos", "quot")
    }
}
