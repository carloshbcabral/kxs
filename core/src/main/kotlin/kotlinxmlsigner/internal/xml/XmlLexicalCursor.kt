package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

/** Bounded cursor for lexical guards; never interprets or expands an entity. */
internal class XmlLexicalCursor(val source: String, val checkpoint: () -> Unit) {
    var index: Int = 0

    val isAtEnd: Boolean
        get() = index >= source.length

    val isAtWhitespace: Boolean
        get() = source.getOrNull(index)?.let { character -> character in " \t\n" } == true

    fun startsWith(token: String): Boolean = source.startsWith(token, index)

    fun peek(character: Char): Boolean = source.getOrNull(index) == character

    fun take(character: Char): Boolean =
        if (peek(character)) {
            index++
            true
        } else {
            false
        }

    fun requireCharacter(character: Char) {
        if (!take(character)) malformed()
    }

    fun advance() {
        if (isAtEnd) malformed()
        index++
        if (index % CHECKPOINT_INTERVAL == 0) checkpoint()
    }

    fun skipWhitespace() {
        while (isAtWhitespace) {
            advance()
        }
    }

    fun name(isQualified: Boolean): String {
        val start = index
        val first = codePoint()
        if (!XmlNames.isStart(first)) malformed()
        index += Character.charCount(first)
        while (!isAtEnd) {
            val scalar = codePoint()
            if (!XmlNames.isContinuation(scalar) && scalar != ':'.code) break
            index += Character.charCount(scalar)
            checkpoint()
        }
        val result = source.substring(startIndex = start, endIndex = index)
        if (isQualified) {
            XmlNames.requireQualifiedName(result, checkpoint)
        } else {
            XmlNames.requireNcName(result, checkpoint)
        }
        return result
    }

    fun malformed(): Nothing = throw XmlProcessingException(XmlRejection.MALFORMED_XML)

    private fun codePoint(): Int {
        if (isAtEnd) malformed()
        return source.codePointAt(index)
    }

    private companion object {
        const val CHECKPOINT_INTERVAL: Int = 256
    }
}
