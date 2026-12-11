package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

/** Lexical security guards supplement xmlutil; the generic reader builds all logical nodes. */
internal class XmlLexicalGuard(xml: String, limits: XmlLimits, checkpoint: () -> Unit) {
    private val cursor: XmlLexicalCursor = XmlLexicalCursor(xml, checkpoint)
    private val references: XmlReferences = XmlReferences(cursor)
    private val tags: XmlTagGuard = XmlTagGuard(cursor, references, limits)

    fun validate() {
        while (!cursor.isAtEnd) {
            cursor.checkpoint()
            when {
                cursor.startsWith("<!--") -> comment()
                cursor.startsWith("<![CDATA[") -> cdata()
                cursor.startsWith("<!DOCTYPE") ->
                    throw XmlProcessingException(XmlRejection.DTD_FORBIDDEN)
                cursor.startsWith("<?") -> instruction()
                cursor.peek('<') -> tags.read()
                else -> text()
            }
        }
        if (!tags.hasRoot || tags.depth != 0) cursor.malformed()
    }

    private fun comment() {
        cursor.index += "<!--".length
        while (!cursor.startsWith("--")) {
            cursor.advance()
        }
        if (!cursor.startsWith("-->")) cursor.malformed()
        cursor.index += "-->".length
    }

    private fun cdata() {
        if (tags.depth == 0) cursor.malformed()
        cursor.index += "<![CDATA[".length
        while (!cursor.startsWith("]]>")) {
            cursor.advance()
        }
        cursor.index += "]]>".length
    }

    private fun instruction() {
        val start = cursor.index
        cursor.index += "<?".length
        val target = cursor.name(isQualified = false)
        if (target.equals("xml", ignoreCase = true)) {
            if (target != "xml" || start != 0) cursor.malformed()
            XmlDeclarations.read(cursor, references)
        } else {
            if (!cursor.startsWith("?>") && !cursor.isAtWhitespace) cursor.malformed()
            while (!cursor.startsWith("?>")) {
                cursor.advance()
            }
            cursor.index += "?>".length
        }
    }

    private fun text() {
        while (!cursor.isAtEnd && !cursor.peek('<')) {
            if (tags.depth == 0 && !cursor.isAtWhitespace) cursor.malformed()
            when {
                cursor.startsWith("]]>") -> cursor.malformed()
                cursor.peek('&') -> references.read()
                else -> cursor.advance()
            }
        }
    }
}
