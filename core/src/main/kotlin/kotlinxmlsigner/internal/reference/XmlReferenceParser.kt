package kotlinxmlsigner.internal.reference

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xml.XmlNames

internal data class XmlParsedReference(val form: XmlReferenceForm, val targetId: String? = null)

/** Complete allowlist parsing after exactly one escaping reversal; no XPath evaluation. */
internal object XmlReferenceParser {
    private const val XPOINTER_START: String = "xpointer("

    fun parse(fragment: String, work: XmlSelectionWork): XmlParsedReference {
        if (fragment.isEmpty()) rejectReference(XmlReferenceRejection.MALFORMED_REFERENCE)
        if ('(' !in fragment && ')' !in fragment) {
            requireName(fragment, work)
            return XmlParsedReference(XmlReferenceForm.SHORTHAND, fragment)
        }
        val parts = XmlReferenceSyntax.pointerParts(fragment, work)
        if (parts != 1 || !fragment.startsWith(XPOINTER_START)) {
            rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
        }
        if ('^' in fragment) rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
        val cursor = Cursor(fragment, XPOINTER_START.length, work)
        cursor.whitespace()
        val result =
            if (cursor.take('/')) {
                XmlParsedReference(XmlReferenceForm.XPOINTER_ROOT)
            } else {
                parseId(cursor, work)
            }
        cursor.whitespace()
        if (
            cursor.source.getOrNull(cursor.position) != null &&
                cursor.source[cursor.position] != ')'
        ) {
            rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
        }
        cursor.require(')')
        cursor.finish()
        return result
    }

    private fun parseId(cursor: Cursor, work: XmlSelectionWork): XmlParsedReference {
        if (!cursor.takeToken("id")) rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
        cursor.whitespace()
        if (!cursor.take('(')) rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
        cursor.whitespace()
        val value = cursor.quoted()
        if (value.any(XmlReferenceUri::isWhitespace)) {
            rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
        }
        requireName(value, work)
        cursor.whitespace()
        if (cursor.take(',')) rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
        cursor.require(')')
        return XmlParsedReference(XmlReferenceForm.XPOINTER_ID, value)
    }

    private fun requireName(value: String, work: XmlSelectionWork) {
        try {
            XmlNames.requireNcName(value, work.checkpoint)
        } catch (failure: XmlProcessingException) {
            if (failure.reason != XmlRejection.MALFORMED_XML) throw failure
            rejectReference(XmlReferenceRejection.MALFORMED_REFERENCE)
        }
    }

    private class Cursor(val source: String, var position: Int, val work: XmlSelectionWork) {
        fun take(character: Char): Boolean {
            work.selectionVisit()
            if (source.getOrNull(position) != character) return false
            position++
            return true
        }

        fun takeToken(token: String): Boolean {
            work.selectionVisit()
            if (!source.startsWith(token, position)) return false
            position += token.length
            return true
        }

        fun require(character: Char) {
            if (!take(character)) rejectReference(XmlReferenceRejection.MALFORMED_REFERENCE)
        }

        fun whitespace() {
            while (source.getOrNull(position)?.let(XmlReferenceUri::isWhitespace) == true) {
                work.selectionVisit()
                position++
            }
        }

        fun quoted(): String {
            val quote = source.getOrNull(position)
            if (quote != '\'' && quote != '"') {
                rejectReference(XmlReferenceRejection.MALFORMED_REFERENCE)
            }
            position++
            val start = position
            while (source.getOrNull(position) != quote) {
                work.selectionVisit()
                if (position >= source.length) {
                    rejectReference(XmlReferenceRejection.MALFORMED_REFERENCE)
                }
                position++
            }
            val result = source.substring(startIndex = start, endIndex = position)
            position++
            return result
        }

        fun finish() {
            whitespace()
            if (position != source.length) {
                if (source.indexOf('(', position) >= 0) {
                    rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
                }
                rejectReference(XmlReferenceRejection.MALFORMED_REFERENCE)
            }
        }
    }
}
