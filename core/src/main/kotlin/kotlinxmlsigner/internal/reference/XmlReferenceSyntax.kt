package kotlinxmlsigner.internal.reference

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xml.XmlNames

/** Framework syntax only; scheme data is never evaluated or decoded a second time. */
internal object XmlReferenceSyntax {
    fun pointerParts(source: String, work: XmlSelectionWork): Int {
        val cursor = Cursor(source, work)
        var count = 0
        while (cursor.hasRemaining()) {
            cursor.schemeName()
            cursor.schemeData()
            count++
            cursor.separator()
        }
        return count
    }

    private class Cursor(private val source: String, private val work: XmlSelectionWork) {
        private var position: Int = 0

        fun hasRemaining(): Boolean = position < source.length

        fun schemeName() {
            val start = position
            while (hasRemaining() && source[position] != '(') {
                work.selectionVisit()
                position++
            }
            if (!hasRemaining()) malformed()
            try {
                XmlNames.requireQualifiedName(
                    source.substring(startIndex = start, endIndex = position),
                    work.checkpoint,
                )
            } catch (failure: XmlProcessingException) {
                if (failure.reason != XmlRejection.MALFORMED_XML) throw failure
                malformed()
            }
            position++
        }

        fun schemeData() {
            var depth = 1
            while (depth > 0) {
                work.selectionVisit()
                if (!hasRemaining()) malformed()
                when (source[position++]) {
                    '(' -> depth++
                    ')' -> depth--
                    '^' -> escape()
                }
            }
        }

        fun separator() {
            val start = position
            while (hasRemaining() && XmlReferenceUri.isWhitespace(source[position])) {
                work.selectionVisit()
                position++
            }
            if (position > start && !hasRemaining()) malformed()
        }

        private fun escape() {
            work.selectionVisit()
            if (!hasRemaining() || source[position] !in "()^") malformed()
            position++
        }

        private fun malformed(): Nothing =
            rejectReference(XmlReferenceRejection.MALFORMED_REFERENCE)
    }
}
