package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

/** Rejects unsupported versions and malformed XML declaration pseudoattributes. */
internal object XmlDeclarations {
    private const val VERSION: String = "version"
    private const val ENCODING: String = "encoding"
    private const val STANDALONE: String = "standalone"
    private val supportedFields: Set<String> = setOf(VERSION, ENCODING, STANDALONE)
    private val versionSyntax: Regex = Regex("1\\.[0-9]+")
    private val encodingSyntax: Regex = Regex("[A-Za-z][A-Za-z0-9._-]*")

    fun read(cursor: XmlLexicalCursor, references: XmlReferences) {
        val fields = linkedMapOf<String, String>()
        while (!cursor.startsWith("?>")) {
            if (!cursor.isAtWhitespace) cursor.malformed()
            cursor.skipWhitespace()
            if (cursor.startsWith("?>")) break
            val field = cursor.name(isQualified = true)
            if (fields.containsKey(field)) cursor.malformed()
            cursor.skipWhitespace()
            cursor.requireCharacter('=')
            cursor.skipWhitespace()
            fields[field] = references.quotedValue(allowReferences = false)
        }
        validateFields(fields)
        cursor.index += "?>".length
    }

    private fun validateFields(fields: Map<String, String>) {
        val names = fields.keys.toList()
        if (names.firstOrNull() != VERSION || names.any { field -> field !in supportedFields }) {
            malformed()
        }
        validateOrder(names)
        val version = fields.getValue(VERSION)
        if (!version.matches(versionSyntax)) malformed()
        if (version != "1.0") throw XmlProcessingException(XmlRejection.UNSUPPORTED_XML_VERSION)
        val encoding = fields[ENCODING]
        if (encoding != null && !encoding.matches(encodingSyntax)) malformed()
        val standalone = fields[STANDALONE]
        if (standalone != null && standalone != "yes" && standalone != "no") malformed()
    }

    private fun validateOrder(names: List<String>) {
        val hasBoth = ENCODING in names && STANDALONE in names
        if (hasBoth && names.indexOf(ENCODING) > names.indexOf(STANDALONE)) {
            malformed()
        }
    }

    private fun malformed(): Nothing = throw XmlProcessingException(XmlRejection.MALFORMED_XML)
}
