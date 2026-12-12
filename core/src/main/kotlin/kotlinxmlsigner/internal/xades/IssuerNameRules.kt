package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.internal.xml.xmlCodePointAt
import kotlinxmlsigner.internal.xml.xmlCodePointWidth

private const val X520_NAME_LIMIT = 64
private const val COUNTRY_LENGTH = 2

/** A relative distinguished name retains repeated values for each attribute type. */
internal class IssuerRdn(attributes: List<Pair<String, String>>) {
    private val values =
        attributes.groupBy(keySelector = { it.first }, valueTransform = { it.second })

    fun matches(other: IssuerRdn): Boolean {
        if (values.keys != other.values.keys) return false
        return values.all { (oid, group) -> group.sorted() == other.values.getValue(oid).sorted() }
    }
}

/** Bounded issuer comparison for decoded, syntax-checked attribute values. */
internal object IssuerNameRules {
    private val domainLabel = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
    private val spaces = Regex(" +")

    fun matches(left: List<IssuerRdn>, right: List<IssuerRdn>): Boolean {
        if (left.size != right.size) return false
        return left.indices.all { index -> left[index].matches(right[index]) }
    }

    fun country(text: String): String {
        if (text.length != COUNTRY_LENGTH || text.any { it !in 'A'..'Z' && it !in 'a'..'z' }) {
            invalid()
        }
        return text.lowercase()
    }

    fun domainComponent(text: String): String {
        if (!domainLabel.matches(text)) invalid()
        if (text.startsWith("xn--", ignoreCase = true)) unsupported()
        return text.lowercase()
    }

    fun directoryString(text: String, normalizeNfc: (String) -> String): String {
        requireNameLength(text)
        // Combining sequences must normalize to the admitted repertoire.
        if (text.any { !admittedLetterOrAscii(it) && it !in '\u0300'..'\u036f' }) unsupported()
        val normalized = normalizeNfc(text)
        if (!normalized.all(::admittedLetterOrAscii)) unsupported()
        return spaces.replace(input = normalized.trim(' '), replacement = " ").lowercase()
    }

    private fun requireNameLength(text: String) {
        if (text.isEmpty()) invalid()
        var offset = 0
        var count = 0
        while (offset < text.length) {
            if (count == X520_NAME_LIMIT) invalid()
            offset += xmlCodePointWidth(text.xmlCodePointAt(offset))
            count++
        }
    }

    // Exclude sharp S, whose full fold expands, from this single-code-point case-fold subset.
    private fun admittedLetterOrAscii(value: Char): Boolean =
        value in ' '..'~' ||
            value in '\u00c0'..'\u00d6' ||
            value in '\u00d8'..'\u00de' ||
            value in '\u00e0'..'\u00f6' ||
            value in '\u00f8'..'\u00ff'

    private fun invalid(): Nothing = semanticReject("ISSUER_SERIAL_V2_INVALID")

    private fun unsupported(): Nothing = semanticUnsupported("ISSUER_SERIAL_V2_NAME_SYNTAX")
}
