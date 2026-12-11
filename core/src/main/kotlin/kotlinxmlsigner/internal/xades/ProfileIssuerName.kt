package kotlinxmlsigner.internal.xades

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.ObjectIdentifier
import java.text.Normalizer
import java.util.Locale

/**
 * RFC 5280 §§7.1/7.3 and Appendix A.1. RDN order is significant, AVA order within an RDN is not.
 */
internal object ProfileIssuerName {
    private const val COUNTRY = "2.5.4.6"
    private const val ORGANIZATION = "2.5.4.10"
    private const val COMMON_NAME = "2.5.4.3"
    private const val DOMAIN_COMPONENT = "0.9.2342.19200300.100.1.25"
    private const val X520_NAME_LIMIT = 64
    private const val COUNTRY_LENGTH = 2
    private val domainLabel = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
    private val spaces = Regex(" +")
    private val primaryDirectoryStrings =
        setOf(Asn1Element.Tag.STRING_PRINTABLE, Asn1Element.Tag.STRING_UTF8)
    private val legacyDirectoryStrings =
        setOf(
            Asn1Element.Tag.STRING_BMP,
            Asn1Element.Tag.STRING_T61,
            Asn1Element.Tag.STRING_UNIVERSAL,
        )

    fun matches(supplied: Asn1Element, expected: Asn1Element, checkpoint: () -> Unit): Boolean {
        val left = read(supplied, checkpoint)
        val right = read(expected, checkpoint)
        if (left.size != right.size) return false
        return left.indices.all { index -> sameRdn(left = left[index], right = right[index]) }
    }

    private fun read(name: Asn1Element, checkpoint: () -> Unit): List<Map<String, List<String>>> {
        val rdns = name.asSequence().children
        if (rdns.isEmpty()) invalid()
        return rdns.map { rdn ->
            checkpoint()
            if (rdn.tag != Asn1Element.Tag.SET) invalid()
            val set = rdn.asStructure()
            if (set.children.isEmpty()) invalid()
            val attributes =
                set.children.map { attribute ->
                    checkpoint()
                    readAttribute(attribute)
                }
            // The native sorting predicate may encode children. All admitted AVAs are leaves here.
            if (!set.isActuallySorted) invalid()
            attributes.groupBy(keySelector = { it.first }, valueTransform = { it.second })
        }
    }

    private fun readAttribute(attribute: Asn1Element): Pair<String, String> {
        val pair = attribute.asSequence().children
        if (pair.size != 2) invalid()
        val oid =
            ObjectIdentifier.decodeFromTlv(pair.first().asPrimitive(), Asn1Element.Tag.OID)
                .toString()
        val value = pair.last()
        val text =
            when (oid) {
                COUNTRY -> {
                    val country = readString(value, Asn1Element.Tag.STRING_PRINTABLE)
                    if (
                        country.length != COUNTRY_LENGTH ||
                            country.any { it !in 'A'..'Z' && it !in 'a'..'z' }
                    ) {
                        invalid()
                    }
                    country.lowercase(Locale.ROOT)
                }
                DOMAIN_COMPONENT -> {
                    val label = readString(value, Asn1Element.Tag.STRING_IA5)
                    if (!domainLabel.matches(label)) invalid()
                    if (label.startsWith("xn--", ignoreCase = true)) unsupported()
                    label.lowercase(Locale.ROOT)
                }
                COMMON_NAME,
                ORGANIZATION -> {
                    directoryString(value)
                }
                else -> {
                    unsupported()
                }
            }
        return oid to text
    }

    private fun directoryString(value: Asn1Element): String {
        if (value.tag in legacyDirectoryStrings) unsupported()
        if (value.tag !in primaryDirectoryStrings) invalid()
        val text = readString(value, value.tag)
        if (text.codePoints().count() !in 1L..X520_NAME_LIMIT.toLong()) invalid()
        // This bounded repertoire has no bidi or compatibility characters. Combining forms
        // must normalize to an admitted letter. Other LDAP string-preparation cases stay open.
        if (text.any { !admittedLetterOrAscii(it) && it !in '\u0300'..'\u036f' }) unsupported()
        val normalized = Normalizer.normalize(text, Normalizer.Form.NFC)
        if (!normalized.all(::admittedLetterOrAscii)) unsupported()
        return spaces
            .replace(input = normalized.trim(' '), replacement = " ")
            .lowercase(Locale.ROOT)
    }

    // Exclude sharp S, whose full fold expands, from this single-code-point case-fold subset.
    private fun admittedLetterOrAscii(value: Char): Boolean =
        value in ' '..'~' ||
            value in '\u00c0'..'\u00d6' ||
            value in '\u00d8'..'\u00de' ||
            value in '\u00e0'..'\u00f6' ||
            value in '\u00f8'..'\u00ff'

    private fun readString(element: Asn1Element, tag: Asn1Element.Tag): String {
        if (element.tag != tag) invalid()
        val string = Asn1String.decodeFromTlv(element.asPrimitive(), tag)
        return when (string.isValid) {
            true -> string.value
            false -> invalid()
            null -> unsupported()
        }
    }

    private fun sameRdn(
        left: Map<String, List<String>>,
        right: Map<String, List<String>>,
    ): Boolean {
        if (left.keys != right.keys) return false
        return left.all { (oid, values) ->
            values.sorted() == right.getValue(oid).sorted()
        }
    }

    private fun invalid(): Nothing = semanticReject("ISSUER_SERIAL_V2_INVALID")

    private fun unsupported(): Nothing = semanticUnsupported("ISSUER_SERIAL_V2_NAME_SYNTAX")
}
