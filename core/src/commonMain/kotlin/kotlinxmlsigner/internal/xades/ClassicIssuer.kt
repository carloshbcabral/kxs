package kotlinxmlsigner.internal.xades

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.ObjectIdentifier

private const val NAME_LIMIT = 1_024
private const val SERIAL_LIMIT = 128
private const val COUNTRY_CODE = "2.5.4.6"
private val attributeTypes =
    mapOf(
        "CN" to "2.5.4.3",
        "O" to "2.5.4.10",
        "OU" to "2.5.4.11",
        "L" to "2.5.4.7",
        "ST" to "2.5.4.8",
        "C" to COUNTRY_CODE,
    )
private val spaces = Regex(" +")

/** Unescaped printable ASCII case-ignore attributes, with textual RDN order reversed for DER. */
internal class ClassicIssuer private constructor(private val names: List<IssuerRdn>) {
    fun matches(issuer: Asn1Element): Boolean {
        val expected =
            issuer.asSequence().children.map { rdn ->
                IssuerRdn(rdn.asSet().children.map(::encodedAttribute))
            }
        return IssuerNameRules.matches(left = names, right = expected)
    }

    private fun encodedAttribute(element: Asn1Element): Pair<String, String> {
        val fields = element.asSequence().children
        val oid =
            ObjectIdentifier.decodeFromTlv(fields.first().asPrimitive(), Asn1Element.Tag.OID)
                .toString()
        if (oid !in attributeTypes.values) unsupportedIssuer()
        val value = fields.last().asPrimitive()
        if (
            value.tag != Asn1Element.Tag.STRING_PRINTABLE &&
                value.tag != Asn1Element.Tag.STRING_UTF8
        ) {
            unsupportedIssuer()
        }
        val text = Asn1String.decodeFromTlv(value, value.tag)
        if (text.isValid != true) invalidIssuer()
        return oid to folded(text.value)
    }

    companion object {
        fun parse(name: String): ClassicIssuer {
            if (name.isBlank() || name.length > NAME_LIMIT) invalidIssuer()
            if (name.any { it !in ' '..'~' || it in "\\\";<>" }) unsupportedIssuer()
            val names =
                name.split(',').map { rdn ->
                    IssuerRdn(rdn.split('+').map(::textAttribute))
                }
            return ClassicIssuer(names.asReversed())
        }

        private fun textAttribute(value: String): Pair<String, String> {
            val separator = value.indexOf('=')
            if (separator <= 0) invalidIssuer()
            val type = value.take(separator).trim(' ').uppercase()
            val oid = attributeTypes[type] ?: unsupportedIssuer()
            val text = value.substring(separator + 1).trim(' ')
            if (text.startsWith('#') || '=' in text) unsupportedIssuer()
            return oid to folded(text)
        }

        private fun folded(text: String): String {
            if (text.isBlank() || text.any { it !in ' '..'~' }) unsupportedIssuer()
            return spaces.replace(input = text.trim(' '), replacement = " ").lowercase()
        }
    }
}

internal fun matchesSerial(input: String, serial: Asn1Integer): Boolean {
    if (input.length > SERIAL_LIMIT) invalidSerial()
    val text = input.trim()
    val isNegative = text.startsWith('-')
    val magnitude = if (isNegative || text.startsWith('+')) text.drop(1) else text
    if (magnitude.isEmpty() || magnitude.any { it !in '0'..'9' }) invalidSerial()
    return !isNegative && magnitude.trimStart('0') == serial.toDecimalString()
}

private fun invalidSerial(): Nothing = semanticReject("ISSUER_SERIAL_INVALID")

private fun invalidIssuer(): Nothing = semanticReject("ISSUER_NAME_INVALID")

private fun unsupportedIssuer(): Nothing = semanticUnsupported("ISSUER_NAME_SYNTAX")
