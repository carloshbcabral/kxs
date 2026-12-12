package kotlinxmlsigner.internal.xades

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.ObjectIdentifier

private const val COUNTRY = "2.5.4.6"
private const val ORGANIZATION = "2.5.4.10"
private const val COMMON_NAME = "2.5.4.3"
private const val DOMAIN_COMPONENT = "0.9.2342.19200300.100.1.25"

/**
 * RFC 5280 §§7.1/7.3 and Appendix A.1. RDN order is significant, AVA order within an RDN is not.
 */
internal class ProfileIssuerName(private val normalizeNfc: (String) -> String) {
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
        return IssuerNameRules.matches(left, right)
    }

    private fun read(name: Asn1Element, checkpoint: () -> Unit): List<IssuerRdn> {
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
            IssuerRdn(attributes)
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
                COUNTRY ->
                    IssuerNameRules.country(readString(value, Asn1Element.Tag.STRING_PRINTABLE))
                DOMAIN_COMPONENT ->
                    IssuerNameRules.domainComponent(readString(value, Asn1Element.Tag.STRING_IA5))
                COMMON_NAME,
                ORGANIZATION -> directoryString(value)
                else -> unsupported()
            }
        return oid to text
    }

    private fun directoryString(value: Asn1Element): String {
        if (value.tag in legacyDirectoryStrings) unsupported()
        if (value.tag !in primaryDirectoryStrings) invalid()
        return IssuerNameRules.directoryString(readString(value, value.tag), normalizeNfc)
    }

    private fun readString(element: Asn1Element, tag: Asn1Element.Tag): String {
        if (element.tag != tag) invalid()
        val string = Asn1String.decodeFromTlv(element.asPrimitive(), tag)
        return when (string.isValid) {
            true -> string.value
            false -> invalid()
            null -> unsupported()
        }
    }

    private fun invalid(): Nothing = semanticReject("ISSUER_SERIAL_V2_INVALID")

    private fun unsupported(): Nothing = semanticUnsupported("ISSUER_SERIAL_V2_NAME_SYNTAX")
}
