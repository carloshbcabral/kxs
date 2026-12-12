package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1String

/** Match the supported X.520 case-ignore attributes without parsing an RFC 2253 string. */
internal class CertificateName
private constructor(
    private val rdns: List<Set<Attribute>>,
) {
    private data class Attribute(val oid: String, val value: String, val isFolded: Boolean)

    override fun equals(other: Any?): Boolean = other is CertificateName && rdns == other.rdns

    override fun hashCode(): Int = rdns.hashCode()

    fun within(base: CertificateName): Boolean {
        // Unhandled matching rules must not let an excluded subtree slip through.
        requireSupported(isComparable() && base.isComparable())
        return rdns.size >= base.rdns.size && rdns.take(base.rdns.size) == base.rdns
    }

    fun isComparable(): Boolean = rdns.all { set ->
        set.all { it.isFolded }
    }

    companion object {
        private const val COUNTRY = "2.5.4.6"
        private const val SERIAL_NUMBER = "2.5.4.5"
        private val caseIgnore =
            setOf(
                "2.5.4.3",
                "2.5.4.4",
                SERIAL_NUMBER,
                COUNTRY,
                "2.5.4.7",
                "2.5.4.8",
                "2.5.4.9",
                "2.5.4.10",
                "2.5.4.11",
                "2.5.4.12",
                "2.5.4.42",
            )
        private val stringTypes =
            setOf(
                Asn1Element.Tag.STRING_UTF8,
                Asn1Element.Tag.STRING_PRINTABLE,
                Asn1Element.Tag.STRING_IA5,
                Asn1Element.Tag.STRING_BMP,
            )

        fun read(name: Asn1Element): CertificateName {
            val values = name.asSequence().children
            requireSupported(values.isNotEmpty())
            return CertificateName(
                values.map { rdn ->
                    val attributes = rdn.asSet()
                    requireCertificate(
                        attributes.isActuallySorted && attributes.children.isNotEmpty(),
                    )
                    val set = attributes.children.map(::attribute).toSet()
                    requireCertificate(set.size == attributes.children.size)
                    set
                },
            )
        }

        private fun attribute(element: Asn1Element): Attribute {
            val fields = element.asSequence().children
            requireCertificate(fields.size == 2)
            val oid = certificateOid(fields.first())
            val value = fields.last()
            requireSupported(value.tag in stringTypes)
            if (oid in caseIgnore) {
                requireSupported(value.tag != Asn1Element.Tag.STRING_IA5)
                if (oid == COUNTRY || oid == SERIAL_NUMBER) {
                    requireCertificate(value.tag == Asn1Element.Tag.STRING_PRINTABLE)
                }
            }
            val decoded = Asn1String.decodeFromTlv(value.asPrimitive(), value.tag)
            requireCertificate(decoded.isValid == true && decoded.value.isNotEmpty())
            if (oid == COUNTRY) requireCertificate(decoded.value.length == 2)
            if (oid !in caseIgnore || !decoded.value.all(::printableAscii)) {
                // Equality for other names requires identical DER attribute values.
                return Attribute(oid, value.derEncoded.toHexString(), isFolded = false)
            }
            val words = decoded.value.split(' ').filter { it.isNotEmpty() }
            val folded = words.joinToString(" ").lowercase()
            requireCertificate(folded.isNotEmpty())
            return Attribute(oid, folded, isFolded = true)
        }

        private fun printableAscii(char: Char): Boolean = char in ' '..'~'
    }
}
