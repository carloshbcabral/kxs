package kotlinxmlsigner.internal.crypto

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.Asn1
import kotlinxmlsigner.internal.signature.EcdsaSignatureCurve
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

/** Only named prime curves and fixed-width uncompressed public points enter the backend. */
internal class EcPublicShape
private constructor(
    override val curve: EcdsaSignatureCurve,
    private val point: ByteArray,
) : PublicKeyShape {
    override val width: Int = curve.rawBytes

    override fun matchPrivate(fields: List<Asn1Element>) {
        requireKey(fields.first().derEncoded.contentEquals(EC_PRIVATE_VERSION))
        val scalar = KeyDer.decode { fields[1].asOctetString().content.copyOf() }
        try {
            requireKey(scalar.size == curve.componentBytes && curve.isInRange(scalar))
        } finally {
            scalar.fill(0)
        }
        checkOptionalFields(fields.drop(REQUIRED_FIELDS))
    }

    private fun checkOptionalFields(optional: List<Asn1Element>) {
        var index = 0
        if (optional.firstOrNull()?.tag == PARAMETERS) {
            val parameter = explicitValue(optional.first())
            requireSameKey(namedCurve(parameter) == curve)
            index++
        }
        if (optional.getOrNull(index)?.tag == PUBLIC_KEY) {
            val encoded = KeyDer.bits(explicitValue(optional[index]))
            requireSameKey(encoded.contentEquals(point))
            index++
        }
        requireKey(index == optional.size)
    }

    private fun explicitValue(field: Asn1Element): Asn1Element = KeyDer.decode {
        val elements = field.asStructure().children
        requireKey(elements.size == 1)
        elements.first()
    }

    companion object {
        private const val REQUIRED_FIELDS = 2
        private const val UNCOMPRESSED_POINT = 4
        private val EC_PRIVATE_VERSION = Asn1.Int(1).derEncoded
        private val PARAMETERS =
            Asn1Element.Tag(0uL, constructed = true, tagClass = TagClass.CONTEXT_SPECIFIC)
        private val PUBLIC_KEY =
            Asn1Element.Tag(1uL, constructed = true, tagClass = TagClass.CONTEXT_SPECIFIC)

        private val names =
            mapOf(
                EcdsaSignatureCurve.P256 to oid("1.2.840.10045.3.1.7"),
                EcdsaSignatureCurve.P384 to oid("1.3.132.0.34"),
                EcdsaSignatureCurve.P521 to oid("1.3.132.0.35"),
            )

        // SEC 2 prime-field bounds. The provider performs the elliptic curve operations.
        private val primes =
            mapOf(
                EcdsaSignatureCurve.P256 to
                    "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"
                        .hexToByteArray(),
                EcdsaSignatureCurve.P384 to
                    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF"
                        .hexToByteArray(),
                EcdsaSignatureCurve.P521 to
                    ("01" + "FF".repeat(EcdsaSignatureCurve.P521.componentBytes - 1))
                        .hexToByteArray(),
            )

        private fun oid(value: String): ByteArray = ObjectIdentifier(value).encodeToTlv().derEncoded

        fun namedCurve(element: Asn1Element): EcdsaSignatureCurve {
            val encoded = element.derEncoded
            return names.entries.firstOrNull { encoded.contentEquals(it.value) }?.key
                ?: rejectSignature(SignatureRejection.KEY_UNUSABLE)
        }

        fun read(curve: EcdsaSignatureCurve, point: ByteArray): EcPublicShape {
            requireKey(point.size == curve.rawBytes + 1)
            requireKey(point.first().toInt() == UNCOMPRESSED_POINT)
            val split = curve.componentBytes + 1
            val prime = primes.getValue(curve)
            requireKey(point.copyOfRange(fromIndex = 1, toIndex = split).isBelow(prime))
            requireKey(point.copyOfRange(fromIndex = split, toIndex = point.size).isBelow(prime))
            requireKey(point.indexOfLast { it != 0.toByte() } > 0)
            return EcPublicShape(curve, point)
        }
    }
}
