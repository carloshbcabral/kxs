package kotlinxmlsigner.internal.crypto

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.Asn1
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.signature.EcdsaSignatureCurve
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

/**
 * Structural PKCS#1 checks only. Provider consistency and signature readback are still required.
 */
internal class RsaPublicShape
private constructor(
    private val modulus: ByteArray,
    private val exponent: ByteArray,
) : PublicKeyShape {
    override val curve: EcdsaSignatureCurve? = null
    override val width: Int = modulus.size

    override fun matchPrivate(fields: List<Asn1Element>) {
        requireKey(fields.first().derEncoded.contentEquals(TWO_PRIME_VERSION))
        requireSameKey(KeyDer.positive(fields[1]).contentEquals(modulus))
        requireSameKey(KeyDer.positive(fields[2]).contentEquals(exponent))
        val components = mutableListOf<ByteArray>()
        try {
            for (field in fields.drop(PUBLIC_FIELDS)) {
                components.add(KeyDer.positive(field).copyOf())
            }
            checkPrivateComponents(components)
        } finally {
            for (component in components) component.fill(0)
        }
    }

    private fun checkPrivateComponents(values: List<ByteArray>) {
        val (d, p, q) = values
        val (dp, dq, inverse) = values.takeLast(CRT_FIELDS)
        for (value in listOf(d, p, q)) {
            requireKey(value.isOdd() && !value.contentEquals(ONE) && value.isBelow(modulus))
        }
        requireKey(!p.contentEquals(q))
        // d reduced modulo either even p-1 or q-1 remains odd.
        requireKey(dp.isOdd() && dq.isOdd())
        requireKey(dp.isBelow(p) && dq.isBelow(q) && inverse.isBelow(p))
    }

    companion object {
        private const val PUBLIC_FIELDS = 3
        private const val CRT_FIELDS = 3
        private const val MAX_EXPONENT_BYTES = 4
        private val TWO_PRIME_VERSION = Asn1.Int(0).derEncoded
        private val ONE = byteArrayOf(1)

        fun read(fields: List<Asn1Element>, policy: XmlSignatureRsaPolicy): RsaPublicShape {
            val n = KeyDer.positive(fields.first())
            val e = KeyDer.positive(fields.last())
            val bits = n.size * Byte.SIZE_BITS - n.first().countLeadingZeroBits()
            if (bits !in policy.minimumBits..policy.maximumBits) {
                rejectSignature(SignatureRejection.KEY_SIZE)
            }
            requireKey(n.isOdd())
            requireKey(e.size <= MAX_EXPONENT_BYTES && e.isOdd() && !e.contentEquals(ONE))
            return RsaPublicShape(modulus = n, exponent = e)
        }

        private fun ByteArray.isOdd(): Boolean = last().toInt() and 1 == 1
    }
}
