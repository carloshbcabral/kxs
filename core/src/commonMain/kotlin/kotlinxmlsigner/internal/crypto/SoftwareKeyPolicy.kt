package kotlinxmlsigner.internal.crypto

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.readNull
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.signature.EcdsaSignatureCurve
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

internal const val MAX_SPKI_BYTES = 2_048

/** Operation-local metadata. Only independently supplied public values are retained. */
internal sealed interface PublicKeyShape {
    val curve: EcdsaSignatureCurve?
    val width: Int

    fun matchPrivate(fields: List<Asn1Element>)
}

internal class SoftwareKeyPolicy(
    private val rsa: XmlSignatureRsaPolicy,
    checkpoint: () -> Unit,
) {
    private val reader = KeyDer(checkpoint)

    fun publicKey(
        spki: ByteArray,
        isEcdsa: Boolean? = null,
        inspectRsa: (Asn1Element) -> Unit = {},
    ): PublicKeyShape {
        requireKey(spki.size in 1..MAX_SPKI_BYTES)
        val fields = reader.sequence(input = spki, fieldCount = 2..2)
        val curve = algorithm(fields.first())
        if (isEcdsa != null && isEcdsa != (curve != null)) {
            rejectSignature(SignatureRejection.KEY_TYPE)
        }
        val bits = KeyDer.bits(fields.last())
        return if (curve == null) {
            RsaPublicShape.read(
                reader.sequence(input = bits, fieldCount = 2..2, inspect = inspectRsa),
                rsa,
            )
        } else {
            EcPublicShape.read(curve, bits)
        }
    }

    fun matchPrivate(pkcs8: ByteArray, key: PublicKeyShape) {
        val fields = reader.sequence(input = pkcs8, fieldCount = 3..3)
        requireKey(fields.first().derEncoded.contentEquals(PKCS8_VERSION))
        requireSameKey(algorithm(fields[1]) == key.curve)
        val content = KeyDer.decode { fields.last().asOctetString().content.copyOf() }
        try {
            val count = if (key.curve == null) RSA_PRIVATE_FIELDS else EC_PRIVATE_FIELDS
            key.matchPrivate(reader.sequence(input = content, fieldCount = count))
        } finally {
            content.fill(0)
        }
    }

    private fun algorithm(element: Asn1Element): EcdsaSignatureCurve? = KeyDer.decode {
        val parts = element.asSequence().children
        requireKey(parts.size == 2)
        val oid = parts.first().derEncoded
        when {
            oid.contentEquals(RSA_ENCRYPTION) -> {
                parts.last().asPrimitive().readNull()
                null
            }
            oid.contentEquals(EC_PUBLIC_KEY) -> {
                EcPublicShape.namedCurve(parts.last())
            }
            else -> {
                rejectSignature(SignatureRejection.KEY_TYPE)
            }
        }
    }

    private companion object {
        val PKCS8_VERSION = Asn1.Int(0).derEncoded
        val RSA_ENCRYPTION = ObjectIdentifier("1.2.840.113549.1.1.1").encodeToTlv().derEncoded
        val EC_PUBLIC_KEY = ObjectIdentifier("1.2.840.10045.2.1").encodeToTlv().derEncoded
        val RSA_PRIVATE_FIELDS = 9..9
        val EC_PRIVATE_FIELDS = 2..4
    }
}

internal fun requireSameKey(matches: Boolean) {
    if (!matches) rejectSignature(SignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
}

/** Both operands are unsigned big-endian magnitudes of fixed or minimal width. */
internal fun ByteArray.isBelow(limit: ByteArray): Boolean {
    val difference = indices.firstOrNull { it < limit.size && this[it] != limit[it] }
    return when {
        size != limit.size -> size < limit.size
        difference == null -> false
        else -> this[difference].toUByte() < limit[difference].toUByte()
    }
}
