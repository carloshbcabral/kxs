package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.encoding.readNull
import java.math.BigInteger
import java.security.PublicKey
import java.security.interfaces.RSAPublicKey

internal sealed interface NativePathKey

internal data class NativeRsaPathKey(val modulus: BigInteger, val exponent: BigInteger) :
    NativePathKey

// The DER bytes are an owned native encoding, not a value-copyable array model.
// Revisit when an immutable SPKI value type replaces this internal holder.
@Suppress("detekt.UseDataClass")
internal class NativeEcPathKey(val spki: ByteArray, val curveName: String) : NativePathKey

private data class AllowedEcCurve(val name: String, val maxPointBytes: Int)

/** Native policy runs before CertificateFactory, so provider normalization cannot bypass it. */
internal object CertificatePublicKeyPolicy {
    private const val RSA: String = "1.2.840.113549.1.1.1"
    private const val EC: String = "1.2.840.10045.2.1"
    private const val RSA_MINIMUM: Int = 2048
    private const val RSA_MAXIMUM: Int = 8192
    private const val EXPONENT_BITS: Int = 32
    private const val P256_POINT_BYTES: Int = 65
    private const val P384_POINT_BYTES: Int = 97
    private const val P521_POINT_BYTES: Int = 133
    private val curves =
        mapOf(
            "1.2.840.10045.3.1.7" to AllowedEcCurve("secp256r1", P256_POINT_BYTES),
            "1.3.132.0.34" to AllowedEcCurve("secp384r1", P384_POINT_BYTES),
            "1.3.132.0.35" to AllowedEcCurve("secp521r1", P521_POINT_BYTES),
        )

    fun read(spki: Asn1Element, checkpoint: () -> Unit): NativePathKey {
        val fields = NativePathValues.sequence(spki, OfflinePathStatus.DISALLOWED_KEY)
        if (fields.size != 2) rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        val algorithm = NativePathValues.sequence(fields.first(), OfflinePathStatus.DISALLOWED_KEY)
        if (algorithm.isEmpty() || algorithm.size > 2) rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        val oid = NativePathValues.oid(algorithm.first(), OfflinePathStatus.DISALLOWED_KEY)
        val bits =
            nativePath(OfflinePathStatus.DISALLOWED_KEY) {
                fields.last().asPrimitive().asAsn1BitString()
            }
        if (bits.numPaddingBits != 0.toByte()) rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        checkpoint()
        return when (oid) {
            RSA -> {
                algorithm.getOrNull(1)?.let { parameter ->
                    nativePath(OfflinePathStatus.DISALLOWED_KEY) {
                        parameter.asPrimitive().readNull()
                    }
                }
                rsa(bits.bitCarryingBytes, checkpoint)
            }
            EC -> {
                val parameter =
                    algorithm.getOrNull(1) ?: rejectPath(OfflinePathStatus.DISALLOWED_KEY)
                val curve = NativePathValues.oid(parameter, OfflinePathStatus.DISALLOWED_KEY)
                val allowed = curves[curve] ?: rejectPath(OfflinePathStatus.DISALLOWED_KEY)
                // Only bound the encoded point here; JCA owns point decoding and validation.
                val point = bits.bitCarryingBytes
                if (point.isEmpty() || point.size > allowed.maxPointBytes) {
                    rejectPath(OfflinePathStatus.DISALLOWED_KEY)
                }
                NativeEcPathKey(spki.derEncoded, allowed.name)
            }
            else -> {
                rejectPath(OfflinePathStatus.DISALLOWED_KEY)
            }
        }
    }

    fun agreement(native: NativePathKey, key: PublicKey, checkpoint: () -> Unit) {
        checkpoint()
        when (native) {
            is NativeRsaPathKey -> {
                if (
                    key !is RSAPublicKey ||
                        key.modulus != native.modulus ||
                        key.publicExponent != native.exponent
                ) {
                    rejectPath(OfflinePathStatus.DISALLOWED_KEY)
                }
            }
            is NativeEcPathKey -> {
                PathEcKeyPolicy.agreement(native, key, checkpoint)
            }
        }
        checkpoint()
    }

    private fun rsa(bytes: ByteArray, checkpoint: () -> Unit): NativeRsaPathKey {
        if (bytes.isEmpty() || bytes.size > CERTIFICATE_BYTES) {
            rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        }
        val root =
            nativePath(OfflinePathStatus.DISALLOWED_KEY) {
                Asn1Element.parse(bytes, limit = bytes.size.toLong())
            }
        val fields = NativePathValues.sequence(root, OfflinePathStatus.DISALLOWED_KEY)
        if (fields.size != 2 || !root.derEncoded.contentEquals(bytes)) {
            rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        }
        val modulus = positive(fields.first())
        val exponent = positive(fields.last())
        if (modulus.bitLength() !in RSA_MINIMUM..RSA_MAXIMUM || !modulus.testBit(0)) {
            rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        }
        if (exponent.bitLength() !in 2..EXPONENT_BITS || !exponent.testBit(0)) {
            rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        }
        checkpoint()
        return NativeRsaPathKey(modulus, exponent)
    }

    private fun positive(element: Asn1Element): BigInteger {
        val integer = NativePathValues.integer(element, OfflinePathStatus.DISALLOWED_KEY)
        if (integer.sign != Asn1Integer.Sign.POSITIVE || integer.isZero()) {
            rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        }
        // Awesn1 has already decoded and validated the ASN.1 scalar. BigInteger performs only
        // bounded key-policy arithmetic on its native unsigned magnitude; no scalar codec lives
        // here.
        return BigInteger(1, integer.magnitude)
    }
}
