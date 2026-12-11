package kotlinxmlsigner.internal.signature

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint

/** Public metadata only; callers guard this boundary against hostile key/provider accessors. */
internal object SignatureKeyParameters {
    fun read(
        key: PublicKey,
        method: SignatureMethod,
        policy: SignatureRsaPolicy,
    ): SignatureKeyShape = if (method.isEcdsa) ecShape(key) else rsa(key, policy)

    private fun rsa(key: PublicKey, policy: SignatureRsaPolicy): SignatureKeyShape {
        if (key !is RSAPublicKey) rejectSignature(SignatureRejection.KEY_TYPE)
        val bits = key.modulus.bitLength()
        if (bits < policy.minimumBits || bits > policy.maximumBits) {
            rejectSignature(SignatureRejection.KEY_SIZE)
        }
        val width = (bits.toLong() + BITS_PER_BYTE - 1) / BITS_PER_BYTE
        return SignatureKeyShape(width.toInt())
    }

    private fun ecShape(key: PublicKey): SignatureKeyShape {
        if (key !is ECPublicKey) rejectSignature(SignatureRejection.KEY_TYPE)
        val supplied = key.params ?: rejectSignature(SignatureRejection.KEY_UNUSABLE)
        val curve =
            when (supplied.curve.field.fieldSize) {
                P256_BITS -> EcdsaSignatureCurve.P256
                P384_BITS -> EcdsaSignatureCurve.P384
                P521_BITS -> EcdsaSignatureCurve.P521
                else -> rejectSignature(SignatureRejection.KEY_SIZE)
            }
        val parameters = AlgorithmParameters.getInstance("EC")
        parameters.init(ECGenParameterSpec(namedCurve(curve)))
        val expected = parameters.getParameterSpec(ECParameterSpec::class.java)
        if (!sameParameters(supplied, expected)) {
            rejectSignature(SignatureRejection.KEY_UNUSABLE)
        }
        checkPoint(key.w, expected)
        return SignatureKeyShape(curve.rawBytes, curve)
    }

    private fun namedCurve(curve: EcdsaSignatureCurve): String =
        when (curve) {
            EcdsaSignatureCurve.P256 -> "secp256r1"
            EcdsaSignatureCurve.P384 -> "secp384r1"
            EcdsaSignatureCurve.P521 -> "secp521r1"
        }

    private fun sameParameters(supplied: ECParameterSpec, expected: ECParameterSpec): Boolean =
        sameCurve(supplied, expected) && sameGroup(supplied, expected)

    private fun sameCurve(supplied: ECParameterSpec, expected: ECParameterSpec): Boolean {
        val field = supplied.curve.field
        val expectedField = expected.curve.field
        if (field !is ECFieldFp || expectedField !is ECFieldFp) {
            return false
        }
        return field.p == expectedField.p &&
            supplied.curve.a == expected.curve.a &&
            supplied.curve.b == expected.curve.b
    }

    private fun sameGroup(supplied: ECParameterSpec, expected: ECParameterSpec): Boolean =
        samePoint(supplied = supplied.generator, expected = expected.generator) &&
            supplied.order == expected.order &&
            supplied.cofactor == expected.cofactor

    private fun samePoint(supplied: ECPoint, expected: ECPoint): Boolean =
        supplied.affineX == expected.affineX && supplied.affineY == expected.affineY

    private fun checkPoint(point: ECPoint?, parameters: ECParameterSpec): Unit {
        if (point == null || point == ECPoint.POINT_INFINITY) {
            rejectSignature(SignatureRejection.KEY_UNUSABLE)
        }
        val field = parameters.curve.field
        if (field !is ECFieldFp) rejectSignature(SignatureRejection.KEY_UNUSABLE)
        val x = point.affineX
        val y = point.affineY
        if (!inField(x, field) || !inField(y, field)) {
            rejectSignature(SignatureRejection.KEY_UNUSABLE)
        }
    }

    private fun inField(value: BigInteger, field: ECFieldFp): Boolean =
        value.signum() >= 0 && value < field.p
}

internal data class SignatureKeyShape(val width: Int, val curve: EcdsaSignatureCurve? = null)

private const val BITS_PER_BYTE: Long = 8
private const val P256_BITS: Int = 256
private const val P384_BITS: Int = 384
private const val P521_BITS: Int = 521
