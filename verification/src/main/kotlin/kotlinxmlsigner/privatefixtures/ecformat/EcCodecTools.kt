package kotlinxmlsigner.privatefixtures.ecformat

import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import kotlinxmlsigner.internal.signature.EcdsaFormatException
import kotlinxmlsigner.internal.signature.EcdsaFormatRejection
import kotlinxmlsigner.internal.signature.EcdsaSignatureCurve
import kotlinxmlsigner.internal.signature.EcdsaSignatureFormat

internal data class EcPair(val raw: ByteArray, val der: ByteArray)

internal object EcCodecTools {
    fun pair(raw: ByteArray, curve: EcdsaSignatureCurve): EcPair {
        check(raw.size == curve.rawBytes)
        val first = raw.copyOfRange(fromIndex = 0, toIndex = curve.componentBytes)
        val second = raw.copyOfRange(fromIndex = curve.componentBytes, toIndex = raw.size)
        return EcPair(raw = raw, der = nativeDer(first = first, second = second))
    }

    fun one(curve: EcdsaSignatureCurve): EcPair {
        val raw = ByteArray(curve.rawBytes)
        raw[curve.componentBytes - 1] = 1
        raw[raw.lastIndex] = 1
        return pair(raw = raw, curve = curve)
    }

    fun nativeDer(first: ByteArray, second: ByteArray): ByteArray =
        Asn1Sequence(
                listOf(
                    Asn1.Int(Asn1Integer.fromUnsignedByteArray(first)),
                    Asn1.Int(Asn1Integer.fromUnsignedByteArray(second)),
                ),
            )
            .derEncoded

    fun rejection(expected: EcdsaFormatRejection, operation: () -> ByteArray): Unit {
        try {
            operation()
        } catch (failure: EcdsaFormatException) {
            check(failure.reason == expected && failure.cause == null)
            check(failure.message == "ECDSA signature format rejected: ${expected.name}.")
            return
        }
        error("A rejected conversion published bytes.")
    }

    fun convert(
        input: ByteArray,
        curve: EcdsaSignatureCurve,
        isToXml: Boolean,
        checkpoint: () -> Unit = {},
    ): ByteArray =
        if (isToXml) {
            EcdsaSignatureFormat.toXml(der = input, curve = curve, checkpoint = checkpoint)
        } else {
            EcdsaSignatureFormat.toDer(xml = input, curve = curve, checkpoint = checkpoint)
        }

    fun throwOwned(failure: Throwable): Nothing = throw failure

    /**
     * Cross-check the frozen NIST scalar fixtures and private enum against independent JCA EC
     * parameters.
     */
    fun checkIndependentOrders(): Unit {
        for (curve in EcdsaSignatureCurve.entries) {
            val named =
                when (curve) {
                    EcdsaSignatureCurve.P256 -> "secp256r1"
                    EcdsaSignatureCurve.P384 -> "secp384r1"
                    EcdsaSignatureCurve.P521 -> "secp521r1"
                }
            val parameters = AlgorithmParameters.getInstance("EC")
            parameters.init(ECGenParameterSpec(named))
            val order = parameters.getParameterSpec(ECParameterSpec::class.java).order
            val frozenMaximum =
                ecRecipes
                    .filter { it.operation == EcOperation.PAIR && it.curve == curve }
                    .maxOf { recipe ->
                        val raw = recipe.values.first().hexToByteArray()
                        BigInteger(
                            1,
                            raw.copyOfRange(fromIndex = 0, toIndex = curve.componentBytes),
                        )
                    }
            check(frozenMaximum == order.subtract(BigInteger.ONE))
            check(curve.componentBytes == (order.bitLength() + EC_BYTE_BITS - 1) / EC_BYTE_BITS)
            check(curve.isInRange(order.subtract(BigInteger.ONE).toByteArray()))
            check(!curve.isInRange(order.toByteArray()))
            check(!curve.isInRange(order.add(BigInteger.ONE).toByteArray()))
            check(!curve.isInRange(byteArrayOf(0)))
        }
    }
}

private const val EC_BYTE_BITS: Int = 8
