package kotlinxmlsigner.internal.signature

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class EcdsaOracleTest {
    private val EcdsaSignatureCurve.namedParameters: ECGenParameterSpec
        get() =
            when (this) {
                EcdsaSignatureCurve.P256 -> ECGenParameterSpec("secp256r1")
                EcdsaSignatureCurve.P384 -> ECGenParameterSpec("secp384r1")
                EcdsaSignatureCurve.P521 -> ECGenParameterSpec("secp521r1")
            }

    @Test
    fun matchesUnsignedBigInteger() {
        val samples = Random(0)
        for (curve in EcdsaSignatureCurve.entries) {
            val order = curve.jcaOrder()
            val width = (order.bitLength() + Byte.SIZE_BITS - 1) / Byte.SIZE_BITS
            assertEquals(expected = width, actual = curve.componentBytes)
            assertEquals(expected = width * 2, actual = curve.rawBytes)
            for (size in 0..width + 2) {
                curve.checkRange(order, ByteArray(size))
                curve.checkRange(order, samples.nextBytes(size))
                curve.checkRange(order, ByteArray(size) { -1 })
            }
            val edges =
                listOf(BigInteger.ONE, order - BigInteger.ONE, order, order + BigInteger.ONE)
            for (value in edges) {
                curve.checkRange(order, value.toByteArray())
                curve.checkRange(order, value.fixedWidth(width))
                curve.checkRange(order, ByteArray(2) + value.fixedWidth(width))
            }
            // Force the first differing unsigned octet to occur at every position.
            val boundary = order.fixedWidth(width)
            for (index in boundary.indices) {
                val magnitude = boundary.copyOf()
                magnitude[index] = magnitude[index].toInt().inv().toByte()
                curve.checkRange(order, magnitude)
            }
        }
    }

    @Test
    fun checksSignAndComponentRange() {
        val signedOctet = "300702020080020101".hexToByteArray()
        for (curve in EcdsaSignatureCurve.entries) {
            val width = curve.componentBytes
            val order = curve.jcaOrder()
            val one = BigInteger.ONE.fixedWidth(width)
            val highBit = BigInteger.ONE.shiftLeft(Byte.SIZE_BITS - 1).fixedWidth(width)
            assertContentEquals(
                expected = highBit + one,
                actual = EcdsaSignatureFormat.toXml(signedOctet, curve),
            )
            assertContentEquals(
                expected = signedOctet,
                actual = EcdsaSignatureFormat.toDer(highBit + one, curve),
            )
            val last = (order - BigInteger.ONE).fixedWidth(width)
            val der = EcdsaSignatureFormat.toDer(last + last, curve)
            assertContentEquals(
                expected = last + last,
                actual = EcdsaSignatureFormat.toXml(der, curve),
            )
            for (value in listOf(BigInteger.ZERO, order, order + BigInteger.ONE)) {
                val invalid = value.fixedWidth(width)
                rejects(EcdsaFormatRejection.INVALID_COMPONENT) {
                    EcdsaSignatureFormat.toDer(invalid + one, curve)
                }
                rejects(EcdsaFormatRejection.INVALID_COMPONENT) {
                    EcdsaSignatureFormat.toDer(one + invalid, curve)
                }
            }
            for (invalid in listOf("3006020100020101", "30060201010201ff")) {
                rejects(EcdsaFormatRejection.INVALID_COMPONENT) {
                    EcdsaSignatureFormat.toXml(invalid.hexToByteArray(), curve)
                }
            }
        }
    }

    @Test
    fun checksFormatAndBudgetErrors() {
        val der = "3006020101020101".hexToByteArray()
        for (curve in EcdsaSignatureCurve.entries) {
            val xml = EcdsaSignatureFormat.toXml(der, curve)
            for (size in listOf(curve.rawBytes - 1, curve.rawBytes + 1)) {
                rejects(EcdsaFormatRejection.INVALID_XML_LENGTH) {
                    EcdsaSignatureFormat.toDer(ByteArray(size), curve)
                }
            }
            rejects(EcdsaFormatRejection.INVALID_DER) {
                EcdsaSignatureFormat.toXml("3000".hexToByteArray(), curve)
            }
            val input = EcdsaFormatLimits(maxInputBytes = 0)
            val output = EcdsaFormatLimits(maxOutputBytes = 0)
            rejects(EcdsaFormatRejection.INPUT_LIMIT) {
                EcdsaSignatureFormat.toXml(der, curve, input)
            }
            rejects(EcdsaFormatRejection.INPUT_LIMIT) {
                EcdsaSignatureFormat.toDer(xml, curve, input)
            }
            rejects(EcdsaFormatRejection.OUTPUT_LIMIT) {
                EcdsaSignatureFormat.toXml(der, curve, output)
            }
            rejects(EcdsaFormatRejection.OUTPUT_LIMIT) {
                EcdsaSignatureFormat.toDer(xml, curve, output)
            }
        }
    }

    @Test
    fun verifiesBothJcaEncodings() {
        for (curve in EcdsaSignatureCurve.entries) {
            val generator = KeyPairGenerator.getInstance("EC")
            generator.initialize(curve.namedParameters)
            val keys = generator.generateKeyPair()
            val message = "XMLDSig ${curve.name}".encodeToByteArray()
            val algorithm =
                when (curve) {
                    EcdsaSignatureCurve.P256 -> "SHA256withECDSA"
                    EcdsaSignatureCurve.P384 -> "SHA384withECDSA"
                    EcdsaSignatureCurve.P521 -> "SHA512withECDSA"
                }
            val encoded = Signature.getInstance(algorithm)
            val raw = Signature.getInstance("${algorithm}inP1363Format")
            val der = encoded.signMessage(keys, message)
            val xml = EcdsaSignatureFormat.toXml(der, curve)
            assertEquals(expected = curve.rawBytes, actual = xml.size)
            raw.verifyMessage(keys, message, xml)
            assertContentEquals(expected = der, actual = EcdsaSignatureFormat.toDer(xml, curve))

            // A new signature has its own nonce. Compare only its own round trip.
            val rawSignature = raw.signMessage(keys, message)
            val converted = EcdsaSignatureFormat.toDer(rawSignature, curve)
            encoded.verifyMessage(keys, message, converted)
            assertContentEquals(
                expected = rawSignature,
                actual = EcdsaSignatureFormat.toXml(converted, curve),
            )
        }
    }

    private fun rejects(reason: EcdsaFormatRejection, operation: () -> ByteArray) {
        val failure = assertFailsWith<EcdsaFormatException> { operation() }
        assertEquals(expected = reason, actual = failure.reason)
    }

    private fun Signature.signMessage(keys: KeyPair, message: ByteArray): ByteArray {
        initSign(keys.private)
        update(message)
        return sign()
    }

    private fun Signature.verifyMessage(keys: KeyPair, message: ByteArray, signature: ByteArray) {
        initVerify(keys.public)
        update(message)
        assertTrue(verify(signature))
        update(message + 0.toByte())
        assertFalse(verify(signature))
    }

    private fun EcdsaSignatureCurve.checkRange(order: BigInteger, magnitude: ByteArray) {
        val value = BigInteger(1, magnitude)
        val isValid = value.signum() > 0 && value < order
        assertEquals(
            expected = isValid,
            actual = isInRange(magnitude),
            message = "$name, ${magnitude.size} bytes",
        )
    }

    private fun BigInteger.fixedWidth(width: Int): ByteArray {
        val radix = 16
        return toString(radix).padStart(width * 2, '0').hexToByteArray()
    }

    private fun EcdsaSignatureCurve.jcaOrder(): BigInteger {
        val parameters = AlgorithmParameters.getInstance("EC")
        parameters.init(namedParameters)
        return parameters.getParameterSpec(ECParameterSpec::class.java).order
    }
}
