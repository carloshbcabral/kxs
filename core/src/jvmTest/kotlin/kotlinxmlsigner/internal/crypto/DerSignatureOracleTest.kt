package kotlinxmlsigner.internal.crypto

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection

/** Exercises the complete DER boundary. Both routes may ultimately use the same JCA provider. */
internal class DerSignatureOracleTest {
    private val crypto = DerSignatureCrypto {}
    private val messages =
        listOf(
            byteArrayOf(),
            "<SignedInfo>é</SignedInfo>".encodeToByteArray(),
            ByteArray(257) { it.toByte() },
        )
    private val curves = mapOf("secp256r1" to 64, "secp384r1" to 96, "secp521r1" to 132)
    private val rsaWidths = listOf(2048, 3072)
    private val rsaMethod = SignatureMethod.RSA_SHA256
    private val ecMethods =
        mapOf(
            SignatureMethod.ECDSA_SHA256 to "SHA256withECDSAinP1363Format",
            SignatureMethod.ECDSA_SHA384 to "SHA384withECDSAinP1363Format",
            SignatureMethod.ECDSA_SHA512 to "SHA512withECDSAinP1363Format",
        )

    @Test
    fun matchesRsaOracle() {
        for (bits in rsaWidths) {
            val keys = rsa(bits).generateKeyPair()
            checkParity(
                keys = keys,
                method = rsaMethod,
                algorithm = "SHA256withRSA",
                width = bits / Byte.SIZE_BITS,
            )
        }
    }

    @Test
    fun matchesEcdsaOracle() {
        for ((curve, width) in curves) {
            val keys = ecGenerator(curve).generateKeyPair()
            for ((method, algorithm) in ecMethods) {
                checkParity(keys = keys, method = method, algorithm = algorithm, width = width)
            }
        }
    }

    @Test
    fun rejectsUnrelatedPublicKeys() {
        val generators =
            listOf(
                rsa(rsaWidths.first()) to rsaMethod,
                ecGenerator(curves.keys.first()) to SignatureMethod.ECDSA_SHA256,
            )
        for ((generator, method) in generators) {
            val keys = generator.generateKeyPair()
            val unrelated = generator.generateKeyPair().public.encoded
            val pkcs8 = keys.private.encoded
            try {
                val failure =
                    assertFailsWith<SignatureOperationException> {
                        crypto.sign(
                            pkcs8 = pkcs8,
                            spki = unrelated,
                            signedInfo = messages.last(),
                            method = method,
                        )
                    }
                assertEquals(
                    expected = SignatureRejection.SIGNING_CERTIFICATE_MISMATCH,
                    actual = failure.reason,
                )
                assertTrue(pkcs8.contentEquals(keys.private.encoded))
            } finally {
                pkcs8.fill(0)
            }
        }
    }

    @Test
    fun enforcesRsaPolicy() {
        for (bits in rsaWidths) {
            val keys = rsa(bits).generateKeyPair()
            val permitted = rsaWidths.single { it != bits }
            val policy = XmlSignatureRsaPolicy(minimumBits = permitted, maximumBits = permitted)
            val restricted = DerSignatureCrypto(rsaPolicy = policy) {}
            val pkcs8 = keys.private.encoded
            val spki = keys.public.encoded
            val message = messages.last()
            try {
                val signed =
                    crypto.sign(
                        pkcs8 = pkcs8,
                        spki = spki,
                        signedInfo = message,
                        method = rsaMethod,
                    )
                val signing =
                    assertFailsWith<SignatureOperationException> {
                        restricted.sign(
                            pkcs8 = pkcs8,
                            spki = spki,
                            signedInfo = message,
                            method = rsaMethod,
                        )
                    }
                val verifying =
                    assertFailsWith<SignatureOperationException> {
                        restricted.verify(
                            key = spki,
                            signedInfo = message,
                            signatureValue = signed,
                            method = rsaMethod,
                        )
                    }
                assertEquals(expected = SignatureRejection.KEY_SIZE, actual = signing.reason)
                assertEquals(expected = SignatureRejection.KEY_SIZE, actual = verifying.reason)
            } finally {
                pkcs8.fill(0)
            }
        }
    }

    private fun checkParity(keys: KeyPair, method: SignatureMethod, algorithm: String, width: Int) {
        val oracle = Signature.getInstance(algorithm)
        val spki = keys.public.encoded
        val pkcs8 = keys.private.encoded
        try {
            for (message in messages) {
                oracle.initSign(keys.private)
                oracle.update(message)
                val reference = oracle.sign()
                val input = message.copyOf()
                val result =
                    crypto.sign(pkcs8 = pkcs8, spki = spki, signedInfo = input, method = method)
                assertContentEquals(expected = message, actual = input)
                // Avoid writing the PKCS#8 to the test report if the caller's input changes.
                assertTrue(pkcs8.contentEquals(keys.private.encoded))
                if (method == rsaMethod) {
                    assertContentEquals(expected = reference, actual = result)
                }
                for (signature in listOf(reference, result)) {
                    assertEquals(expected = width, actual = signature.size)
                    checkVerification(message, signature) { data, signed ->
                        oracle.initVerify(keys.public)
                        oracle.update(data)
                        oracle.verify(signed)
                    }
                    checkVerification(message, signature) { data, signed ->
                        crypto.verify(
                            key = spki,
                            signedInfo = data,
                            signatureValue = signed,
                            method = method,
                        )
                    }
                    assertContentEquals(expected = keys.public.encoded, actual = spki)
                }
            }
        } finally {
            pkcs8.fill(0)
        }
    }

    private fun checkVerification(
        message: ByteArray,
        signature: ByteArray,
        verify: (ByteArray, ByteArray) -> Boolean,
    ) {
        val changed = signature.copyOf()
        changed[changed.lastIndex] = (changed.last().toInt() xor 1).toByte()
        val signed = signature.copyOf()
        val input = message.copyOf()
        assertTrue(verify(input, signed))
        assertFalse(verify(message + 0.toByte(), signed))
        assertFalse(verify(input, changed))
        assertContentEquals(expected = signature, actual = signed)
        assertContentEquals(expected = message, actual = input)
    }

    private fun rsa(bits: Int): KeyPairGenerator =
        KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }

    private fun ecGenerator(curve: String): KeyPairGenerator =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }
}
