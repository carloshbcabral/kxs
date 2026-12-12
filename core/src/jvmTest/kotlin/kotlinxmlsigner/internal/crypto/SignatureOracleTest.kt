package kotlinxmlsigner.internal.crypto

import dev.whyoleg.cryptography.CryptographyAlgorithmId
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.Digest
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.RSA
import dev.whyoleg.cryptography.algorithms.SHA256
import dev.whyoleg.cryptography.algorithms.SHA384
import dev.whyoleg.cryptography.algorithms.SHA512
import dev.whyoleg.cryptography.operations.SignatureGenerator
import dev.whyoleg.cryptography.operations.SignatureVerifier
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Compares adapters on trusted JVM key encodings. Both adapters may use the same JCA provider. */
internal class SignatureOracleTest {
    private val digests =
        mapOf<CryptographyAlgorithmId<Digest>, String>(
            SHA256 to "SHA256",
            SHA384 to "SHA384",
            SHA512 to "SHA512",
        )

    private val messages =
        listOf(
            byteArrayOf(),
            "<SignedInfo>é</SignedInfo>".encodeToByteArray(),
            ByteArray(257) { it.toByte() },
        )

    @Test
    fun rsaPkcs1() {
        val bits = 3072
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(bits)
        val keys = generator.generateKeyPair()
        val rsa = CryptographyProvider.Default.get(RSA.PKCS1)
        assertTrue(rsa::class.java.name.startsWith("dev.whyoleg.cryptography.providers.jdk."))
        for ((digest, name) in digests) {
            val privateKey =
                rsa.privateKeyDecoder(digest)
                    .decodeFromByteArrayBlocking(RSA.PrivateKey.Format.DER, keys.private.encoded)
            val publicKey =
                rsa.publicKeyDecoder(digest)
                    .decodeFromByteArrayBlocking(RSA.PublicKey.Format.DER, keys.public.encoded)
            val adapter =
                Adapter(
                    generator = privateKey.signatureGenerator(),
                    verifier = publicKey.signatureVerifier(),
                    algorithm = "${name}withRSA",
                    width = bits / Byte.SIZE_BITS,
                    isDeterministic = true,
                )
            checkParity(keys, adapter)
        }
    }

    @Test
    fun ecdsaP256() {
        checkEcdsa(curve = EC.Curve.P256, name = "secp256r1", width = 64)
    }

    @Test
    fun ecdsaP384() {
        checkEcdsa(curve = EC.Curve.P384, name = "secp384r1", width = 96)
    }

    @Test
    fun ecdsaP521() {
        checkEcdsa(curve = EC.Curve.P521, name = "secp521r1", width = 132)
    }

    private fun checkEcdsa(curve: EC.Curve, name: String, width: Int) {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec(name))
        val keys = generator.generateKeyPair()
        val ecdsa = CryptographyProvider.Default.get(ECDSA)
        assertTrue(ecdsa::class.java.name.startsWith("dev.whyoleg.cryptography.providers.jdk."))
        val privateKey =
            ecdsa
                .privateKeyDecoder(curve)
                .decodeFromByteArrayBlocking(EC.PrivateKey.Format.DER, keys.private.encoded)
        // Supply the original SPKI even when the PKCS#8 omits the public point.
        val publicKey =
            ecdsa
                .publicKeyDecoder(curve)
                .decodeFromByteArrayBlocking(EC.PublicKey.Format.DER, keys.public.encoded)
        for ((digest, hash) in digests) {
            val adapter =
                Adapter(
                    generator = privateKey.signatureGenerator(digest, ECDSA.SignatureFormat.RAW),
                    verifier = publicKey.signatureVerifier(digest, ECDSA.SignatureFormat.RAW),
                    algorithm = "${hash}withECDSAinP1363Format",
                    width = width,
                    isDeterministic = false,
                )
            checkParity(keys, adapter)
        }
    }

    private fun checkParity(keys: KeyPair, adapter: Adapter) {
        assertEquals(expected = "PKCS#8", actual = keys.private.format)
        assertEquals(expected = "X.509", actual = keys.public.format)
        val jca = Signature.getInstance(adapter.algorithm)
        for (message in messages) {
            jca.initSign(keys.private)
            jca.update(message)
            val expected = jca.sign()
            val actual = adapter.generator.generateSignatureBlocking(message.copyOf())
            if (adapter.isDeterministic) {
                assertContentEquals(expected = expected, actual = actual)
            }
            for (signature in listOf(expected, actual)) {
                assertEquals(expected = adapter.width, actual = signature.size)
                checkVerification(message, signature, adapter.verifier::tryVerifySignatureBlocking)
                checkVerification(message, signature) { input, signed ->
                    jca.initVerify(keys.public)
                    jca.update(input)
                    jca.verify(signed)
                }
            }
        }
    }

    private fun checkVerification(
        message: ByteArray,
        signature: ByteArray,
        verify: (ByteArray, ByteArray) -> Boolean,
    ) {
        val changed = signature.copyOf()
        changed[changed.lastIndex] = (changed.last().toInt() xor 1).toByte()
        assertTrue(verify(message, signature))
        assertFalse(verify(message + 0.toByte(), signature))
        assertFalse(verify(message, changed))
    }

    private data class Adapter(
        val generator: SignatureGenerator,
        val verifier: SignatureVerifier,
        val algorithm: String,
        val width: Int,
        val isDeterministic: Boolean,
    )
}
