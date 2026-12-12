package kotlinxmlsigner.internal.crypto

import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.RSA
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinxmlsigner.internal.signature.SignatureMethod

/** Ephemeral software keys exercise the actual target decoder and its native DER representation. */
internal class SoftwareKeyRoundTripTest {
    private val crypto = DerSignatureCrypto {}
    private val signedInfo = "<SignedInfo/>".encodeToByteArray()
    private val rsaBits = 2048.bits
    private val curves = listOf(EC.Curve.P256, EC.Curve.P384, EC.Curve.P521)

    @Test
    fun rsaKeyEncodings() {
        val rsa = CryptographyProvider.Default.get(RSA.PKCS1)
        val pair = rsa.keyPairGenerator(keySize = rsaBits, digest = SHA256).generateKeyBlocking()
        val spki = pair.publicKey.encodeToByteArrayBlocking(RSA.PublicKey.Format.DER)
        val pkcs8 = pair.privateKey.encodeToByteArrayBlocking(RSA.PrivateKey.Format.DER)
        try {
            roundTrip(pkcs8 = pkcs8, spki = spki, method = SignatureMethod.RSA_SHA256)
        } finally {
            pkcs8.fill(0)
        }
    }

    @Test
    fun ecKeyEncodings() {
        val ec = CryptographyProvider.Default.get(ECDSA)
        for (curve in curves) {
            val pair = ec.keyPairGenerator(curve).generateKeyBlocking()
            val spki = pair.publicKey.encodeToByteArrayBlocking(EC.PublicKey.Format.DER)
            val pkcs8 = pair.privateKey.encodeToByteArrayBlocking(EC.PrivateKey.Format.DER)
            try {
                for (method in SignatureMethod.entries.filter { it.isEcdsa }) {
                    roundTrip(pkcs8 = pkcs8, spki = spki, method = method)
                }
            } finally {
                pkcs8.fill(0)
            }
        }
    }

    private fun roundTrip(pkcs8: ByteArray, spki: ByteArray, method: SignatureMethod) {
        val signature =
            crypto.sign(pkcs8 = pkcs8, spki = spki, signedInfo = signedInfo, method = method)
        assertTrue(
            crypto.verify(
                key = spki,
                signedInfo = signedInfo,
                signatureValue = signature,
                method = method,
            ),
        )
        assertFalse(
            crypto.verify(
                key = spki,
                signedInfo = byteArrayOf(),
                signatureValue = signature,
                method = method,
            ),
        )
    }
}
