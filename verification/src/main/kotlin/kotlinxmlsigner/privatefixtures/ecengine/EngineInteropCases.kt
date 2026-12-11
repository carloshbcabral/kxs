package kotlinxmlsigner.privatefixtures.ecengine

import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy

internal object EngineInteropCases {
    fun run(readAsset: (String) -> ByteArray, record: (String) -> Unit): Unit {
        val crypto = JcaSignatureCrypto(SignatureRsaPolicy()) {}
        for (index in 1..INTEROP_CASES) {
            val name = "IR" + index.toString().padStart(3, '0')
            val hashIndex = (index - 1) % 3
            val method =
                when (hashIndex) {
                    0 -> SignatureMethod.ECDSA_SHA256
                    1 -> SignatureMethod.ECDSA_SHA384
                    else -> SignatureMethod.ECDSA_SHA512
                }
            val message = readAsset("$name/signedinfo.c14n")
            val raw = readAsset("$name/signature.xml-raw")
            val encodedKey = readAsset("$name/public-key.x509")
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(encodedKey))
            check(
                crypto.verify(
                    key = key,
                    signedInfo = message,
                    signatureValue = raw,
                    method = method,
                ),
            )
            val modified = message.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
            check(
                !crypto.verify(
                    key = key,
                    signedInfo = modified,
                    signatureValue = raw,
                    method = method,
                ),
            )
            record("INDEPENDENT_SIGNEDINFO_VALID_MUTATION_INVALID_REFERENCES_NOT_ASSESSED")
        }
    }
}
