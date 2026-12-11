package kotlinxmlsigner.privatefixtures.ecformat

import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy

/** Exercises the production key-access guard, without installing or changing a provider. */
internal object EcProviderMappingCases {
    fun run(): Unit {
        val vector = ecJcaVectors.first()
        val decoder = Base64.getDecoder()
        val key =
            KeyFactory.getInstance("EC")
                .generatePublic(X509EncodedKeySpec(decoder.decode(vector.blobs[0])))
        check(key is ECPublicKey)
        var accesses = 0
        val controlledFailure = IllegalStateException("Controlled public-key parameter failure.")
        val hostile =
            object : ECPublicKey by key {
                override fun getParams(): ECParameterSpec {
                    accesses++
                    throw controlledFailure
                }
            }
        val crypto = JcaSignatureCrypto(rsaPolicy = SignatureRsaPolicy(), checkpoint = {})
        val rejection =
            try {
                crypto.verify(
                    key = hostile,
                    signedInfo = decoder.decode(vector.blobs[3]),
                    signatureValue = ByteArray(EF_MAPPING_RAW_BYTES),
                    method = SignatureMethod.ECDSA_SHA256,
                )
                error("A controlled provider failure returned a boolean outcome.")
            } catch (failure: SignatureOperationException) {
                failure
            }
        check(accesses == 1)
        check(rejection.reason == SignatureRejection.PROVIDER_FAILURE)
        check(rejection.cause == null)
    }
}

private const val EF_MAPPING_RAW_BYTES: Int = 64
