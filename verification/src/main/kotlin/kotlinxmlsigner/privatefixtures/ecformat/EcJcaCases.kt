package kotlinxmlsigner.privatefixtures.ecformat

import java.security.InvalidKeyException
import java.security.KeyFactory
import java.security.NoSuchAlgorithmException
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlinxmlsigner.internal.signature.EcdsaSignatureFormat

internal object EcJcaCases {
    fun run(recipe: EcRecipe): Unit {
        when (recipe.operation) {
            EcOperation.JCA -> vector(recipe)
            EcOperation.JCA_LOOKUP_ERROR -> missing(recipe.values.single())
            EcOperation.JCA_INVALID_KEY -> wrongType()
            EcOperation.PAIR,
            EcOperation.INVALID_PAIR,
            EcOperation.RAW_LENGTH,
            EcOperation.DER_OVERSIZE_MAGNITUDE,
            EcOperation.BUDGET,
            EcOperation.INPUT_SNAPSHOT,
            EcOperation.OUTPUT_OWNERSHIP,
            EcOperation.DER_BLOB,
            EcOperation.CHECKPOINT,
            EcOperation.NATIVE_GUARD,
            EcOperation.LIMIT_CONSTRUCTOR,
            EcOperation.ZERO_LIMIT,
            EcOperation.PROVIDER_MAPPING,
            EcOperation.XML_INTEROP -> error("Wrong platform recipe group.")
        }
    }

    private fun vector(recipe: EcRecipe): Unit {
        val value = ecJcaVectors[recipe.values.single().toInt()]
        val decoder = Base64.getDecoder()
        val key =
            KeyFactory.getInstance("EC")
                .generatePublic(X509EncodedKeySpec(decoder.decode(value.blobs[0])))
        val wrong =
            KeyFactory.getInstance("EC")
                .generatePublic(X509EncodedKeySpec(decoder.decode(value.blobs[1])))
        val der = decoder.decode(value.blobs[2])
        val message = decoder.decode(value.blobs[3])
        val changed = decoder.decode(value.blobs[4])
        val curve = checkNotNull(recipe.curve)
        val raw = EcdsaSignatureFormat.toXml(der = der, curve = curve)
        check(raw.size == curve.rawBytes)
        val converted = EcdsaSignatureFormat.toDer(xml = raw, curve = curve)
        check(converted.contentEquals(der))
        val verifier = Signature.getInstance(value.algorithm)
        verifier.initVerify(key)
        verifier.update(message)
        check(verifier.verify(converted))
        verifier.initVerify(key)
        verifier.update(changed)
        check(!verifier.verify(converted))
        verifier.initVerify(wrong)
        verifier.update(message)
        check(!verifier.verify(converted))
    }

    private fun missing(algorithm: String): Unit {
        var isUnavailable = false
        try {
            Signature.getInstance(algorithm)
        } catch (failure: NoSuchAlgorithmException) {
            check(failure.cause == null || failure.cause !== failure)
            isUnavailable = true
        }
        check(isUnavailable)
    }

    private fun wrongType(): Unit {
        val key =
            KeyFactory.getInstance("RSA")
                .generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(EC_RSA_PUBLIC)))
        val verifier = Signature.getInstance("SHA256withECDSA")
        var isRejected = false
        try {
            verifier.initVerify(key)
        } catch (failure: InvalidKeyException) {
            check(failure.cause == null || failure.cause !== failure)
            isRejected = true
        }
        check(isRejected)
    }
}

private const val EC_RSA_PUBLIC: String =
    """MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7ZCsJDbwVPugIRYHyL1EvWuiF5vb8lCR35vZNyl0Jp5oyEOJcuuauBdXJY48suEt/Mtph+hGA/+mI7yYBFo+KuhJVrjSgkAaN1Z0hrZZYZ/A8yjhJZUhAbIcuGVUXwDkPbg/1ArJ2JXpIhdtbd2UUQv1kG5N/TkxE3kp7+6skAkcbuyQZ/Ge31vvh9iISnddwk65NwHcEWi3xkWJWWA6t503MxYCb/I9p4eHxca2XitRYLfLWuo1f5Kv6aDcZ+FOKNlCTbrwJYs3Ez7GinpgZOFSW7bl5TrOQ65JjMhtcWJ4ZAVc83btCO2HZF5w1baryy4SWeZas7ez8JJgeIYruwIDAQAB"""
