package kotlinxmlsigner.privatefixtures.ecformat

import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import kotlinxmlsigner.internal.signature.EcdsaSignatureFormat

internal object EcInteropCases {
    fun run(recipe: EcRecipe, readAsset: (String) -> ByteArray): Unit {
        val index = recipe.values.single().toInt()
        val prefix =
            "IR" + (index + 1).toString().padStart(length = EC_INTEROP_ID_DIGITS, padChar = '0')
        val signedInfo = readAsset("$prefix/signedinfo.c14n")
        val publicKey = readAsset("$prefix/public-key.x509")
        val raw = readAsset("$prefix/signature.xml-raw")
        val der = readAsset("$prefix/signature.der")
        val curve = checkNotNull(recipe.curve)
        check(raw.size == curve.rawBytes && signedInfo.isNotEmpty())
        check(EcdsaSignatureFormat.toDer(xml = raw, curve = curve).contentEquals(der))
        check(EcdsaSignatureFormat.toXml(der = der, curve = curve).contentEquals(raw))
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(publicKey))
        val verifier = Signature.getInstance(ecInteropAlgorithms[index])
        verifier.initVerify(key)
        verifier.update(signedInfo)
        check(verifier.verify(der))
        val changed = signedInfo.copyOf()
        changed[0] = (changed[0].toInt() xor 1).toByte()
        verifier.initVerify(key)
        verifier.update(changed)
        check(!verifier.verify(der))
    }
}

private val ecInteropAlgorithms: List<String> =
    listOf(
        EC_INTEROP_SHA256,
        EC_INTEROP_SHA384,
        EC_INTEROP_SHA512,
        EC_INTEROP_SHA256,
        EC_INTEROP_SHA384,
        EC_INTEROP_SHA512,
        EC_INTEROP_SHA256,
        EC_INTEROP_SHA384,
        EC_INTEROP_SHA512,
        EC_INTEROP_SHA256,
        EC_INTEROP_SHA384,
        EC_INTEROP_SHA512,
        EC_INTEROP_SHA256,
        EC_INTEROP_SHA384,
        EC_INTEROP_SHA512,
        EC_INTEROP_SHA256,
        EC_INTEROP_SHA384,
        EC_INTEROP_SHA512,
    )
private const val EC_INTEROP_SHA256: String = "SHA256withECDSA"
private const val EC_INTEROP_SHA384: String = "SHA384withECDSA"
private const val EC_INTEROP_SHA512: String = "SHA512withECDSA"
private const val EC_INTEROP_ID_DIGITS: Int = 3
