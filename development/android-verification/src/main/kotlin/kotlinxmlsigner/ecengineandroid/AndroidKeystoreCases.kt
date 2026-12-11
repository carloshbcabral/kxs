package kotlinxmlsigner.ecengineandroid

import java.security.PrivateKey
import java.security.Signature
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlEnvelopedSignatureOptions
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureCreationRejected
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureVerifier
import kotlinxmlsigner.privatefixtures.ecengine.SOURCE
import kotlinxmlsigner.privatefixtures.ecengine.checkedXml
import kotlinxmlsigner.privatefixtures.ecengine.rawSignature
import kotlinxmlsigner.privatefixtures.ecengine.requireValid
import kotlinxmlsigner.privatefixtures.ecengine.requirement
import org.json.JSONArray
import org.json.JSONObject

/** Completes the real Android-only row through public product operations and native KeyInfo. */
internal class AndroidKeystoreCases(
    private val cleanupDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private val rows = ArrayList<JSONObject>()
    private val keys = ArrayList<AndroidEcKey>()

    suspend fun run(): JSONObject {
        try {
            for (bits in CURVE_BITS) {
                val key = AndroidEcKey.create(bits)
                keys.add(key)
                key.requireMetadata()
                record("GENERATED_EC_${bits}_KEYINFO_NO_EXPORT")
            }
            publicOperations()
            preflights()
            val lifecycle = AndroidKeystoreLifecycle(keys.first(), ::record)
            lifecycle.mainDefault()
            lifecycle.mainObserved()
            lifecycle.cancelled()
            lifecycle.concurrent()
            lifecycle.payloadMutation()
            nativeChallenge()
        } finally {
            withContext(NonCancellable) {
                // The outer NonCancellable Job is inherited when only the dispatcher changes.
                // Remove this expression-only exception when the analyzer recognizes that
                // inheritance.
                @Suppress("SuspendFunInFinallySection")
                withContext(cleanupDispatcher) {
                    keys.asReversed().forEach { it.deleteOwnedAlias() }
                }
            }
        }
        record("ALL_THREE_OWNED_ALIASES_REMOVED_AFTER_PUBLIC_KEY_READBACK")
        check(rows.size == KEYSTORE_CASE_COUNT)
        return JSONObject()
            .put("schema", "android-ec-keystore-v1")
            .put("completed", true)
            .put("allPassed", true)
            .put("count", rows.size)
            .put("cases", JSONArray(rows))
            .put("privateEncodingOrFormatRead", "NOT_PERFORMED")
            .put("hardwareOrPhysicalDeviceQualification", "NOT_CLAIMED")
            .put("perOperationAuthentication", "NOT_TESTED")
            .put("nativeOperationInterruption", "NOT_CLAIMED")
    }

    private suspend fun publicOperations(): Unit {
        for (key in keys) {
            for (algorithm in
                listOf(
                    XmlSignatureAlgorithm.ECDSA_SHA256,
                    XmlSignatureAlgorithm.ECDSA_SHA384,
                    XmlSignatureAlgorithm.ECDSA_SHA512,
                )) {
                val xml =
                    checkedXml(
                        XmlSignatureCreator()
                            .createEnveloped(
                                xml = SOURCE,
                                privateKey = key.pair.private,
                                publicKey = key.pair.public,
                                options =
                                    XmlEnvelopedSignatureOptions(signatureAlgorithm = algorithm),
                            ),
                    )
                requireValid(XmlSignatureVerifier().verify(xml, key.pair.public, requirement()))
                check(rawSignature(xml).size == rawWidth(key.bits))
                record("PUBLIC_${key.bits}_${algorithm.name}_VALID_REFERENCE_AND_PAYLOAD")
            }
        }
    }

    private suspend fun preflights(): Unit {
        for (key in keys) {
            val width = rawWidth(key.bits)
            val creator =
                XmlSignatureCreator(
                    signatureLimits = XmlSignatureLimits(maxSignatureBytes = width - 1),
                )
            requirePreflight(creator, key)
            record("RAW_${width}_MINUS_ONE_REJECTED_WITHOUT_PRIVATE_ACCESS")
        }
        requirePreflight(
            XmlSignatureCreator(xmlLimits = XmlLimits(maxOutputBytes = 0)),
            keys.first(),
        )
        record("XML_OUTPUT_PREFLIGHT_WITHOUT_PRIVATE_ACCESS")
        requirePreflight(
            XmlSignatureCreator(signatureLimits = XmlSignatureLimits(maxCanonicalBytes = 0)),
            keys.first(),
        )
        record("CANONICAL_PREFLIGHT_WITHOUT_PRIVATE_ACCESS")
    }

    private suspend fun requirePreflight(creator: XmlSignatureCreator, key: AndroidEcKey): Unit {
        val sentinel = UnreadableKey()
        val result =
            creator.createEnveloped(
                xml = SOURCE,
                privateKey = sentinel,
                publicKey = key.pair.public,
                options =
                    XmlEnvelopedSignatureOptions(
                        signatureAlgorithm = XmlSignatureAlgorithm.ECDSA_SHA256,
                    ),
            )
        check(result is XmlSignatureCreationRejected && sentinel.reads == 0)
    }

    private fun nativeChallenge(): Unit {
        val key = keys.first()
        val challenge = "Synthetic Android EC handle challenge".encodeToByteArray()
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(key.pair.private)
        signer.update(challenge)
        val signature = signer.sign()
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(key.pair.public)
        verifier.update(challenge)
        check(verifier.verify(signature))
        challenge[0] = (challenge[0].toInt() xor 1).toByte()
        verifier.initVerify(key.pair.public)
        verifier.update(challenge)
        check(!verifier.verify(signature))
        record("NATIVE_KEYSTORE_SIGN_VALID_AND_MUTATED_FALSE")
    }

    private fun record(observation: String): Unit {
        val id = "KEC" + (rows.size + 1).toString().padStart(3, '0')
        rows.add(JSONObject().put("id", id).put("status", "PASS").put("observation", observation))
    }
}

private fun rawWidth(bits: Int): Int = ((bits + BITS_PER_BYTE - 1) / BITS_PER_BYTE) * 2

private val CURVE_BITS: List<Int> = listOf(256, 384, 521)
private const val BITS_PER_BYTE: Int = 8
private const val KEYSTORE_CASE_COUNT: Int = 24

private class UnreadableKey : PrivateKey {
    var reads: Int = 0
        private set

    override fun getAlgorithm(): String = forbidden()

    override fun getFormat(): String = forbidden()

    override fun getEncoded(): ByteArray = forbidden()

    private fun forbidden(): Nothing {
        reads++
        error("A preflight read a private-key accessor.")
    }
}
