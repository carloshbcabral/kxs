package kotlinxmlsigner.multireferenceandroid

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.util.UUID
import org.json.JSONObject

/**
 * Owns only this invocation's ephemeral Android Keystore alias; private encoding is unavailable.
 */
internal class AndroidMultiReferenceKey : AutoCloseable {
    private val alias = "kxs-multireference-" + UUID.randomUUID().toString()
    private val store = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
    private var isClosed: Boolean = false
    private var generationProvider: String = ""
    val pair: KeyPair =
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, KEYSTORE_PROVIDER).run {
            generationProvider = provider.name
            initialize(
                KeyGenParameterSpec.Builder(
                        alias,
                        KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
                    )
                    .setKeySize(RSA_BITS)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                    .build(),
            )
            generateKeyPair().also { check(it.private.encoded == null) }
        }

    override fun close(): Unit {
        check(store.containsAlias(alias))
        store.deleteEntry(alias)
        check(!store.containsAlias(alias))
        isClosed = true
    }

    fun receipt(): JSONObject {
        check(isClosed && !store.containsAlias(alias))
        check(generationProvider == KEYSTORE_PROVIDER && store.provider.name == KEYSTORE_PROVIDER)
        return JSONObject()
            .put("schema", "multireference-actual-android-keystore-origin-v1")
            .put("completed", true)
            .put("allPassed", true)
            .put("keyGeneratorProvider", generationProvider)
            .put("keyStoreProvider", store.provider.name)
            .put("algorithm", "RSA")
            .put("bits", RSA_BITS)
            .put("ownedAlias", alias)
            .put("ownedAliasDeleted", true)
            .put("privateEncodingUnavailable", pair.private.encoded == null)
            .put("publicKeySha256", multiReferenceDigest(pair.public.encoded))
            .put("privateKeyClass", pair.private.javaClass.name)
            .put("privateOriginProof", "ACTUAL_ANDROID_KEYSTORE_GENERATION_NOT_INFERRED_FROM_SPKI")
    }

    private companion object {
        const val RSA_BITS: Int = 2048
        const val KEYSTORE_PROVIDER: String = "AndroidKeyStore"
    }
}
