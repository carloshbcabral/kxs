package kotlinxmlsigner.envelopingandroid

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.util.UUID

/**
 * Owns only this invocation's ephemeral Android Keystore alias; private encoding is unavailable.
 */
internal class AndroidEnvelopingKey : AutoCloseable {
    private val alias = "kxs-enveloping-" + UUID.randomUUID().toString()
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val pair: KeyPair =
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore").run {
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
    }

    private companion object {
        const val RSA_BITS: Int = 2048
    }
}
