package kotlinxmlsigner.ecengineandroid

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID

/** Owns a generated synthetic alias; the private key is never encoded or inspected for format. */
internal class AndroidEcKey
private constructor(
    val pair: KeyPair,
    val bits: Int,
    private val alias: String,
    private val store: KeyStore,
) {
    fun requireMetadata(): Unit {
        val publicKey = pair.public
        check(publicKey is ECPublicKey && publicKey.params.curve.field.fieldSize == bits)
        val info =
            KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
                .getKeySpec(pair.private, KeyInfo::class.java)
        check(info.keystoreAlias == alias && info.origin == KeyProperties.ORIGIN_GENERATED)
        check(info.keySize == bits && info.purposes == KeyProperties.PURPOSE_SIGN)
        check(info.digests.toSet() == DIGESTS.toSet())
        check(!info.isUserAuthenticationRequired)
        check(!info.isUserConfirmationRequired && !info.isTrustedUserPresenceRequired)
    }

    fun deleteOwnedAlias(): Unit {
        val original = pair.public
        val current = store.getCertificate(alias)?.publicKey
        check(original is ECPublicKey && current is ECPublicKey)
        check(current.w == original.w)
        check(current.params.order == original.params.order)
        check(current.params.curve == original.params.curve)
        check(current.params.generator == original.params.generator)
        check(current.params.cofactor == original.params.cofactor)
        store.deleteEntry(alias)
        check(!store.containsAlias(alias))
    }

    companion object {
        private const val KEYSTORE: String = "AndroidKeyStore"
        private val DIGESTS =
            arrayOf(
                KeyProperties.DIGEST_SHA256,
                KeyProperties.DIGEST_SHA384,
                KeyProperties.DIGEST_SHA512,
            )

        fun create(bits: Int): AndroidEcKey {
            require(bits == P256_BITS || bits == P384_BITS || bits == P521_BITS)
            val store = KeyStore.getInstance(KEYSTORE)
            store.load(null)
            val alias = "kotlinxmlsigner-ec-fixture-" + UUID.randomUUID().toString()
            check(!store.containsAlias(alias))
            val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
            generator.initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp${bits}r1"))
                    .setDigests(
                        KeyProperties.DIGEST_SHA256,
                        KeyProperties.DIGEST_SHA384,
                        KeyProperties.DIGEST_SHA512,
                    )
                    .setUserAuthenticationRequired(false)
                    .setUserConfirmationRequired(false)
                    .setUserPresenceRequired(false)
                    .setIsStrongBoxBacked(false)
                    .build(),
            )
            return AndroidEcKey(
                pair = generator.generateKeyPair(),
                bits = bits,
                alias = alias,
                store = store,
            )
        }
    }
}

private const val P256_BITS: Int = 256
private const val P384_BITS: Int = 384
private const val P521_BITS: Int = 521
