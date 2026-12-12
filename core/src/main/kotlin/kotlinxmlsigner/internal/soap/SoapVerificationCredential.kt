package kotlinxmlsigner.internal.soap

import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Validate the caller's pin before reading token bytes within the platform limit. */
internal fun interface SoapCertificatePin<K : Any> {
    fun verifiedKey(readToken: (maximumBytes: Int) -> ByteArray): K
}

/** Choose the caller's key or a matching, locally referenced token for this signature. */
internal sealed interface SoapVerificationCredential<K : Any> {
    fun resolve(tree: SignatureTree, signature: XmlNodeKey): Pair<K, SoapX509Token<K>?>

    class Key<K : Any>(private val key: K) : SoapVerificationCredential<K> {
        override fun resolve(
            tree: SignatureTree,
            signature: XmlNodeKey,
        ): Pair<K, SoapX509Token<K>?> = key to null
    }

    class Pinned<K : Any>(private val pin: SoapCertificatePin<K>) : SoapVerificationCredential<K> {
        override fun resolve(
            tree: SignatureTree,
            signature: XmlNodeKey,
        ): Pair<K, SoapX509Token<K>> {
            val token = SoapX509TokenSelection(tree).select(signature, pin)
            return token.verificationKey to token
        }
    }
}
