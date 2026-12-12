package kotlinxmlsigner.internal.signature

import java.security.MessageDigest
import java.security.PublicKey

/** Operation-local seam for controlled failure tests; never exposes provider selection publicly. */
internal interface SignatureCrypto : ReferenceDigestMatcher {
    fun verify(
        key: PublicKey,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean

    fun digest(canonicalBytes: ByteArray): ByteArray

    // Dispatch through this receiver so append and creation budgets charge the input first.
    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean =
        MessageDigest.isEqual(digest(canonicalBytes), expected)
}
