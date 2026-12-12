package kotlinxmlsigner.internal.signature

import java.security.MessageDigest
import java.security.PublicKey

internal typealias JcaVerificationEngine = SignatureVerificationEngine<PublicKey>

/** Operation-local seam for controlled failure tests; never exposes provider selection publicly. */
internal interface SignatureCrypto : VerificationOperations<PublicKey> {
    fun digest(canonicalBytes: ByteArray): ByteArray

    // Dispatch through this receiver so append and creation budgets charge the input first.
    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean =
        MessageDigest.isEqual(digest(canonicalBytes), expected)
}
