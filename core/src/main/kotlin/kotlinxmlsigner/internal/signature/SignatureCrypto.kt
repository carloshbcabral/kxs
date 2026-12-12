package kotlinxmlsigner.internal.signature

import java.security.MessageDigest
import java.security.PublicKey

internal typealias JcaVerificationEngine = SignatureVerificationEngine<PublicKey>

/** Operation-local seam for controlled failure tests; never exposes provider selection publicly. */
internal interface SignatureCrypto : CreationOperations<PublicKey> {
    // Budget wrappers charge before delegating the complete comparison to this provider.
    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean =
        MessageDigest.isEqual(digest(canonicalBytes), expected)
}
