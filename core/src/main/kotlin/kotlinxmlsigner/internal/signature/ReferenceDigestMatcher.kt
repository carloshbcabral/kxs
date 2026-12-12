package kotlinxmlsigner.internal.signature

private const val SHA384_WIDTH = 48
private const val SHA512_WIDTH = 64

/** Compares one transformed reference against its declared digest within the operation budget. */
internal fun interface ReferenceDigestMatcher {
    fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean

    /** Existing matchers implement only the original SHA-256 contract. */
    fun matchesDigest(
        method: ReferenceDigestMethod,
        canonicalBytes: ByteArray,
        expected: ByteArray,
    ): Boolean {
        if (method != ReferenceDigestMethod.SHA256) {
            rejectSignature(SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM)
        }
        return matchesDigest(canonicalBytes, expected)
    }
}

internal enum class ReferenceDigestMethod(val bytes: Int) {
    SHA256(SignatureAlgorithms.SHA256_BYTES),
    SHA384(SHA384_WIDTH),
    SHA512(SHA512_WIDTH),
}

/** Direct verification may opt into additional methods. Nested and profile parsers retain Base. */
internal interface SignatureWireRules {
    fun signatureMethod(uri: String): SignatureMethod = SignatureMethod.fromUri(uri)

    fun referenceDigest(uri: String): ReferenceDigestMethod {
        if (uri != SignatureAlgorithms.SHA256) {
            rejectSignature(SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM)
        }
        return ReferenceDigestMethod.SHA256
    }

    object Base : SignatureWireRules
}
