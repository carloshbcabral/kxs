package kotlinxmlsigner.internal.signature

/** Compares one transformed reference against its declared digest within the operation budget. */
internal fun interface ReferenceDigestMatcher {
    fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean
}
