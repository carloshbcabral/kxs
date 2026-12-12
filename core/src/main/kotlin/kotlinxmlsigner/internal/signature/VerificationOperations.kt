package kotlinxmlsigner.internal.signature

internal interface VerificationOperations<K : Any> : ReferenceDigestMatcher {
    fun verify(
        key: K,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean
}
