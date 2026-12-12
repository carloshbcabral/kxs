package kotlinxmlsigner.internal.signature

/** Computes reference digests during creation and checks the completed signature on readback. */
internal interface CreationOperations<K : Any> : VerificationOperations<K> {
    fun digest(canonicalBytes: ByteArray): ByteArray
}
