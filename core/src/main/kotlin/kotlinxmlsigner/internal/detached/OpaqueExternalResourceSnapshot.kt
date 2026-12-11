package kotlinxmlsigner.internal.detached

import kotlinxmlsigner.XmlProtectedOctets
import kotlinxmlsigner.internal.signature.SignatureCrypto

/** One owned byte sequence, without XML identities, resolver hooks or mutable outward views. */
internal class OpaqueExternalResourceSnapshot
private constructor(
    val referenceUri: String,
    private val content: ByteArray,
) {
    val size: Int
        get() = content.size

    fun copyBytes(): ByteArray = content.copyOf()

    fun digest(crypto: SignatureCrypto, work: DetachedResourceWork): ByteArray {
        work.chargeDigest(content.size)
        return crypto.digest(content)
    }

    fun protectedOctets(digest: ByteArray): XmlProtectedOctets = XmlProtectedOctets(this, digest)

    companion object {
        private const val COPY_BLOCK_BYTES: Int = 16_384

        fun capture(
            referenceUri: String,
            borrowed: ByteArray,
            work: DetachedResourceWork,
            digestPasses: Int,
        ): OpaqueExternalResourceSnapshot {
            work.requireCapacity(borrowed.size, digestPasses)
            val owned = ByteArray(borrowed.size)
            var offset = 0
            while (offset < borrowed.size) {
                work.checkpoint()
                val end = offset + minOf(a = COPY_BLOCK_BYTES, b = borrowed.size - offset)
                borrowed.copyInto(
                    destination = owned,
                    destinationOffset = offset,
                    startIndex = offset,
                    endIndex = end,
                )
                offset = end
            }
            work.checkpoint()
            return OpaqueExternalResourceSnapshot(referenceUri, owned)
        }
    }
}
