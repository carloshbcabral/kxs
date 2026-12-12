package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.internal.signature.CreationOperations
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

/** Counts actual generation and final-verification inputs against one cumulative byte budget. */
internal class CreationCanonicalBudget<K : Any>(
    maximumBytes: Int,
    private val delegate: CreationOperations<K>,
    private val checkpoint: () -> Unit,
) : CreationOperations<K> {
    var remainingBytes: Int = maximumBytes
        private set

    fun charge(bytes: ByteArray) {
        checkpoint()
        if (bytes.size > remainingBytes) {
            rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
        }
        remainingBytes -= bytes.size
    }

    override fun digest(canonicalBytes: ByteArray): ByteArray {
        charge(canonicalBytes)
        return delegate.digest(canonicalBytes)
    }

    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean {
        charge(canonicalBytes)
        return delegate.matchesDigest(canonicalBytes, expected)
    }

    override fun verify(
        key: K,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        charge(signedInfo)
        return delegate.verify(
            key = key,
            signedInfo = signedInfo,
            signatureValue = signatureValue,
            method = method,
        )
    }
}
