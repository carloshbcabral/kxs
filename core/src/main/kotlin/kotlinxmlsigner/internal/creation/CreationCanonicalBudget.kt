package kotlinxmlsigner.internal.creation

import java.security.PublicKey
import kotlinxmlsigner.internal.signature.SignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

/** Counts actual generation and final-verification inputs against one cumulative byte budget. */
internal class CreationCanonicalBudget(
    maximumBytes: Int,
    private val delegate: SignatureCrypto,
    private val checkpoint: () -> Unit,
) : SignatureCrypto {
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

    override fun verify(
        key: PublicKey,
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
