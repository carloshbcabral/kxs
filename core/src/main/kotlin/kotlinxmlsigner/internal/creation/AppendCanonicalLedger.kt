package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.internal.signature.CreationOperations
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

/** One checked Long ledger; phase-local writers receive only the remaining unspent allowance. */
internal class AppendCanonicalLedger<K : Any>(
    maximumBytes: Int,
    private val delegate: CreationOperations<K>,
    private val checkpoint: () -> Unit,
) : CreationOperations<K> {
    private val maximum = maximumBytes.toLong()
    var spent: Long = 0L
        private set

    private var reservedNew = 0L
    private var reservedOld = 0L
    private var phase = AppendCanonicalPhase.PREPARATION
    private var capturedSignedInfo: ByteArray? = null

    val allowance: Int
        get() {
            val available =
                when (phase) {
                    AppendCanonicalPhase.PREPARATION -> maximum - spent
                    AppendCanonicalPhase.NEW -> reservedNew
                    AppendCanonicalPhase.OLD -> reservedOld
                    AppendCanonicalPhase.COMPLETE -> 0L
                }
            if (available < 0L || available > Int.MAX_VALUE.toLong()) {
                rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
            }
            return available.toInt()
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
        capturedSignedInfo = signedInfo.copyOf()
        checkpoint()
        return delegate.verify(
            key = key,
            signedInfo = signedInfo,
            signatureValue = signatureValue,
            method = method,
        )
    }

    fun charge(bytes: ByteArray) {
        checkpoint()
        val count = bytes.size.toLong()
        if (count > allowance.toLong() || count > maximum - spent) {
            rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
        }
        spent += count
        when (phase) {
            AppendCanonicalPhase.NEW -> reservedNew -= count
            AppendCanonicalPhase.OLD -> reservedOld -= count
            AppendCanonicalPhase.PREPARATION -> Unit
            AppendCanonicalPhase.COMPLETE ->
                rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
        }
        checkpoint()
    }

    fun takeSignedInfo(): ByteArray {
        checkpoint()
        val result =
            capturedSignedInfo ?: rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        capturedSignedInfo = null
        return result
    }

    fun reserve(newBytes: Long, oldBytes: Long) {
        checkpoint()
        if (phase != AppendCanonicalPhase.PREPARATION || newBytes < 0L || oldBytes < 0L) {
            rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
        }
        val remaining = maximum - spent
        if (newBytes > remaining || oldBytes > remaining - newBytes) {
            rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
        }
        reservedNew = newBytes
        reservedOld = oldBytes
        phase = AppendCanonicalPhase.NEW
    }

    fun finishNew() {
        checkpoint()
        if (phase != AppendCanonicalPhase.NEW || reservedNew != 0L) {
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
        phase = AppendCanonicalPhase.OLD
    }

    fun finishOld() {
        checkpoint()
        if (phase != AppendCanonicalPhase.OLD || reservedOld != 0L) {
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
        phase = AppendCanonicalPhase.COMPLETE
    }
}

private enum class AppendCanonicalPhase {
    PREPARATION,
    NEW,
    OLD,
    COMPLETE,
}
