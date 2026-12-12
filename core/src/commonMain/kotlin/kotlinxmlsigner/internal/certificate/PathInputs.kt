package kotlinxmlsigner.internal.certificate

import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlinx.coroutines.ensureActive

private const val MAX_ENTRIES = 8
private const val TOTAL_BYTES = 131_072

/** Check cancellation while copying, without invoking a caller checkpoint on borrowed data. */
internal class PathInputs(
    signer: ByteArray,
    path: List<ByteArray>,
    anchors: List<ByteArray>,
    caller: CoroutineContext = EmptyCoroutineContext,
) {
    private var remaining = TOTAL_BYTES
    private val leaf = captureSigner(signer)
    val certificates = capture(path, caller)
    val trusted = capture(anchors, caller)

    fun check() {
        if (certificates.isEmpty()) rejectPath(CertificatePathStatus.EMPTY_PATH)
        if (trusted.isEmpty()) rejectPath(CertificatePathStatus.NO_ANCHORS)
        if (!certificates.first().contentEquals(leaf)) {
            rejectPath(CertificatePathStatus.LEAF_MISMATCH)
        }
        if (duplicates(certificates)) rejectPath(CertificatePathStatus.DUPLICATE_PATH_CERTIFICATE)
        if (duplicates(trusted)) rejectPath(CertificatePathStatus.DUPLICATE_ANCHOR)
        if (trusted.any { it.contentEquals(leaf) }) rejectPath(CertificatePathStatus.LEAF_AS_ANCHOR)
        if (certificates.any { item -> trusted.any { it.contentEquals(item) } }) {
            rejectPath(CertificatePathStatus.ANCHOR_IN_PATH)
        }
    }

    private fun captureSigner(signer: ByteArray): ByteArray {
        if (signer.size !in 1..SignedCertificate.MAX_BYTES) {
            rejectPath(CertificatePathStatus.INPUT_LIMIT)
        }
        return signer.copyOf()
    }

    private fun capture(values: List<ByteArray>, caller: CoroutineContext): List<ByteArray> {
        caller.ensureActive()
        val count = values.size
        caller.ensureActive()
        if (count !in 0..MAX_ENTRIES) rejectPath(CertificatePathStatus.INPUT_LIMIT)
        val result = ArrayList<ByteArray>(count)
        val entries = values.iterator()
        caller.ensureActive()
        while (entries.hasNext()) {
            caller.ensureActive()
            val item = entries.next()
            caller.ensureActive()
            if (
                result.size == count ||
                    item.size !in 1..SignedCertificate.MAX_BYTES ||
                    item.size > remaining
            ) {
                rejectPath(CertificatePathStatus.INPUT_LIMIT)
            }
            remaining -= item.size
            result.add(item.copyOf())
            caller.ensureActive()
        }
        caller.ensureActive()
        if (result.size != count) rejectPath(CertificatePathStatus.INPUT_LIMIT)
        return result
    }

    private fun duplicates(values: List<ByteArray>): Boolean =
        values.indices.any { end ->
            (0 until end).any { values[it].contentEquals(values[end]) }
        }
}
