package kotlinxmlsigner.internal.certificate

private const val MAX_ENTRIES = 8
private const val TOTAL_BYTES = 131_072

/** All references and bytes are captured before any caller checkpoint. */
internal class PathInputs(signer: ByteArray, path: List<ByteArray>, anchors: List<ByteArray>) {
    private var remaining = TOTAL_BYTES
    private val leaf = captureSigner(signer)
    val certificates = capture(path)
    val trusted = capture(anchors)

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

    private fun capture(values: List<ByteArray>): List<ByteArray> {
        val count = values.size
        if (count !in 0..MAX_ENTRIES) rejectPath(CertificatePathStatus.INPUT_LIMIT)
        val result = ArrayList<ByteArray>(count)
        for (item in values) {
            if (
                result.size == count ||
                    item.size !in 1..SignedCertificate.MAX_BYTES ||
                    item.size > remaining
            ) {
                rejectPath(CertificatePathStatus.INPUT_LIMIT)
            }
            remaining -= item.size
            result.add(item.copyOf())
        }
        if (result.size != count) rejectPath(CertificatePathStatus.INPUT_LIMIT)
        return result
    }

    private fun duplicates(values: List<ByteArray>): Boolean =
        values.indices.any { end ->
            (0 until end).any { values[it].contentEquals(values[end]) }
        }
}
