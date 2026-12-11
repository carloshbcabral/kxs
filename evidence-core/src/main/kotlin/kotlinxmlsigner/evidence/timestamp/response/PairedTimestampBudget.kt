package kotlinxmlsigner.evidence.timestamp.response

import java.util.concurrent.atomic.AtomicInteger

internal const val PAIRED_TIMESTAMP_WIRE_NODES: Int = 8_192
internal const val PAIRED_TIMESTAMP_CERTIFICATE_BYTES: Int = 131_072

/** Remaining native wire visits and candidate bytes across all authentications in one session. */
internal class PairedTimestampBudget(maximumNodes: Int, maximumCandidateBytes: Int) {
    private val nodes = AtomicInteger(maximumNodes)
    private val certificates = AtomicInteger(maximumCandidateBytes)

    init {
        require(maximumNodes in 0..PAIRED_TIMESTAMP_WIRE_NODES)
        require(maximumCandidateBytes in 0..PAIRED_TIMESTAMP_CERTIFICATE_BYTES)
    }

    fun visitNode(): Unit = debit(nodes, 1, TimestampResponseRejection.NODE_LIMIT)

    fun admitCertificate(size: Int): Unit =
        debit(certificates, size, TimestampResponseRejection.CERTIFICATE_LIMIT)

    private fun debit(counter: AtomicInteger, amount: Int, reason: TimestampResponseRejection) {
        check(amount >= 0)
        while (true) {
            val remaining = counter.get()
            if (amount > remaining) rejectResponse(reason)
            if (counter.compareAndSet(remaining, remaining - amount)) return
        }
    }
}
