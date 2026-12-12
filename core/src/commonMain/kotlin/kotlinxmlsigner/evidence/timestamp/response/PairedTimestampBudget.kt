package kotlinxmlsigner.evidence.timestamp.response

import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi

internal const val PAIRED_TIMESTAMP_WIRE_NODES: Int = 8_192
internal const val PAIRED_TIMESTAMP_CERTIFICATE_BYTES: Int = 131_072

/** Remaining native wire visits and candidate bytes across all authentications in one session. */
@OptIn(ExperimentalAtomicApi::class)
internal class PairedTimestampBudget(maximumNodes: Int, maximumCandidateBytes: Int) {
    private val nodes = AtomicInt(maximumNodes)
    private val certificates = AtomicInt(maximumCandidateBytes)

    init {
        require(maximumNodes in 0..PAIRED_TIMESTAMP_WIRE_NODES)
        require(maximumCandidateBytes in 0..PAIRED_TIMESTAMP_CERTIFICATE_BYTES)
    }

    fun visitNode(): Unit = debit(nodes, 1, TimestampResponseRejection.NODE_LIMIT)

    fun admitCertificate(size: Int): Unit =
        debit(certificates, size, TimestampResponseRejection.CERTIFICATE_LIMIT)

    private fun debit(counter: AtomicInt, amount: Int, reason: TimestampResponseRejection) {
        check(amount >= 0)
        while (true) {
            val remaining = counter.load()
            if (amount > remaining) rejectResponse(reason)
            if (counter.compareAndSet(expectedValue = remaining, newValue = remaining - amount)) {
                return
            }
        }
    }
}
