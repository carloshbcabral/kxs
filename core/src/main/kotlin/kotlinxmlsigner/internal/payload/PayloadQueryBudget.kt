package kotlinxmlsigner.internal.payload

import kotlinxmlsigner.XmlPayloadReadException
import kotlinxmlsigner.XmlSignatureReceiptRejection

private const val READ_TEXT_CHUNK: Int = 1_024

/** Mutable counters belong to one read only; no counter or text builder is retained by the view. */
internal class PayloadQueryBudget(maximumWork: Int, private val checkpoint: () -> Unit) {
    private var remainingWork: Long = maximumWork.toLong()

    init {
        require(maximumWork >= 0) { "Query work must be non-negative." }
    }

    internal fun step(count: Long = 1L): Unit {
        checkpoint()
        require(count >= 0L) { "Query work count must be non-negative." }
        if (count > remainingWork) rejectPayloadRead(XmlSignatureReceiptRejection.WORK_LIMIT)
        remainingWork -= count
    }

    internal fun appendText(target: StringBuilder, value: String, maximumText: Int): Unit {
        step()
        if (value.length > maximumText - target.length) {
            rejectPayloadRead(XmlSignatureReceiptRejection.TEXT_LIMIT)
        }
        var offset = 0
        while (offset < value.length) {
            val end =
                minOf(a = value.length.toLong(), b = offset.toLong() + READ_TEXT_CHUNK).toInt()
            step((end - offset).toLong())
            target.append(value, offset, end)
            offset = end
        }
    }
}

internal fun rejectPayloadRead(reason: XmlSignatureReceiptRejection): Nothing =
    throw XmlPayloadReadException(reason)
