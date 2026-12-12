package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Exception
import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.internal.signature.CauseHistory

private const val CAUSE_LIMIT: Int = 64

internal inline fun <T> responseNative(reason: TimestampResponseRejection, operation: () -> T): T =
    try {
        operation()
    } catch (failure: Asn1Exception) {
        responseFailure(failure, reason)
    } catch (failure: IllegalArgumentException) {
        responseFailure(failure, reason)
    }

/** Fatal errors/cancellation and owned structured failures survive native/domain wrappers. */
internal fun responseFailure(failure: Throwable, reason: TimestampResponseRejection): Nothing {
    val visited = CauseHistory(CAUSE_LIMIT)
    var current: Throwable? = failure
    var structured: TimestampResponseException? = null
    while (current != null) {
        if (!visited.enter(current)) {
            error("Native response failure cause chain is invalid.")
        }
        if (current is Error || current is CancellationException) throw current
        if (current is TimestampResponseException && structured == null) structured = current
        current = current.cause
    }
    if (structured != null) throw structured
    rejectResponse(reason)
}
