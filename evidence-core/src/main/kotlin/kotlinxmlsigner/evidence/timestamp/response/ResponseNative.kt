package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Exception
import java.security.GeneralSecurityException
import java.util.Collections
import java.util.IdentityHashMap
import kotlinx.coroutines.CancellationException

private const val CAUSE_LIMIT: Int = 64

internal inline fun <T> responseNative(reason: TimestampResponseRejection, operation: () -> T): T =
    try {
        operation()
    } catch (failure: Asn1Exception) {
        responseFailure(failure, reason)
    } catch (failure: IllegalArgumentException) {
        responseFailure(failure, reason)
    }

internal inline fun <T> responseSecurity(
    reason: TimestampResponseRejection,
    operation: () -> T,
): T =
    try {
        operation()
    } catch (failure: GeneralSecurityException) {
        responseFailure(failure, reason)
    }

/** Fatal errors/cancellation and owned structured failures survive native/domain wrappers. */
internal fun responseFailure(failure: Throwable, reason: TimestampResponseRejection): Nothing {
    val visited = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
    var current: Throwable? = failure
    var structured: TimestampResponseException? = null
    while (current != null) {
        if (!visited.add(current) || visited.size > CAUSE_LIMIT) {
            error("Native response failure cause chain is invalid.")
        }
        if (current is Error || current is CancellationException) throw current
        if (current is TimestampResponseException && structured == null) structured = current
        current = current.cause
    }
    if (structured != null) throw structured
    rejectResponse(reason)
}
