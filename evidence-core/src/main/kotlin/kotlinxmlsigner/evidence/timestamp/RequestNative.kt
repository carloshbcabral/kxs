package kotlinxmlsigner.evidence.timestamp

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Structure
import java.util.Collections
import java.util.IdentityHashMap
import kotlinx.coroutines.CancellationException

private const val NATIVE_CAUSE_LIMIT: Int = 64

internal inline fun <T> requestNative(
    reason: TimestampRequestRejection,
    operation: () -> T,
): T =
    try {
        operation()
    } catch (failure: Asn1Exception) {
        rejectNativeFailure(failure, reason)
    } catch (failure: IllegalArgumentException) {
        rejectNativeFailure(failure, reason)
    }

/** Native wrappers must not turn fatal errors or coroutine cancellation into malformed input. */
private fun rejectNativeFailure(
    failure: Throwable,
    reason: TimestampRequestRejection,
): Nothing {
    val visited = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
    var current: Throwable? = failure
    var structured: TimestampRequestException? = null
    while (current != null) {
        if (!visited.add(current) || visited.size > NATIVE_CAUSE_LIMIT) {
            error("Native request failure cause chain is invalid.")
        }
        if (current is Error || current is CancellationException) throw current
        if (current is TimestampRequestException && structured == null) structured = current
        current = current.cause
    }
    if (structured != null) throw structured
    rejectRequest(reason)
}

/** Bounds the actual wire tree; an opaque primitive OCTET STRING has no request-schema children. */
internal object RequestModelDepth {
    private data class Frame(val element: Asn1Element, val depth: Int)

    fun check(element: Asn1Element, limits: TimestampRequestLimits, checkpoint: () -> Unit) {
        val pending = ArrayDeque<Frame>()
        pending.addLast(Frame(element, depth = 1))
        while (pending.isNotEmpty()) {
            checkpoint()
            val frame = pending.removeLast()
            if (frame.depth > limits.maxDepth) {
                rejectRequest(TimestampRequestRejection.DEPTH_LIMIT)
            }
            val structure = frame.element
            if (structure is Asn1Structure) {
                for (child in structure.children) {
                    checkpoint()
                    pending.addLast(Frame(child, frame.depth + 1))
                }
            }
        }
    }
}
