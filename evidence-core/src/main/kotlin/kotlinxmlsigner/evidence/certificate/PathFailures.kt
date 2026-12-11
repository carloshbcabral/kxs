package kotlinxmlsigner.evidence.certificate

import java.util.Collections
import java.util.IdentityHashMap
import kotlinx.coroutines.CancellationException

private const val MAX_FAILURE_CAUSES = 64

/** Native wrappers cannot transform fatal errors or cancellation into a path result. */
internal fun preserveFatal(failure: Throwable) {
    val seen = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
    var current: Throwable? = failure
    while (current != null) {
        if (!seen.add(current) || seen.size > MAX_FAILURE_CAUSES) {
            error("Platform path failure has an invalid cause chain.")
        }
        if (current is Error || current is CancellationException) throw current
        current = current.cause
    }
}
