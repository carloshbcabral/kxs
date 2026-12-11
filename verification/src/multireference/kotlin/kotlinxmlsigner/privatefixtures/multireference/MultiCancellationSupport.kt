package kotlinxmlsigner.privatefixtures.multireference

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope

/** Child cancellation is joined without cancelling or replacing the caller's Main scope. */
internal suspend fun multiCancelled(operation: suspend () -> Unit): Throwable? = coroutineScope {
    val returned = AtomicBoolean()
    val completion = AtomicReference<Throwable?>()
    val child = async {
        operation()
        returned.set(true)
    }
    child.invokeOnCompletion { cause -> completion.set(cause) }
    child.join()
    check(child.isCancelled && !returned.get())
    completion.get()
}
