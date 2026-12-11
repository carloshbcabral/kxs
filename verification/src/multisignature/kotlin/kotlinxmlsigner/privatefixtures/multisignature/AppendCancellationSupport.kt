package kotlinxmlsigner.privatefixtures.multisignature

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope

/** Join only the cancelled child; never replace Main or cancel the caller's surrounding scope. */
internal suspend fun appendCancelled(operation: suspend () -> Unit): Throwable? = coroutineScope {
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
