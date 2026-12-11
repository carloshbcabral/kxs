package kotlinxmlsigner.privatefixtures.multireference

import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher

/** Observes only this borrowed dispatcher, with no global thread/provider replacement. */
internal class MultiWorkerDispatcher(private val delegate: CoroutineDispatcher) :
    CoroutineDispatcher() {
    private val active = ThreadLocal.withInitial { false }
    val dispatches: AtomicInteger = AtomicInteger()

    fun isCurrent(): Boolean = checkNotNull(active.get())

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit =
        delegate.dispatch(context) {
            val previous = active.get()
            active.set(true)
            dispatches.incrementAndGet()
            try {
                block.run()
            } finally {
                active.set(previous)
            }
        }
}
