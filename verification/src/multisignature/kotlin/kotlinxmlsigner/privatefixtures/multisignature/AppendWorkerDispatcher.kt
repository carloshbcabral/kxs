package kotlinxmlsigner.privatefixtures.multisignature

import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher

/** Marks only this borrowed worker dispatcher; no global Main or provider is installed. */
internal class AppendWorkerDispatcher(private val delegate: CoroutineDispatcher) :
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
