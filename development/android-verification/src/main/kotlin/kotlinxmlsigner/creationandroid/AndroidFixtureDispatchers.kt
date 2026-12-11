package kotlinxmlsigner.creationandroid

import android.os.Handler
import android.os.Looper
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher

/** Same SDK Handler dispatch pattern as the existing qualified Android harness. */
internal class KeystoreFixtureMainDispatcher : CoroutineDispatcher() {
    private val handler: Handler = Handler(Looper.getMainLooper())

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit {
        check(handler.post(block)) { "Main rejected a fixture continuation." }
    }
}

/** Observes only dispatched blocks, not transitive purity or interruption of provider calls. */
internal class KeystoreFixtureWorkerCounter(private val delegate: CoroutineDispatcher) :
    CoroutineDispatcher() {
    val executions: AtomicInteger = AtomicInteger()

    override fun isDispatchNeeded(context: CoroutineContext): Boolean = true

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit {
        delegate.dispatch(context) {
            check(Looper.myLooper() != Looper.getMainLooper())
            executions.incrementAndGet()
            block.run()
        }
    }
}
