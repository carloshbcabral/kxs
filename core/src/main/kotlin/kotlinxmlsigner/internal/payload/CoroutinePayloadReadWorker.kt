package kotlinxmlsigner.internal.payload

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/** Owns no dispatcher, scope or job. Capture the context only for the duration of this query. */
internal class CoroutinePayloadReadWorker(private val dispatcher: CoroutineDispatcher) :
    PayloadReadWorker {
    override suspend fun <T> execute(operation: (checkpoint: () -> Unit) -> T): T =
        withContext(dispatcher) {
            val callerContext = currentCoroutineContext()
            operation { callerContext.ensureActive() }
        }
}
