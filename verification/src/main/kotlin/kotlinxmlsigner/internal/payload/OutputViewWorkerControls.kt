package kotlinxmlsigner.internal.payload

import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlPayloadComments

private class OutputWorkerMarker(private val delegate: CoroutineDispatcher) :
    CoroutineDispatcher() {
    val executions: AtomicInteger = AtomicInteger()
    val wrongThread: AtomicInteger = AtomicInteger()

    override fun isDispatchNeeded(context: CoroutineContext): Boolean = true

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        delegate.dispatch(context) {
            executions.incrementAndGet()
            if (!Thread.currentThread().name.startsWith("ov-worker")) wrongThread.incrementAndGet()
            block.run()
        }
    }
}

/** Shared query sequence; an Android wrapper must separately prove real Looper Main identity. */
internal suspend fun exerciseOutputWorkerQueries(
    worker: CoroutineDispatcher,
    assertCaller: () -> Unit,
): Int {
    val marker = OutputWorkerMarker(worker)
    val fixture = withContext(worker) { outputFixture(OutputFixture.FOREIGN) }
    val view = fixture.view(comments = XmlPayloadComments.REQUIRE, worker = marker)
    val frame = checkNotNull(view.enclosingXmlContext())
    val queries: List<suspend () -> Unit> =
        listOf(
            { check(view.attributes().size == 1) },
            { check(view.content().size == 4) },
            { check(view.canonicalNamespace("xml")?.canonicalValue == OV_XML_URI) },
            { check(view.canonicalNamespaces().size == 2) },
            { checkNotNull(view.enclosingXmlContext()) },
            { check(frame.attributes().single().canonicalValue == "en") },
            { check(frame.enclosing() == null) },
        )
    for (query in queries) {
        assertCaller()
        val before = marker.executions.get()
        query()
        check(marker.executions.get() > before)
        check(marker.wrongThread.get() == 0)
        assertCaller()
    }
    return queries.size
}

internal suspend fun ovHostWorkerSubcontrol(): Int {
    Executors.newSingleThreadExecutor { task -> Thread(task, "ov-worker-host") }
        .asCoroutineDispatcher()
        .use { worker ->
            Executors.newSingleThreadExecutor { task -> Thread(task, "ov-caller-host") }
                .asCoroutineDispatcher()
                .use { caller ->
                    return withContext(caller) {
                        exerciseOutputWorkerQueries(worker) {
                            check(Thread.currentThread().name == "ov-caller-host")
                        }
                    }
                }
        }
}
