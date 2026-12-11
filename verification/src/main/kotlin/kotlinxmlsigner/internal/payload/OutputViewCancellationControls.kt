package kotlinxmlsigner.internal.payload

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.job
import kotlinxmlsigner.XmlPayloadComments

internal suspend fun ovQueryCancellation() {
    val view = outputFixture(OutputFixture.FOREIGN).view(comments = XmlPayloadComments.REQUIRE)
    val frame = checkNotNull(view.enclosingXmlContext())
    val queries: List<suspend () -> Unit> =
        listOf(
            { view.attributes() },
            { view.content() },
            { view.canonicalNamespace("xml") },
            { view.canonicalNamespaces() },
            { view.enclosingXmlContext() },
            { frame.attributes() },
            { frame.enclosing() },
        )
    for (query in queries) preCancelledOutputQuery(query)
    for (phase in QueryCancellationPhase.entries) cancelInsideOutputPhase(phase)
}

// Intentionally observe CE from the owned test child through await, not caller cancellation.
// Revisit this local exception if this function is reused outside this cancellation fixture.
@Suppress("SuspendFunSwallowedCancellation")
private suspend fun preCancelledOutputQuery(query: suspend () -> Unit): Unit = coroutineScope {
    var isInvokedAfterCancellation = false
    var isPublished = false
    val operation = async {
        currentCoroutineContext()
            .job
            .cancel(CancellationException("Controlled pre-query cancellation."))
        isInvokedAfterCancellation = true
        query()
        isPublished = true
    }
    var isCancelledObserved = false
    try {
        operation.await()
    } catch (_: CancellationException) {
        currentCoroutineContext().ensureActive()
        check(operation.isCancelled)
        isCancelledObserved = true
    }
    check(isCancelledObserved && isInvokedAfterCancellation && !isPublished)
}

private const val OV_PATH_CANCELLATION_CHECKPOINT: Int = 4
private const val OV_ATTRIBUTE_CANCELLATION_CHECKPOINT: Int = 8
private const val OV_TEXT_CANCELLATION_CHECKPOINT: Int = 7

private enum class QueryCancellationPhase(val fixture: OutputFixture, val cancelAtCheckpoint: Int) {
    PATH(OutputFixture.DEEP_70, OV_PATH_CANCELLATION_CHECKPOINT),
    ATTRIBUTE_LIST(OutputFixture.ATTRIBUTES, OV_ATTRIBUTE_CANCELLATION_CHECKPOINT),
    TEXT(OutputFixture.TINY_TEXT, OV_TEXT_CANCELLATION_CHECKPOINT),
}

// This fixture observes the deliberately cancelled child, then asserts exact checkpoint work and
// no published value. Caller cancellation is checked immediately in the catch; review on reuse.
@Suppress("SuspendFunSwallowedCancellation")
private suspend fun cancelInsideOutputPhase(phase: QueryCancellationPhase): Unit = coroutineScope {
    val fixture = outputFixture(phase.fixture)
    val reads = fixture.reads()
    var checkpoints = 0
    var isPublished = false
    val operation = async {
        val caller = currentCoroutineContext()
        reads.read {
            // Exercise the exact production reader with an observable test-only work checkpoint.
            val work =
                PayloadQueryBudget(4_000_000) {
                    caller.ensureActive()
                    checkpoints++
                    if (checkpoints == phase.cancelAtCheckpoint) {
                        caller.job.cancel(
                            CancellationException("Controlled query-phase cancellation."),
                        )
                        caller.ensureActive()
                    }
                }
            when (phase) {
                QueryCancellationPhase.PATH -> reads.location(fixture.target, work)
                QueryCancellationPhase.ATTRIBUTE_LIST ->
                    reads.attributes(fixture.projected.attributes, work)
                QueryCancellationPhase.TEXT -> reads.content(fixture.projected.children, work)
            }
            Unit
        }
        isPublished = true
    }
    var isCancelledObserved = false
    try {
        operation.await()
    } catch (_: CancellationException) {
        currentCoroutineContext().ensureActive()
        check(operation.isCancelled)
        isCancelledObserved = true
    }
    check(isCancelledObserved && checkpoints == phase.cancelAtCheckpoint && !isPublished)
}
