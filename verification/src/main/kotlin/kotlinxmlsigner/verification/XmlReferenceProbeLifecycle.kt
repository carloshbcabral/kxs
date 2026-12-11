package kotlinxmlsigner.verification

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.job
import kotlinx.coroutines.supervisorScope
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot

private data class XmlReferenceCancellationState(
    val isTriggered: AtomicBoolean = AtomicBoolean(),
    val isPublished: AtomicBoolean = AtomicBoolean(),
    val observedProgress: AtomicInteger = AtomicInteger(),
    val completionCause: CompletableDeferred<Throwable?> = CompletableDeferred(),
)

internal object XmlReferenceProbeLifecycle {
    suspend fun cancellation(
        vector: XmlReferenceVector,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ) = supervisorScope {
        val evidence = XmlReferenceCancellationState()
        val operation = async(dispatcher) { runCancellable(vector, evidence) }
        operation.invokeOnCompletion { cause -> evidence.completionCause.complete(cause) }
        operation.join()
        currentCoroutineContext().ensureActive()
        requireCancellationCause(
            checkNotNull(evidence.completionCause.await()) {
                "The controlled child did not fail by cancellation."
            },
        )
        val hasRealProgress = evidence.isTriggered.get() && evidence.observedProgress.get() > 0
        check(operation.isCancelled && hasRealProgress) {
            "Cancellation was not observed after actual indexing or percent-byte processing."
        }
        check(!evidence.isPublished.get()) {
            "Cancellation returned a partial snapshot or selection."
        }
    }

    private fun requireCancellationCause(cause: Throwable) {
        try {
            throw cause
        } catch (_: CancellationException) {
            // This synchronous assertion consumes only the explicitly expected child cancellation.
            return
        }
    }

    private suspend fun runCancellable(
        vector: XmlReferenceVector,
        evidence: XmlReferenceCancellationState,
    ) {
        val context = currentCoroutineContext()
        val holder = arrayOfNulls<XmlSelectionWork>(1)
        val work =
            XmlReferenceProbeSessions.work(vector) {
                val active = checkNotNull(holder[0])
                val progress =
                    if (vector.id == "R061") {
                        active.processedIdClaims
                    } else {
                        active.decodedPercentTriplets
                    }
                if (progress > 0) {
                    evidence.observedProgress.set(progress)
                    evidence.isTriggered.set(true)
                    context.job.cancel()
                }
                context.ensureActive()
            }
        holder[0] = work
        val snapshot =
            XmlSnapshot.prepare(
                xml = vector.input.xml,
                idPolicy = XmlReferenceProbeSessions.policy(vector, work),
                work = work,
            )
        if (vector.id == "R061") evidence.isPublished.set(true)
        XmlReferenceSelection.resolve(
            snapshot = snapshot,
            present = vector.input.isReferencePresent,
            value = vector.input.uri,
            work = work,
        )
        evidence.isPublished.set(true)
    }

    suspend fun concurrency(
        vector: XmlReferenceVector,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ) = supervisorScope {
        check(vector.operations.concurrency == 2) { "The frozen concurrent workload changed." }
        val sessions =
            List(vector.operations.concurrency) {
                    async(dispatcher) {
                        val session =
                            XmlReferenceProbeSessions.prepare(vector, currentCoroutineContext())
                        val target = checkNotNull(session.selection.targetKey)
                        check(
                            target == session.snapshot.rootKey &&
                                session.snapshot.findId("a") == target,
                        ) {
                            "Concurrent source selection lost its exact target."
                        }
                        check(session.selection.contains(target, session.work)) {
                            "Concurrent target was excluded."
                        }
                        session
                    }
                }
                .awaitAll()
        check(sessions[0].selection.targetKey != sessions[1].selection.targetKey) {
            "Separate concurrent parses reused an owner identity."
        }
        XmlReferenceProbeIdentity.requireForeign(first = sessions[0], second = sessions[1])
        XmlReferenceProbeIdentity.requireForeign(first = sessions[1], second = sessions[0])
    }
}
