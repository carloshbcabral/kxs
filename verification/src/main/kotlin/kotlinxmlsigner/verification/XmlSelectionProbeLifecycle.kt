package kotlinxmlsigner.verification

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.job
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork

/** Real child jobs, completed membership progress and concurrently live independent snapshots. */
internal object XmlSelectionProbeLifecycle {
    suspend fun cancel(vector: XmlSelectionVector): XmlSelectionProbeRow {
        return try {
            cancellation(vector)
        } catch (failure: CancellationException) {
            throw failure
        } catch (_: Exception) {
            failure(vector)
        }
    }

    private suspend fun cancellation(vector: XmlSelectionVector): XmlSelectionProbeRow =
        coroutineScope {
            check(vector.expected.outcome == "CANCELLED")
            check(
                vector.expected.hasCheckpointObservedAfterTraversalStarted &&
                    vector.expected.hasNoPartialOutput,
            )
            check(vector.assertions.operation.workerDispatcher == "OWNED_TEST_WORKER")
            val observed = AtomicBoolean()
            val published = AtomicBoolean()
            val completed = AtomicInteger()
            val operation = async {
                val gate =
                    XmlSelectionCancellationGate(
                        context = currentCoroutineContext(),
                        minimum = vector.assertions.operation.minimumCompletedVisits,
                    )
                val session =
                    XmlSelectionProbeSession.create(vector = vector, checkpoint = gate::checkpoint)
                session.transform()
                gate.arm(session.work)
                try {
                    session.write()
                    published.set(true)
                } finally {
                    observed.set(gate.hasObserved)
                    completed.set(gate.completed)
                }
            }
            operation.join()
            check(
                observed.get() &&
                    completed.get() >= vector.assertions.operation.minimumCompletedVisits,
            )
            check(operation.isCancelled && !published.get())
            XmlSelectionProbeRow(
                id = vector.id,
                status = "PASS",
                actualOutcome = "CANCELLED",
                observations =
                    listOf(
                        "completedMembershipProgressObserved",
                        "childJobCancellationPropagated",
                        "noOutputReturned",
                    ),
            )
        }

    suspend fun concurrent(vector: XmlSelectionVector): XmlSelectionProbeRow {
        return try {
            check(vector.expected.outcome == "ISOLATED_CONCURRENT_SELECTIONS")
            check(vector.expected.hasDifferentOwners && vector.expected.hasForeignKeysRejected)
            check(vector.assertions.operation.iterations > 0)
            repeat(vector.assertions.operation.iterations) { pair(vector) }
            XmlSelectionProbeRow(
                id = vector.id,
                status = "PASS",
                actualOutcome = "ISOLATED_CONCURRENT_SELECTIONS",
                observations =
                    listOf(
                        "twoPreparedSnapshotsCoexisted",
                        "distinctOwnersChecked",
                        "foreignKeysRejectedBothDirections",
                        "sameCanonicalBytesChecked",
                    ),
            )
        } catch (failure: CancellationException) {
            throw failure
        } catch (_: Exception) {
            failure(vector)
        }
    }

    private suspend fun pair(vector: XmlSelectionVector): Unit = coroutineScope {
        val firstReady = CompletableDeferred<Unit>()
        val secondReady = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val first = async {
            prepareConcurrent(vector = vector, ready = firstReady, release = release)
        }
        val second = async {
            prepareConcurrent(vector = vector, ready = secondReady, release = release)
        }
        firstReady.await()
        secondReady.await()
        release.complete(Unit)
        val left = first.await()
        val right = second.await()
        check(left.first.snapshot.documentKey != right.first.snapshot.documentKey)
        check(left.second !== right.second && left.second.contentEquals(right.second))
        check(
            left.second.contentEquals(checkNotNull(vector.expected.sameBytes).encodeToByteArray()),
        )
        foreign(first = left.first, second = right.first)
        foreign(first = right.first, second = left.first)
    }

    private suspend fun prepareConcurrent(
        vector: XmlSelectionVector,
        ready: CompletableDeferred<Unit>,
        release: CompletableDeferred<Unit>,
    ): Pair<XmlSelectionProbeSession, ByteArray> {
        val session =
            XmlSelectionProbeSession.create(vector = vector, context = currentCoroutineContext())
        ready.complete(Unit)
        release.await()
        session.transform()
        val bytes = session.write()
        XmlSelectionProbeChecks.assertions(session)
        return session to bytes
    }

    private fun foreign(first: XmlSelectionProbeSession, second: XmlSelectionProbeSession): Unit {
        var isRejected = false
        try {
            first.snapshot.record(checkNotNull(second.initial.targetKey))
        } catch (failure: XmlReferenceException) {
            check(failure.reason == XmlReferenceRejection.FOREIGN_SNAPSHOT)
            check(failure.cause == null && failure.suppressed.isEmpty())
            isRejected = true
        }
        check(isRejected)
    }

    private fun failure(vector: XmlSelectionVector): XmlSelectionProbeRow =
        XmlSelectionProbeRow(
            id = vector.id,
            status = "FAIL",
            actualOutcome = "LIFECYCLE_ASSERTION_FAILED",
        )
}

private class XmlSelectionCancellationGate(
    private val context: CoroutineContext,
    private val minimum: Int,
) {
    private var work: XmlSelectionWork? = null
    private var baseline: Int = 0
    var hasObserved: Boolean = false
        private set

    var completed: Int = 0
        private set

    fun arm(value: XmlSelectionWork): Unit {
        check(minimum > 0)
        work = value
        baseline = value.completedMembershipChecks
    }

    fun checkpoint(): Unit {
        context.ensureActive()
        val current = work ?: return
        completed = current.completedMembershipChecks - baseline
        if (completed >= minimum) {
            hasObserved = true
            context.job.cancel(
                CancellationException("The selection progress control canceled its child job."),
            )
            context.ensureActive()
        }
    }
}
