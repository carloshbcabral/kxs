package kotlinxmlsigner.verification.certificate

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.coroutines.CoroutineContext
import kotlin.time.Instant
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withTimeout
import kotlinxmlsigner.evidence.certificate.OfflinePathResult
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.OfflineTimestampPathAssessor
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequest
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator

internal val offlinePathLifecycleManifest: String =
    listOf(
            "P057.snapshot-path\tPATH_SNAPSHOT_RETAINED",
            "P058.snapshot-anchors\tANCHOR_SNAPSHOT_RETAINED",
            "P060.same-assessor-concurrent\tINDEPENDENT_ACCEPTED_AND_EXPIRED",
            "P061.pre-cancelled-caller\tCANCELLED_BEFORE_INPUT_ACCESS",
            "P062.cancel-in-capture\tCANCELLED_AT_CAPTURE_CHECKPOINT",
            "P062.cancel-queued-worker\tCANCELLED_WITH_WORKER_QUEUED",
            "P063.worker-handoff\tWORKER_DISPATCH_AND_CALLER_RESUMPTION",
        )
        .joinToString("\n", postfix = "\n")

/** The worker must support two simultaneous dispatches. The caller may be Android Main. */
internal suspend fun runOfflinePathLifecycleProbe(
    publicCorpus: Map<String, ByteArray>,
    worker: CoroutineDispatcher,
): String =
    withTimeout(PROBE_TIMEOUT_MS) {
        val material = LifecycleMaterial.authenticate(publicCorpus)
        checkSnapshot(material, worker, mutatePath = true)
        checkSnapshot(material, worker, mutatePath = false)
        checkConcurrent(material, worker)
        checkCaptureCancellation(material, worker, beforeCapture = true)
        checkCaptureCancellation(material, worker, beforeCapture = false)
        checkQueuedCancellation(material, worker)
        checkWorkerHandoff(material, worker)
        offlinePathLifecycleManifest
    }

private suspend fun checkSnapshot(
    material: LifecycleMaterial,
    worker: CoroutineDispatcher,
    mutatePath: Boolean,
): Unit = supervisorScope {
    val gate = WorkerGate(worker)
    val assessor = OfflineTimestampPathAssessor(gate)
    val path = material.path()
    val anchors = material.anchors()
    val pending =
        async(start = CoroutineStart.UNDISPATCHED) {
            material.assess(assessor, path, anchors)
        }
    val captured = gate.take()
    check(!pending.isCompleted)
    val selected = if (mutatePath) path else anchors
    selected.forEach { bytes -> bytes.fill(0) }
    selected.clear()
    selected.add(byteArrayOf(0))
    gate.release(captured)
    material.checkAccepted(pending.await())
}

private suspend fun checkConcurrent(
    material: LifecycleMaterial,
    worker: CoroutineDispatcher,
): Unit = supervisorScope {
    val gate = WorkerGate(worker)
    val assessor = OfflineTimestampPathAssessor(gate)
    val valid = async(start = CoroutineStart.UNDISPATCHED) { material.assess(assessor) }
    val expired =
        async(start = CoroutineStart.UNDISPATCHED) {
            material.assess(assessor, date = EXPIRED_DATE)
        }
    val first = gate.take()
    val second = gate.take()
    check(!valid.isCompleted && !expired.isCompleted)
    val bothWorkers = CountDownLatch(2)
    val overlap = {
        bothWorkers.countDown()
        check(bothWorkers.await(WORKER_TIMEOUT_SECONDS, TimeUnit.SECONDS))
    }
    gate.release(first, overlap)
    gate.release(second, overlap)
    material.checkAccepted(valid.await())
    val rejection = expired.await()
    check(rejection.path == OfflinePathStatus.EXPIRED_AT_CALLER_DATE)
    check(rejection.validationTime == EXPIRED_DATE && rejection.acceptedAnchorDer == null)
    check(rejection.responseDer.contentEquals(material.authenticated.responseDer))
}

private suspend fun checkCaptureCancellation(
    material: LifecycleMaterial,
    worker: CoroutineDispatcher,
    beforeCapture: Boolean,
): Unit = supervisorScope {
    val gate = WorkerGate(worker)
    val assessor = OfflineTimestampPathAssessor(gate)
    val marker = CancellationException("Lifecycle capture cancellation marker.")
    var accesses = 0
    var hasAssessmentReturned = false
    val pending =
        async(start = CoroutineStart.UNDISPATCHED) {
            val current = currentCoroutineContext().job
            val path =
                object : AbstractList<ByteArray>() {
                    override val size: Int
                        get() {
                            check(!beforeCapture) { "A pre-cancelled call inspected its inputs." }
                            return 2
                        }

                    override fun get(index: Int): ByteArray {
                        check(index == 0) { "Input iteration continued after cancellation." }
                        accesses++
                        current.cancel(marker)
                        return material.authenticated.signerCertificateDer
                    }
                }
            if (beforeCapture) current.cancel(marker)
            material.assess(assessor, path = path)
            hasAssessmentReturned = true
        }
    checkCancelled(pending, marker)
    check(accesses == if (beforeCapture) 0 else 1)
    check(!hasAssessmentReturned && gate.isUndispatched())
}

private suspend fun checkQueuedCancellation(
    material: LifecycleMaterial,
    worker: CoroutineDispatcher,
): Unit = supervisorScope {
    val gate = WorkerGate(worker)
    val assessor = OfflineTimestampPathAssessor(gate)
    val marker = CancellationException("Lifecycle queued cancellation marker.")
    var hasAssessmentReturned = false
    val pending =
        async(start = CoroutineStart.UNDISPATCHED) {
            material.assess(assessor)
            hasAssessmentReturned = true
        }
    val captured = gate.take()
    check(!pending.isCompleted)
    pending.cancel(marker)
    gate.release(captured)
    checkCancelled(pending, marker)
    check(!hasAssessmentReturned)
}

private suspend fun checkWorkerHandoff(
    material: LifecycleMaterial,
    worker: CoroutineDispatcher,
): Unit = supervisorScope {
    val caller = Thread.currentThread()
    val gate = WorkerGate(worker)
    val assessor = OfflineTimestampPathAssessor(gate)
    val pending =
        async(start = CoroutineStart.UNDISPATCHED) {
            check(Thread.currentThread() === caller)
            val result = material.assess(assessor)
            check(Thread.currentThread() === caller)
            result
        }
    val captured = gate.take()
    check(!pending.isCompleted)
    gate.release(captured) { check(Thread.currentThread() !== caller) }
    material.checkAccepted(pending.await())
}

private suspend fun checkCancelled(pending: Deferred<Unit>, marker: CancellationException) {
    val completion = CompletableDeferred<Throwable?>()
    val observer = pending.invokeOnCompletion { cause -> completion.complete(cause) }
    try {
        pending.join()
        val failure = completion.await()
        check(failure is CancellationException && (failure === marker || failure.cause === marker))
    } finally {
        observer.dispose()
    }
}

private const val PROBE_TIMEOUT_MS = 20_000L
private const val WORKER_TIMEOUT_SECONDS = 5L
private val ACCEPTED_DATE: Instant = Instant.parse("2026-06-01T00:00:00Z")
private val EXPIRED_DATE: Instant = Instant.parse("2070-01-01T00:00:00Z")

private class WorkerGate(private val worker: CoroutineDispatcher) : CoroutineDispatcher() {
    private val queue = Channel<Dispatch>(capacity = 2)

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        check(queue.trySend(Dispatch(context, block)).isSuccess)
    }

    suspend fun take(): Dispatch = queue.receive()

    fun isUndispatched(): Boolean = queue.tryReceive().isFailure

    fun release(task: Dispatch, beforeRun: () -> Unit = {}) {
        worker.dispatch(task.context) {
            try {
                beforeRun()
            } catch (failure: IllegalStateException) {
                task.context.job.cancel(
                    CancellationException("Worker observation failed.", failure),
                )
            }
            task.block.run()
        }
    }

    data class Dispatch(val context: CoroutineContext, val block: Runnable)
}

private class LifecycleMaterial(
    val authenticated: AuthenticatedTimestampResponse,
    private val intermediate: ByteArray,
    private val root: ByteArray,
) {
    fun path(): MutableList<ByteArray> =
        mutableListOf(authenticated.signerCertificateDer, intermediate.copyOf())

    fun anchors(): MutableList<ByteArray> = mutableListOf(root.copyOf())

    suspend fun assess(
        assessor: OfflineTimestampPathAssessor,
        path: List<ByteArray> = path(),
        anchors: List<ByteArray> = anchors(),
        date: Instant = ACCEPTED_DATE,
    ): OfflinePathResult =
        assessor.assess(
            authenticated = authenticated,
            orderedPath = path,
            explicitAnchors = anchors,
            validationTime = date,
        )

    fun checkAccepted(result: OfflinePathResult) {
        check(result.path == OfflinePathStatus.PATH_ACCEPTED)
        check(result.validationTime == ACCEPTED_DATE)
        check(result.acceptedAnchorDer.contentEquals(root))
        check(result.responseDer.contentEquals(authenticated.responseDer))
        check(result.signerCertificateDer.contentEquals(authenticated.signerCertificateDer))
    }

    companion object {
        suspend fun authenticate(corpus: Map<String, ByteArray>): LifecycleMaterial {
            val response =
                TimestampResponseAuthenticator()
                    .authenticate(
                        encodedResponse = corpus.getValue("N_TSA.response"),
                        expectedRequest =
                            TimestampRequest(
                                algorithm = TimestampDigestAlgorithm.SHA_256,
                                digest = ByteArray(32),
                            ),
                        signerCertificates = listOf(corpus.getValue("N_TSA.der")),
                        acceptedPolicies = setOf("1.2.3.4"),
                    )
            check(response is AuthenticatedTimestampResponse)
            return LifecycleMaterial(
                authenticated = response,
                intermediate = corpus.getValue("N_INTER.der").copyOf(),
                root = corpus.getValue("N_ROOT.der").copyOf(),
            )
        }
    }
}
