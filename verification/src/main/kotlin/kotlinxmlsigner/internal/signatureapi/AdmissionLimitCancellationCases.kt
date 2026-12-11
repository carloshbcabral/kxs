package kotlinxmlsigner.internal.signatureapi

import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork

private const val AD_COMPLETED_MEMBERSHIP_MINIMUM = 2

internal fun adLimitCancellationCases(
    inputs: AdInputs,
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
): List<AdCase> =
    listOf(
        AdCase("AD047", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed(AD_BASE_FIXTURE), evidence)
            adRequireValid(run)
            val context = currentCoroutineContext()
            for (limits in
                listOf(
                    XmlReferenceLimits(maxSelectionVisits = 0),
                    XmlReferenceLimits(maxNamespaceVisits = 0),
                )) {
                // Explicit internal admission-tail budget control after real completed JCA; not a
                // public facade limit test.
                val tail = XmlSelectionWork(limits) { context.ensureActive() }
                val requirement =
                    adBindingRequirement(run = run, prefix = "p", uri = AD_PAYLOAD_URI)
                val result =
                    SignaturePayloadAdmission(
                            snapshot = run.snapshot,
                            work = tail,
                            receiptLimits = XmlSignatureReceiptLimits(),
                            workerDispatcher = workerDispatcher,
                        )
                        .check(run.result, requirement, run.target)
                adReferenceMismatch(result, XmlSignatureReferenceRejection.SELECTION_LIMIT)
                adRequireValid(run)
            }
            val result = adAdmit(run, limits = XmlSignatureReceiptLimits(maxReceiptWork = 0))
            adReceiptMismatch(result, XmlSignatureReceiptRejection.WORK_LIMIT)
            adRequireValid(run)
            check(evidence.realVerifyCalls == 1 && evidence.realDigestCalls == 1)
        },
        AdCase("AD048", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed(AD_BASE_FIXTURE), evidence)
            adRequireValid(run)
            adPreCancelled(run = run, workerDispatcher = workerDispatcher)
            adCancelDuringMembership(run = run, workerDispatcher = workerDispatcher)
            adRequireValid(run)
        },
    )

// Observes this deliberately cancelled child only. Parent cancellation must propagate immediately;
// child cancellation and absence of publication are asserted below. Review if this boundary grows.
@Suppress("SuspendFunSwallowedCancellation")
private suspend fun adPreCancelled(
    run: AdEngineRun,
    workerDispatcher: CoroutineDispatcher,
): Unit {
    val parentContext = currentCoroutineContext()
    val job = Job()
    job.cancel()
    var isCancelled = false
    var isPublished = false
    try {
        withContext(job) {
            adAdmit(run = run, workerDispatcher = workerDispatcher)
            isPublished = true
        }
    } catch (_: CancellationException) {
        parentContext.ensureActive()
        isCancelled = true
    } finally {
        job.cancel()
    }
    check(isCancelled && job.isCancelled && !job.isActive)
    check(!isPublished)
}

// Observes this deliberately cancelled child after real completed membership checks. Parent
// cancellation must propagate immediately rather than becoming a child-control observation.
@Suppress("SuspendFunSwallowedCancellation")
private suspend fun adCancelDuringMembership(
    run: AdEngineRun,
    workerDispatcher: CoroutineDispatcher,
): Unit {
    val parentContext = currentCoroutineContext()
    val job = Job()
    val holder = AtomicReference<XmlSelectionWork>()
    val tail =
        XmlSelectionWork(XmlReferenceLimits()) {
            if ((holder.get()?.completedMembershipChecks ?: 0) >= AD_COMPLETED_MEMBERSHIP_MINIMUM) {
                job.cancel()
            }
            job.ensureActive()
        }
    holder.set(tail)
    var isCancelled = false
    var isPublished = false
    try {
        withContext(job) {
            SignaturePayloadAdmission(
                    snapshot = run.snapshot,
                    work = tail,
                    receiptLimits = XmlSignatureReceiptLimits(),
                    workerDispatcher = workerDispatcher,
                )
                .check(run.result, adRequirement(run), run.target)
            isPublished = true
        }
    } catch (_: CancellationException) {
        parentContext.ensureActive()
        isCancelled = true
    } finally {
        job.cancel()
    }
    check(isCancelled && !isPublished && !job.isActive)
    check(tail.completedMembershipChecks >= AD_COMPLETED_MEMBERSHIP_MINIMUM)
}
