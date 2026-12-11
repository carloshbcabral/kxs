package kotlinxmlsigner.internal.c14n

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.job
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot

private const val PROJECTION_TEXT_XML: String = "<r>x</r>"

internal fun projectionOutputFailure() {
    val source = ProjectionControlSource("<r></r>")
    val selection = source.subtree()
    val options = CanonicalSelectionOptions(maxOutputBytes = 6)
    expectProjectionOutputLimit {
        projectionWrite(
            selection = selection,
            options = options,
            work = projectionWork(),
        )
    }
    val collector = projectionCollector(source = source, target = source.snapshot.rootKey)
    expectProjectionOutputLimit {
        projectionWrite(
            selection = selection,
            options = options,
            work = projectionWork(),
            projection = collector,
        )
    }
    expectProjectionFailure(CanonicalProjectionRejection.INVALID_TRACE) { collector.result() }
    projectionQuota(
        reason = CanonicalProjectionRejection.EVENT_LIMIT,
        xml = "<r/>",
        limits = CanonicalProjectionLimits(maxEvents = 0),
    )
    projectionQuota(
        reason = CanonicalProjectionRejection.TEXT_LIMIT,
        xml = PROJECTION_TEXT_XML,
        limits = CanonicalProjectionLimits(maxTextCharacters = 0),
    )
    projectionQuota(
        reason = CanonicalProjectionRejection.WORK_LIMIT,
        xml = "<r/>",
        limits = CanonicalProjectionLimits(maxWork = 0),
    )
}

private fun projectionQuota(
    reason: CanonicalProjectionRejection,
    xml: String,
    limits: CanonicalProjectionLimits,
) {
    val source = ProjectionControlSource(xml)
    val selection = source.subtree()
    val options = CanonicalSelectionOptions(maxOutputBytes = PROJECTION_OUTPUT_LIMIT)
    val plain =
        projectionWrite(
            selection = selection,
            options = options,
            work = projectionWork(),
        )
    check(
        plain.decodeToString() ==
            if (xml == PROJECTION_TEXT_XML) PROJECTION_TEXT_XML else "<r></r>",
    )
    val collector =
        projectionCollector(source = source, target = source.snapshot.rootKey, limits = limits)
    var isPublished = false
    expectProjectionFailure(reason) {
        projectionWrite(
            selection = selection,
            options = options,
            work = projectionWork(),
            projection = collector,
        )
        isPublished = true
    }
    check(!isPublished)
}

internal suspend fun projectionCancellation() {
    cancelProjection(isObserving = false)
    cancelProjection(isObserving = true)
}

// This test observes an intentionally cancelled owned child through await, then checks its state,
// completed work and lack of publication. The catch immediately checks the caller context so its
// own cancellation is never consumed. Review if this becomes a reusable coroutine helper.
@Suppress("SuspendFunSwallowedCancellation")
private suspend fun cancelProjection(isObserving: Boolean): Unit = coroutineScope {
    var completedAtCancel = 0
    var isPublished = false
    val operation = async {
        val context = currentCoroutineContext()
        val cancellation = CancellationException("Controlled projection cancellation.")
        var isTracking = false
        var baseline = 0
        lateinit var work: XmlSelectionWork
        val checkpoint: () -> Unit = {
            context.ensureActive()
            if (isTracking && work.completedMembershipChecks - baseline >= 2) {
                completedAtCancel = work.completedMembershipChecks - baseline
                context.job.cancel(cancellation)
                context.ensureActive()
            }
        }
        work = projectionWork(checkpoint = checkpoint)
        val snapshot = XmlSnapshot.prepare(xml = "<r><a>one</a><b>two</b></r>", work = work)
        val selection =
            XmlNodeSelection.Builder(snapshot = snapshot, work = work)
                .includeSubtree(snapshot.documentKey)
                .build()
        val collector =
            if (isObserving) {
                CanonicalProjectionCollector(
                    snapshot = snapshot,
                    target = snapshot.rootKey,
                    budget =
                        CanonicalProjectionBudget(
                            limits = CanonicalProjectionLimits(),
                            checkpoint = checkpoint,
                        ),
                )
            } else {
                null
            }
        baseline = work.completedMembershipChecks
        isTracking = true
        projectionWrite(
            selection = selection,
            options = CanonicalSelectionOptions(maxOutputBytes = PROJECTION_OUTPUT_LIMIT),
            work = work,
            projection = collector,
        )
        isPublished = true
    }
    var isCancelled = false
    try {
        operation.await()
    } catch (_: CancellationException) {
        currentCoroutineContext().ensureActive()
        check(operation.isCancelled)
        isCancelled = true
    }
    check(isCancelled && completedAtCancel >= 2 && !isPublished)
}
