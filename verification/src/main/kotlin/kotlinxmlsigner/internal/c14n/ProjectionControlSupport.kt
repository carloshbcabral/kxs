package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.elementAtPath

internal const val PROJECTION_OUTPUT_LIMIT: Int = 65_536
internal const val PROJECTION_XML_URI: String = "http://www.w3.org/XML/1998/namespace"

internal fun projectionWork(checkpoint: () -> Unit = {}): XmlSelectionWork =
    XmlSelectionWork(limits = XmlReferenceLimits(), checkpoint = checkpoint)

internal class ProjectionControlSource(val xml: String) {
    val work: XmlSelectionWork = projectionWork()
    val snapshot: XmlSnapshot = XmlSnapshot.prepare(xml = xml, work = work)

    fun nodeAt(vararg path: Int): XmlNodeKey =
        snapshot.elementAtPath(path = path.toList(), checkpoint = work.checkpoint)

    fun subtree(target: XmlNodeKey = snapshot.documentKey): XmlNodeSelection =
        XmlNodeSelection.Builder(snapshot = snapshot, work = work)
            .includeSubtree(target)
            .build(targetKey = target)
}

internal fun projectionCollector(
    source: ProjectionControlSource,
    target: XmlNodeKey,
    limits: CanonicalProjectionLimits = CanonicalProjectionLimits(),
    checkpoint: () -> Unit = {},
): CanonicalProjectionCollector =
    CanonicalProjectionCollector(
        snapshot = source.snapshot,
        target = target,
        budget = CanonicalProjectionBudget(limits = limits, checkpoint = checkpoint),
    )

internal fun compareProjection(
    source: ProjectionControlSource,
    target: XmlNodeKey,
    selection: XmlNodeSelection,
    options: CanonicalSelectionOptions,
    expected: String,
): CanonicalProjectionCollector {
    val original =
        projectionWrite(
            selection = selection,
            options = options,
            work = projectionWork(),
        )
    val collector = projectionCollector(source = source, target = target)
    val observed =
        projectionWrite(
            selection = selection,
            options = options,
            work = projectionWork(),
            projection = collector,
        )
    check(original.contentEquals(expected.encodeToByteArray()))
    check(observed.contentEquals(original))
    return collector
}

internal fun expectProjectionFailure(reason: CanonicalProjectionRejection, action: () -> Unit) {
    try {
        action()
    } catch (failure: CanonicalProjectionException) {
        check(failure.reason == reason)
        check(failure.message == "Canonical projection rejected: ${reason.name}.")
        check(failure.cause == null && failure.suppressed.isEmpty())
        return
    }
    error("Expected a bounded projection failure.")
}

internal fun expectProjectionOutputLimit(action: () -> Unit) {
    try {
        action()
    } catch (_: CanonicalOutputLimitExceeded) {
        return
    }
    error("Expected the canonical output limit.")
}

internal object ProjectionWriterCalls {
    var observerOff: Int = 0
        private set

    var observerOn: Int = 0
        private set

    var completed: Int = 0
        private set

    var aborted: Int = 0
        private set

    fun begin(isObserving: Boolean) {
        if (isObserving) observerOn++ else observerOff++
    }

    fun end(isCompleted: Boolean) {
        if (isCompleted) completed++ else aborted++
    }
}

internal fun projectionWrite(
    selection: XmlNodeSelection,
    options: CanonicalSelectionOptions,
    work: XmlSelectionWork,
    projection: CanonicalProjectionCollector? = null,
): ByteArray {
    ProjectionWriterCalls.begin(isObserving = projection != null)
    var isCompleted = false
    try {
        val result =
            CanonicalSelectionWriter.write(
                selection = selection,
                options = options,
                work = work,
                projection = projection,
            )
        isCompleted = true
        return result
    } finally {
        ProjectionWriterCalls.end(isCompleted = isCompleted)
    }
}
