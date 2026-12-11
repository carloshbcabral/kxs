package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/** Output records, context/provenance entries, logical text and processing steps are bounded. */
internal data class CanonicalProjectionLimits(
    val maxEvents: Int = 100_000,
    val maxTextCharacters: Int = 1_048_576,
    val maxWork: Int = 4_000_000,
) {
    init {
        require(maxEvents >= 0) { "maxEvents must be non-negative." }
        require(maxTextCharacters >= 0) { "maxTextCharacters must be non-negative." }
        require(maxWork >= 0) { "maxWork must be non-negative." }
    }
}

internal enum class CanonicalProjectionRejection {
    EVENT_LIMIT,
    TEXT_LIMIT,
    WORK_LIMIT,
    INVALID_TRACE,
}

internal class CanonicalProjectionException(val reason: CanonicalProjectionRejection) :
    IllegalArgumentException("Canonical projection rejected: ${reason.name}.")

internal fun rejectProjection(reason: CanonicalProjectionRejection): Nothing =
    throw CanonicalProjectionException(reason)

/** Per-operation counters; no rollback/reuse after failure and no partially admitted receipt. */
internal class CanonicalProjectionBudget(
    private val limits: CanonicalProjectionLimits,
    private val checkpoint: () -> Unit,
    val frame: XmlWorkFrame?,
) {
    private var events: Int = 0
    private var textCharacters: Int = 0
    private var work: Int = 0

    constructor(
        limits: CanonicalProjectionLimits,
        checkpoint: () -> Unit,
    ) : this(limits, checkpoint, null)

    fun event(count: Int = 1): Unit {
        step()
        require(count >= 0) { "Projection event count must be non-negative." }
        if (count > limits.maxEvents - events) {
            rejectProjection(CanonicalProjectionRejection.EVENT_LIMIT)
        }
        events += count
    }

    fun text(count: Int): Unit {
        step()
        require(count >= 0) { "Projection text count must be non-negative." }
        if (count > limits.maxTextCharacters - textCharacters) {
            rejectProjection(CanonicalProjectionRejection.TEXT_LIMIT)
        }
        textCharacters += count
    }

    fun step(count: Int = 1): Unit {
        checkpoint()
        require(count >= 0) { "Projection work count must be non-negative." }
        if (count > limits.maxWork - work) {
            rejectProjection(CanonicalProjectionRejection.WORK_LIMIT)
        }
        work += count
    }
}
