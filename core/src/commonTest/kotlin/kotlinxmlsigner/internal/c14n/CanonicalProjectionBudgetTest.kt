package kotlinxmlsigner.internal.c14n

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame

internal class CanonicalProjectionBudgetTest {
    @Test
    fun rejectsNegativeLimits() {
        invalidCount("maxEvents") { CanonicalProjectionLimits(maxEvents = -1) }
        invalidCount("maxTextCharacters") { CanonicalProjectionLimits(maxTextCharacters = -1) }
        invalidCount("maxWork") { CanonicalProjectionLimits(maxWork = -1) }
    }

    @Test
    fun rejectsNegativeCharges() {
        val limits = CanonicalProjectionLimits()
        invalidCount("Projection event count") { CanonicalProjectionBudget(limits) {}.event(-1) }
        invalidCount("Projection text count") { CanonicalProjectionBudget(limits) {}.text(-1) }
        invalidCount("Projection work count") { CanonicalProjectionBudget(limits) {}.step(-1) }
    }

    @Test
    fun boundsAccumulatedEvents() {
        val budget = CanonicalProjectionBudget(CanonicalProjectionLimits(maxEvents = 2)) {}
        budget.event()
        budget.event()
        budget.event(0)
        val failure = assertFailsWith<CanonicalProjectionException> { budget.event() }
        assertEquals(expected = CanonicalProjectionRejection.EVENT_LIMIT, actual = failure.reason)
    }

    @Test
    fun rejectsTextOverflow() {
        val limits = CanonicalProjectionLimits(maxTextCharacters = Int.MAX_VALUE)
        val budget = CanonicalProjectionBudget(limits) {}
        budget.text(1)
        budget.text(Int.MAX_VALUE - 1)
        val failure = assertFailsWith<CanonicalProjectionException> { budget.text(1) }
        assertEquals(expected = CanonicalProjectionRejection.TEXT_LIMIT, actual = failure.reason)
    }

    @Test
    fun checksZeroChargesAndWork() {
        var checkpoints = 0
        val limits = CanonicalProjectionLimits(maxEvents = 0, maxTextCharacters = 0, maxWork = 2)
        val budget = CanonicalProjectionBudget(limits) { checkpoints++ }
        budget.step(0)
        budget.event(0)
        budget.text(0)
        val failure = assertFailsWith<CanonicalProjectionException> { budget.event() }
        assertEquals(expected = CanonicalProjectionRejection.WORK_LIMIT, actual = failure.reason)
        assertEquals(expected = 4, actual = checkpoints)
    }

    @Test
    fun preservesCancellation() {
        val cancelled = CancellationException("Stopped before charging projection work.")
        val limits = CanonicalProjectionLimits(maxWork = 0)
        val budget = CanonicalProjectionBudget(limits) { throw cancelled }
        assertSame(
            expected = cancelled,
            actual = assertFailsWith<CancellationException> { budget.text(1) },
        )
    }

    private fun invalidCount(field: String, action: () -> Unit) {
        val failure = assertFailsWith<IllegalArgumentException> { action() }
        assertEquals(expected = "$field must be non-negative.", actual = failure.message)
    }
}
