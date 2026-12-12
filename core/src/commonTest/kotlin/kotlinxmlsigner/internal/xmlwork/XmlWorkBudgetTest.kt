package kotlinxmlsigner.internal.xmlwork

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlinxmlsigner.XmlTimestampBudget

internal fun XmlWorkLimit.assertWorkLimit(phase: XmlPhase, cost: XmlCost, isCumulative: Boolean) {
    assertEquals(expected = phase, actual = this.phase)
    assertEquals(expected = cost, actual = this.cost)
    assertEquals(expected = isCumulative, actual = this.isCumulative)
    val expected =
        when (cost) {
            XmlCost.INPUT -> XmlTimestampBudget.INPUT_BYTES
            XmlCost.CANONICAL -> XmlTimestampBudget.CANONICAL_BYTES
            XmlCost.OUTPUT -> XmlTimestampBudget.OUTPUT_WORK
            XmlCost.TREE,
            XmlCost.NORMALIZED_CHILDREN,
            XmlCost.TIMESTAMP_CANDIDATES -> XmlTimestampBudget.TREE_WORK
        }
    assertEquals(expected = expected, actual = budget)
}

internal class XmlWorkBudgetTest {
    private val phase = XmlPhase.ATTACH
    private val cost = XmlCost.OUTPUT

    @Test
    fun enforcesPolicyCeilings() {
        val defaults = XmlWorkPolicy.defaults
        assertEquals(expected = 1_600_000L, actual = defaults.aggregateLimit(XmlCost.TREE))
        assertEquals(expected = 8_388_608L, actual = defaults.aggregateLimit(XmlCost.OUTPUT))
        assertEquals(expected = 8_388_608L, actual = defaults.aggregateLimit(XmlCost.CANONICAL))
        for (kind in listOf(XmlCost.TREE, XmlCost.OUTPUT, XmlCost.CANONICAL)) {
            val maximum = defaults.aggregateLimit(kind)
            val exact = XmlWorkPolicy(aggregate = mapOf(kind to maximum))
            assertEquals(expected = maximum, actual = exact.aggregateLimit(kind))
            assertFailsWith<IllegalArgumentException> {
                XmlWorkPolicy(aggregate = mapOf(kind to maximum + 1))
            }
        }
        assertFailsWith<IllegalArgumentException> { XmlWorkPolicy(aggregate = mapOf(cost to -1L)) }
        assertFailsWith<IllegalArgumentException> {
            XmlWorkPolicy(stage = mapOf((phase to cost) to -1L))
        }
    }

    @Test
    fun checksEveryPhaseAndCost() {
        for (stage in XmlPhase.entries) {
            for (kind in XmlCost.entries) {
                val policy = XmlWorkPolicy(stage = mapOf((stage to kind) to 1L))
                val budget = XmlWorkBudget(policy)
                budget.charge(stage, kind, 1)
                budget.charge(stage, kind, 0)
                val failure = assertFailsWith<XmlWorkLimit> { budget.charge(stage, kind, 1) }
                failure.assertWorkLimit(stage, kind, isCumulative = false)
                assertEquals(expected = 1L, actual = budget.used(stage, kind))
                assertEquals(expected = 1L, actual = budget.total(kind))
            }
        }
    }

    @Test
    fun sumsBeyondIntRange() {
        val bytes = Int.MAX_VALUE
        val maximum = 2L * bytes
        val policy = XmlWorkPolicy(aggregate = mapOf(XmlCost.INPUT to maximum))
        val budget = XmlWorkBudget(policy)
        budget.charge(phase, XmlCost.INPUT, bytes)
        assertFailsWith<IllegalArgumentException> { budget.charge(phase, XmlCost.INPUT, -1) }
        budget.charge(phase, XmlCost.INPUT, bytes)
        val over = assertFailsWith<XmlWorkLimit> { budget.charge(phase, XmlCost.INPUT, 1) }
        over.assertWorkLimit(phase, XmlCost.INPUT, isCumulative = true)
        assertEquals(expected = maximum, actual = budget.total(XmlCost.INPUT))
        assertEquals(expected = maximum, actual = budget.used(phase, XmlCost.INPUT))
    }

    @Test
    fun separatesPreparationAndForks() {
        val policy = XmlWorkPolicy(aggregate = mapOf(cost to 2L))
        val original = XmlWorkBudget(policy)
        original.charge(XmlPhase.BASE, cost, 1)
        val first = original.fork()
        val second = original.fork()
        first.charge(phase, cost, 1)
        val over = assertFailsWith<XmlWorkLimit> { first.charge(XmlPhase.REOPEN, cost, 1) }
        over.assertWorkLimit(XmlPhase.REOPEN, cost, isCumulative = true)
        assertEquals(expected = 1L, actual = first.used(XmlPhase.BASE, cost))
        assertEquals(expected = 0L, actual = first.used(XmlPhase.REOPEN, cost))
        assertEquals(expected = 0L, actual = second.used(phase, cost))
        second.charge(XmlPhase.REOPEN, cost, 1)
        assertEquals(expected = 2L, actual = second.total(cost))
        assertEquals(expected = 1L, actual = original.total(cost))
        assertEquals(expected = 0L, actual = original.used(phase, cost))
    }

    @Test
    fun checksOutputBeforeCharging() {
        val policy =
            XmlWorkPolicy(stage = mapOf((phase to cost) to 2L), aggregate = mapOf(cost to 2L))
        val budget = XmlWorkBudget(policy)
        val frame = XmlWorkFrame(budget, phase)
        frame.requireOutput(2)
        assertEquals(expected = 0L, actual = budget.total(cost))
        frame.emitted(1)
        val over = assertFailsWith<XmlWorkLimit> { frame.requireOutput(2) }
        over.assertWorkLimit(phase, cost, isCumulative = false)
        frame.emitted(1)
        val next = XmlWorkFrame(budget, XmlPhase.COMPARE)
        val cumulative = assertFailsWith<XmlWorkLimit> { next.emitted(1) }
        cumulative.assertWorkLimit(XmlPhase.COMPARE, cost, isCumulative = true)
        assertEquals(expected = 2L, actual = budget.total(cost))
        assertEquals(expected = 0L, actual = budget.used(next.phase, cost))
    }

    @Test
    fun chargesTreeDetailsAtomically() {
        val policy =
            XmlWorkPolicy(
                stage = mapOf((phase to XmlCost.NORMALIZED_CHILDREN) to 1L),
                aggregate = mapOf(XmlCost.TREE to 2L),
            )
        val budget = XmlWorkBudget(policy)
        val frame = XmlWorkFrame(budget, phase)
        frame.normalizedChildren(1)
        val detail = assertFailsWith<XmlWorkLimit> { frame.normalizedChildren(1) }
        detail.assertWorkLimit(phase, XmlCost.NORMALIZED_CHILDREN, isCumulative = false)
        assertEquals(expected = 1L, actual = budget.total(XmlCost.TREE))
        frame.timestampCandidate()
        val tree = assertFailsWith<XmlWorkLimit> { frame.timestampCandidate() }
        tree.assertWorkLimit(phase, XmlCost.TREE, isCumulative = true)
        assertEquals(expected = 1L, actual = budget.total(XmlCost.TIMESTAMP_CANDIDATES))
        assertEquals(expected = 1L, actual = budget.total(XmlCost.NORMALIZED_CHILDREN))
        assertEquals(expected = 2L, actual = budget.total(XmlCost.TREE))
    }
}
