package kotlinxmlsigner.internal.xmlwork

import kotlin.coroutines.Continuation
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.startCoroutine
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.currentCoroutineContext
import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

internal class XmlWorkFrameTest {
    private val worker =
        object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) {
                block.run()
            }
        }
    private val document = "<r/>"
    private val expected = "<r></r>".encodeToByteArray()
    private val phase = XmlPhase.IMPRINT
    private val cost = XmlCost.CANONICAL

    @Test
    fun restoresEnclosingFrame() {
        val budget = XmlWorkBudget(XmlWorkPolicy.defaults, worker)
        runSerial {
            budget.within(XmlPhase.BASE) {
                val outer = checkNotNull(currentCoroutineContext()[XmlWorkFrame])
                assertSame(expected = budget, actual = outer.budget)
                assertEquals(expected = XmlPhase.BASE, actual = outer.phase)
                budget.within(phase) {
                    val inner = checkNotNull(currentCoroutineContext()[XmlWorkFrame])
                    assertSame(expected = budget, actual = inner.budget)
                    assertEquals(expected = phase, actual = inner.phase)
                    inner.tree()
                }
                assertSame(expected = outer, actual = currentCoroutineContext()[XmlWorkFrame])
            }
            assertNull(currentCoroutineContext()[XmlWorkFrame])
        }
        assertEquals(expected = 0L, actual = budget.used(XmlPhase.BASE, XmlCost.TREE))
        assertEquals(expected = 1L, actual = budget.used(phase, XmlCost.TREE))
    }

    @Test
    fun stopsBeforeWorkOrDelivery() {
        val budget = XmlWorkBudget(XmlWorkPolicy.defaults, worker)
        val before = Job()
        before.cancel()
        assertFailsWith<CancellationException> {
            runSerial(before) {
                budget.within(phase) { budget.charge(phase, cost, 1) }
            }
        }
        assertEquals(expected = 0L, actual = budget.total(cost))
        val during = Job()
        assertFailsWith<CancellationException> {
            runSerial(during) {
                budget.within(phase) {
                    budget.charge(phase, cost, 1)
                    during.cancel()
                }
            }
        }
        assertEquals(expected = 1L, actual = budget.total(cost))
    }

    @Test
    fun reportsLocalOutputLimit() {
        val limit = expected.size - 1
        val policy = XmlWorkPolicy(stage = mapOf((phase to cost) to limit.toLong()))
        val budget = XmlWorkBudget(policy, worker)
        val rejected = assertFailsWith<XmlProcessingException> { canonical(budget, phase, limit) }
        assertEquals(expected = XmlRejection.OUTPUT_LIMIT, actual = rejected.reason)
        assertEquals(expected = limit.toLong(), actual = budget.total(cost))
    }

    @Test
    fun reportsStageOutputLimit() {
        val limit = expected.size - 1
        val policy = XmlWorkPolicy(stage = mapOf((phase to cost) to limit.toLong()))
        val budget = XmlWorkBudget(policy, worker)
        val over = assertFailsWith<XmlWorkLimit> { canonical(budget, phase, expected.size) }
        over.assertWorkLimit(phase, cost, isCumulative = false)
        assertEquals(expected = limit.toLong(), actual = budget.total(cost))
    }

    @Test
    fun billsAcrossCanonicalCalls() {
        val limit = 2L * expected.size - 1
        val budget = XmlWorkBudget(XmlWorkPolicy(aggregate = mapOf(cost to limit)), worker)
        val actual = canonical(budget, XmlPhase.BASE, expected.size)
        assertContentEquals(expected = expected, actual = actual)
        val over = assertFailsWith<XmlWorkLimit> { canonical(budget, phase, expected.size) }
        over.assertWorkLimit(phase, cost, isCumulative = true)
        assertEquals(expected = limit, actual = budget.total(cost))
        assertEquals(expected = 2L * document.length, actual = budget.total(XmlCost.INPUT))
        assertEquals(expected = 0L, actual = budget.total(XmlCost.OUTPUT))
    }

    private fun canonical(budget: XmlWorkBudget, stage: XmlPhase, limit: Int): ByteArray {
        val canonicalizer = XmlCanonicalizer(XmlLimits(maxOutputBytes = limit), worker)
        return runSerial {
            budget.within(stage) {
                canonicalizer.canonicalizeDocument(document.encodeToByteArray())
            }
        }
    }

    private fun <T> runSerial(
        context: CoroutineContext = EmptyCoroutineContext,
        action: suspend () -> T,
    ): T {
        var result: Result<T>? = null
        action.startCoroutine(Continuation(context) { result = it })
        return checkNotNull(result).getOrThrow()
    }
}
