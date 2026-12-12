package kotlinxmlsigner.internal.xmlwork

import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlTimestampBudget
import kotlinxmlsigner.XmlTimestampBudgetException

internal enum class XmlPhase {
    BASE,
    IMPRINT,
    ATTACH,
    REOPEN,
    COMPARE,
}

internal enum class XmlCost {
    INPUT,
    TREE,
    CANONICAL,
    OUTPUT,
    NORMALIZED_CHILDREN,
    TIMESTAMP_CANDIDATES,
}

internal class XmlWorkLimit(val phase: XmlPhase, val cost: XmlCost, val isCumulative: Boolean) :
    XmlTimestampBudgetException(
        when (cost) {
            XmlCost.INPUT -> XmlTimestampBudget.INPUT_BYTES
            XmlCost.TREE,
            XmlCost.NORMALIZED_CHILDREN,
            XmlCost.TIMESTAMP_CANDIDATES -> XmlTimestampBudget.TREE_WORK
            XmlCost.CANONICAL -> XmlTimestampBudget.CANONICAL_BYTES
            XmlCost.OUTPUT -> XmlTimestampBudget.OUTPUT_WORK
        },
    )

/** Internal operation settings; callers cannot submit counters. */
internal class XmlWorkPolicy(
    stage: Map<Pair<XmlPhase, XmlCost>, Long> = emptyMap(),
    aggregate: Map<XmlCost, Long> = emptyMap(),
) : AbstractCoroutineContextElement(Key) {
    private val maximum =
        longArrayOf(Long.MAX_VALUE, 1_600_000, 8_388_608, 8_388_608, Long.MAX_VALUE, Long.MAX_VALUE)
    private val local = LongArray(XmlPhase.entries.size * XmlCost.entries.size) { Long.MAX_VALUE }

    init {
        for ((cost, n) in aggregate) {
            require(n in 0..maximum[cost.ordinal])
            maximum[cost.ordinal] = n
        }
        for ((key, n) in stage) {
            require(n >= 0)
            local[index(key.first, key.second)] = n
        }
    }

    fun stageLimit(phase: XmlPhase, cost: XmlCost): Long = local[index(phase, cost)]

    fun aggregateLimit(cost: XmlCost): Long = maximum[cost.ordinal]

    companion object Key : CoroutineContext.Key<XmlWorkPolicy> {
        val defaults = XmlWorkPolicy()
    }
}

private fun index(phase: XmlPhase, cost: XmlCost): Int =
    phase.ordinal * XmlCost.entries.size + cost.ordinal

/** A serial XML operation. Preparation is frozen and copied once for each attachment. */
internal class XmlWorkBudget
private constructor(
    private val policy: XmlWorkPolicy,
    private val phaseCounts: LongArray,
    private val totals: LongArray,
    private val workerDispatcher: CoroutineDispatcher,
) {
    constructor(
        policy: XmlWorkPolicy,
        workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
    ) : this(
        policy = policy,
        phaseCounts = LongArray(XmlPhase.entries.size * XmlCost.entries.size),
        totals = LongArray(XmlCost.entries.size),
        workerDispatcher = workerDispatcher,
    )

    fun fork(): XmlWorkBudget =
        XmlWorkBudget(
            policy = policy,
            phaseCounts = phaseCounts.copyOf(),
            totals = totals.copyOf(),
            workerDispatcher = workerDispatcher,
        )

    fun used(phase: XmlPhase, cost: XmlCost): Long = phaseCounts[index(phase, cost)]

    fun total(cost: XmlCost): Long = totals[cost.ordinal]

    fun requireCapacity(phase: XmlPhase, cost: XmlCost, amount: Int) {
        require(amount >= 0)
        if (amount > policy.stageLimit(phase, cost) - used(phase, cost)) {
            throw XmlWorkLimit(phase, cost, false)
        }
        if (amount > policy.aggregateLimit(cost) - total(cost)) {
            throw XmlWorkLimit(phase, cost, true)
        }
    }

    fun charge(phase: XmlPhase, cost: XmlCost, amount: Int) {
        requireCapacity(phase, cost, amount)
        phaseCounts[index(phase, cost)] += amount.toLong()
        totals[cost.ordinal] += amount.toLong()
    }

    suspend fun <T> within(phase: XmlPhase, action: suspend () -> T): T {
        currentCoroutineContext().ensureActive()
        return withContext(workerDispatcher + XmlWorkFrame(this, phase)) {
            ensureActive()
            action().also { ensureActive() }
        }
    }
}

internal data class XmlTraversalWork(val checkpoint: () -> Unit, val frame: XmlWorkFrame? = null)

internal class XmlWorkFrame(val budget: XmlWorkBudget, val phase: XmlPhase) :
    AbstractCoroutineContextElement(Key) {

    fun tree(count: Int = 1) {
        budget.charge(phase, XmlCost.TREE, count)
    }

    fun treeDetail(kind: XmlCost, count: Int) {
        budget.requireCapacity(phase, XmlCost.TREE, count)
        budget.charge(phase, kind, count)
        tree(count)
    }

    fun normalizedChildren(count: Int) {
        treeDetail(XmlCost.NORMALIZED_CHILDREN, count)
    }

    fun timestampCandidate() {
        treeDetail(XmlCost.TIMESTAMP_CANDIDATES, 1)
    }

    fun input(bytes: Int) {
        budget.charge(phase, XmlCost.INPUT, bytes)
    }

    fun canonical(bytes: Int) {
        budget.charge(phase, XmlCost.CANONICAL, bytes)
    }

    fun emitted(bytes: Int) {
        budget.charge(phase, XmlCost.OUTPUT, bytes)
    }

    fun requireOutput(bytes: Int) {
        budget.requireCapacity(phase, XmlCost.OUTPUT, bytes)
    }

    companion object Key : CoroutineContext.Key<XmlWorkFrame>
}
