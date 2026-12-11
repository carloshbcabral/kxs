package kotlinxmlsigner.verification

import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext

internal const val XML_SELECTION_MATRIX: String = "xml-selection-enveloped-v2"
internal const val XML_SELECTION_MATRIX_SHA: String =
    "62619468aeab09e1a79c4e3fc317c8ce2f69efcd29f5ae66acb0db29ac11d733"
private const val XML_SELECTION_CASE_COUNT: Int = 59

/** Shared host/Android synthetic source-selection corpus; no signature-validity assertion. */
internal object XmlSelectionProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.isEmpty()) {
            val report = runXmlSelectionProbe()
            System.out.println(report)
            check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
                "XML selection corpus failed."
            }
        } else {
            require(arguments.contentEquals(arrayOf("--vectors"))) {
                "Only the vector export option is accepted."
            }
            System.out.println(vectors().joinToString("\n") { "${it.id}\t${it.sourceJsonBase64}" })
        }
    }

    fun vectors(): List<XmlSelectionVector> {
        val result =
            xmlSelectionVectorsPart01 +
                xmlSelectionVectorsPart02 +
                xmlSelectionVectorsPart03 +
                xmlSelectionVectorsPart04 +
                xmlSelectionVectorsPart05 +
                xmlSelectionVectorsPart06 +
                xmlSelectionVectorsPart07 +
                xmlSelectionVectorsPart08
        val ids =
            (1..XML_SELECTION_CASE_COUNT).map {
                "M" + it.toString().padStart(length = 3, padChar = '0')
            }
        check(result.map { it.id } == ids)
        for (vector in result) check(
            Base64.getDecoder().decode(vector.sourceJsonBase64).isNotEmpty(),
        )
        return result
    }
}

private class XmlSelectionProbeDispatcher(
    private val delegate: CoroutineDispatcher = Dispatchers.Default,
) : CoroutineDispatcher() {
    val executions: AtomicInteger = AtomicInteger()

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit {
        delegate.dispatch(
            context = context,
            block =
                Runnable {
                    executions.incrementAndGet()
                    block.run()
                },
        )
    }
}

/** Runs every M001-M059 case on an injected wrapper of the actual Default worker dispatcher. */
public suspend fun runXmlSelectionProbe(): String {
    val worker = XmlSelectionProbeDispatcher()
    return withContext(worker) {
        val vectors = XmlSelectionProbe.vectors()
        val results = vectors.map { vector ->
            when (vector.assertions.operation.kind) {
                "CANCEL_ON_REAL_MEMBERSHIP_OR_WRITER_CHECKPOINT" ->
                    XmlSelectionProbeLifecycle.cancel(vector)
                "CONCURRENT_TWO_FRESH_SNAPSHOTS" -> XmlSelectionProbeLifecycle.concurrent(vector)
                else -> XmlSelectionProbeEvaluation.evaluate(vector)
            }
        }
        check(worker.executions.get() > 0) { "The actual worker dispatcher was not entered." }
        check(results.map { it.id } == vectors.map { it.id }) { "The result corpus is incomplete." }
        val rows =
            results.joinToString(",") { row ->
                val reason = row.reason?.let { "\"$it\"" } ?: "null"
                val observations = row.observations.joinToString(",") { "\"$it\"" }
                """{"id":"${row.id}","status":"${row.status}","actualOutcome":"${row.actualOutcome}","reason":$reason,"observations":[$observations]}"""
            }
        val isAllPassed = results.all { it.status == "PASS" }
        """{"completed":true,"allPassed":$isAllPassed,"matrix":"$XML_SELECTION_MATRIX","matrixSha256":"$XML_SELECTION_MATRIX_SHA","workerDispatcherObserved":true,"scope":"owned source identities and canonical bytes; no cryptographic trust claim","cases":[$rows]}"""
    }
}
