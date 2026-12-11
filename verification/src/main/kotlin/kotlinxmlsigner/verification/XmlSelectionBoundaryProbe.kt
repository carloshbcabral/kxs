package kotlinxmlsigner.verification

import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.internal.reference.XmlReferenceException

private const val BOUNDARY_BYTE_MASK: Int = 255
private const val BOUNDARY_HEX_RADIX: Int = 16
private const val BOUNDARY_HEX_WIDTH: Int = 2

internal data class XmlSelectionBoundaryProbeRow(
    val id: String,
    val status: String,
    val observation: String,
)

/** Frozen safety-boundary supplement; the same dev.7 operation runs in every adapter. */
internal object XmlSelectionBoundaryProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.isEmpty()) {
            val report = runXmlSelectionBoundaryProbe()
            System.out.println(report)
            check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
                "The boundary corpus did not pass."
            }
        } else {
            require(arguments.contentEquals(arrayOf("--vectors"))) {
                "Only the frozen vector export option is supported."
            }
            System.out.println(vectors().joinToString("\n") { "${it.id}\t${it.sourceJsonBase64}" })
        }
    }

    fun vectors(): List<XmlSelectionBoundaryVector> {
        val vectors = xmlSelectionBoundaryVectors()
        val expectedIds =
            (1..XML_SELECTION_BOUNDARY_CASE_COUNT).map {
                "SB" + it.toString().padStart(length = 3, padChar = '0')
            }
        check(vectors.map { it.id } == expectedIds) { "The boundary vector corpus is incomplete." }
        for (vector in vectors) {
            check(Base64.getDecoder().decode(vector.sourceJsonBase64).isNotEmpty())
            check(bindingSha256(vector) == vector.bindingSha256) {
                "The typed boundary payload differs from its frozen source binding."
            }
        }
        return vectors
    }

    private fun bindingSha256(vector: XmlSelectionBoundaryVector): String {
        val text =
            listOf(
                    XML_SELECTION_BOUNDARY_MATRIX,
                    XML_SELECTION_BOUNDARY_MATRIX_SHA256,
                    XML_SELECTION_BOUNDARY_ATOM_XML,
                    XML_SELECTION_BOUNDARY_NAMESPACE_XML,
                    vector.id,
                    vector.kind.name,
                    vector.variant,
                    vector.numbers.joinToString(","),
                    vector.utf16CodeUnits.joinToString(","),
                    vector.expectedKind.name,
                    vector.expectedCode,
                    vector.sourceJsonBase64,
                )
                .joinToString(separator = "\n", postfix = "\n")
        return MessageDigest.getInstance("SHA-256").digest(text.encodeToByteArray()).joinToString(
            "",
        ) { byte ->
            (byte.toInt() and BOUNDARY_BYTE_MASK)
                .toString(BOUNDARY_HEX_RADIX)
                .padStart(BOUNDARY_HEX_WIDTH, '0')
        }
    }
}

private class XmlSelectionBoundaryProbeDispatcher(
    private val delegate: CoroutineDispatcher,
) : CoroutineDispatcher() {
    val executions: AtomicInteger = AtomicInteger()

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit {
        delegate.dispatch(
            context,
            Runnable {
                executions.incrementAndGet()
                block.run()
            },
        )
    }
}

/** Host and Android share this CPU-worker implementation and the frozen sixty contracts. */
public suspend fun runXmlSelectionBoundaryProbe(
    dispatcher: CoroutineDispatcher = Dispatchers.Default,
): String {
    val worker = XmlSelectionBoundaryProbeDispatcher(dispatcher)
    return withContext(worker) {
        val vectors = XmlSelectionBoundaryProbe.vectors()
        val rows = vectors.map { observeBoundary(it) }
        check(worker.executions.get() > 0) { "The injected worker dispatcher was not entered." }
        check(rows.map { it.id } == vectors.map { it.id }) {
            "The boundary result corpus is incomplete."
        }
        val data =
            rows.joinToString(",") {
                """{"id":"${it.id}","status":"${it.status}","observation":"${it.observation}"}"""
            }
        val isAllPassed = rows.all { it.status == "PASS" }
        """{"completed":true,"allPassed":$isAllPassed,"matrix":"$XML_SELECTION_BOUNDARY_MATRIX","matrixSha256":"$XML_SELECTION_BOUNDARY_MATRIX_SHA256","workerDispatcherObserved":true,"scope":"dev.7 safety boundaries; builder UTF8 budgets are logical lower bounds; no signatures or trust","cases":[$data]}"""
    }
}

private suspend fun observeBoundary(
    vector: XmlSelectionBoundaryVector,
): XmlSelectionBoundaryProbeRow =
    try {
        val context = currentCoroutineContext()
        context.ensureActive()
        XmlSelectionBoundaryProbeOperations.execute(vector) { context.ensureActive() }
        check(vector.expectedKind == XmlSelectionBoundaryExpectedKind.ACCEPT) {
            "A required boundary rejection did not occur."
        }
        XmlSelectionBoundaryProbeRow(id = vector.id, status = "PASS", observation = "ACCEPT")
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (failure: XmlReferenceException) {
        boundaryRejection(
            vector = vector,
            failure = failure,
            kind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            code = failure.reason.name,
            safeMessage = "XML reference rejected: ${failure.reason.name}.",
        )
    } catch (failure: XmlProcessingException) {
        boundaryRejection(
            vector = vector,
            failure = failure,
            kind = XmlSelectionBoundaryExpectedKind.XML,
            code = failure.reason.name,
            safeMessage = "XML document rejected: ${failure.reason.name}.",
        )
    } catch (failure: IllegalArgumentException) {
        boundaryRejection(
            vector = vector,
            failure = failure,
            kind = XmlSelectionBoundaryExpectedKind.ARGUMENT,
            code = vector.expectedCode,
            safeMessage = vector.expectedCode,
        )
    } catch (_: Exception) {
        XmlSelectionBoundaryProbeRow(
            id = vector.id,
            status = "FAIL",
            observation = "ASSERTION_OR_OPERATION_FAILED",
        )
    }

private fun boundaryRejection(
    vector: XmlSelectionBoundaryVector,
    failure: IllegalArgumentException,
    kind: XmlSelectionBoundaryExpectedKind,
    code: String,
    safeMessage: String,
): XmlSelectionBoundaryProbeRow {
    val isExpectedRejection = vector.expectedKind == kind && vector.expectedCode == code
    val hasSafeDiagnostics =
        failure.message == safeMessage && failure.cause == null && failure.suppressed.isEmpty()
    val isMatching = isExpectedRejection && hasSafeDiagnostics
    val observation =
        if (kind == XmlSelectionBoundaryExpectedKind.ARGUMENT) "ARGUMENT_REJECTION" else code
    return XmlSelectionBoundaryProbeRow(
        id = vector.id,
        status = if (isMatching) "PASS" else "FAIL",
        observation = observation,
    )
}
