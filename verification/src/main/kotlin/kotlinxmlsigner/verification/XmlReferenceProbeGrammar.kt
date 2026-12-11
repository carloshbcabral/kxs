package kotlinxmlsigner.verification

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlIdRegistration

/** Classifies twelve unsupported or malformed forms; it is not full XPointer conformance. */
internal object XmlReferenceProbeGrammar {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.isEmpty()) {
            val report = runXmlReferenceGrammarProbe()
            System.out.println(report)
            check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
                "Reference grammar classification corpus failed."
            }
        } else {
            require(arguments.contentEquals(arrayOf("--vectors"))) {
                "Only the lossless grammar vector export option is supported."
            }
            System.out.println(
                grammarCorpus().joinToString("\n") { it.id + "\t" + it.sourceJsonBase64 },
            )
        }
    }
}

/** Runs the separate frozen syntax supplement on the caller's job, with no scheme evaluation. */
public suspend fun runXmlReferenceGrammarProbe(): String = runGrammarCorpus()

private suspend fun runGrammarCorpus(
    dispatcher: CoroutineDispatcher = Dispatchers.Default,
): String =
    withContext(dispatcher) {
        val vectors = grammarCorpus()
        val observations = vectors.map { grammarObservation(it) }
        val rows =
            vectors.zip(observations).joinToString(",") { (vector, observation) ->
                val status = if (observation == vector.reason.name) "PASS" else "FAIL"
                """{"id":"${vector.id}","status":"$status","observation":"$observation"}"""
            }
        val areAllPassed =
            vectors.zip(observations).all { (vector, observation) ->
                observation == vector.reason.name
            }
        """{"completed":true,"allPassed":$areAllPassed,"matrix":"$XML_REFERENCE_GRAMMAR_MATRIX","matrixSha256":"$XML_REFERENCE_GRAMMAR_SHA256","scope":"finite syntax classification only; no additional accepted scheme or full XPointer conformance","cases":[$rows]}"""
    }

private fun grammarCorpus(): List<XmlReferenceGrammarVector> {
    val vectors = XmlReferenceProbeGrammarVectors.all()
    val expectedIds =
        (1..XML_REFERENCE_GRAMMAR_COUNT).map {
            "G" + it.toString().padStart(length = 3, padChar = '0')
        }
    check(vectors.size == XML_REFERENCE_GRAMMAR_COUNT && vectors.map { it.id } == expectedIds) {
        "Missing, duplicate or unknown grammar vector identity."
    }
    return vectors
}

private suspend fun grammarObservation(vector: XmlReferenceGrammarVector): String {
    val context = currentCoroutineContext()
    context.ensureActive()
    return try {
        val work = XmlSelectionWork(XmlReferenceLimits()) { context.ensureActive() }
        val snapshot =
            XmlSnapshot.prepare(
                xml = "<r Id=\"a\"/>",
                idPolicy =
                    XmlIdPolicy(listOf(XmlIdRegistration(namespaceUri = "", localName = "Id"))),
                work = work,
            )
        XmlReferenceSelection.resolve(
            snapshot = snapshot,
            present = true,
            value = vector.uri,
            work = work,
        )
        "UNEXPECTED_ACCEPTANCE"
    } catch (failure: XmlReferenceException) {
        if (
            failure.message == "XML reference rejected: ${failure.reason.name}." &&
                failure.cause == null &&
                failure.suppressed.isEmpty()
        ) {
            failure.reason.name
        } else {
            "REJECTION_ASSERTION_FAILED"
        }
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        "OPERATION_FAILED"
    }
}
