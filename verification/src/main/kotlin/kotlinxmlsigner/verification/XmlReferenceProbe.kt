package kotlinxmlsigner.verification

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceUri
import kotlinxmlsigner.internal.xml.path

private const val XR_PASS: String = "PASS"
private const val XR_FAIL: String = "FAIL"
private const val XR_PENDING: String = "PENDING_EVIDENCE"

internal data class XmlReferenceProbeRow(
    val id: String,
    val status: String,
    val observation: String,
)

/** Executes the exact frozen reference corpus; it performs no signature or trust verification. */
internal object XmlReferenceProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.isEmpty()) {
            val report = runXmlReferenceProbe()
            System.out.println(report)
            check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
                "Reference selection corpus failed or has pending required evidence."
            }
        } else {
            require(arguments.contentEquals(arrayOf("--vectors"))) {
                "Only the lossless reference vector export option is supported."
            }
            System.out.println(
                xmlReferenceCorpus().joinToString("\n") {
                    it.id + "\t" + it.sourceJsonBase64
                },
            )
        }
    }
}

private fun xmlReferenceCorpus(): List<XmlReferenceVector> {
    val vectors = XmlReferenceVectors.all()
    val ids =
        (1..XML_REFERENCE_CASE_COUNT).map {
            "R" + it.toString().padStart(length = 3, padChar = '0')
        }
    check(vectors.size == XML_REFERENCE_CASE_COUNT && vectors.map { it.id } == ids) {
        "Missing, duplicate or unknown reference vector identity."
    }
    return vectors
}

/** Runs the original seventy input/operation/assertion contracts on the caller's coroutine job. */
public suspend fun runXmlReferenceProbe(): String = runReferenceCorpus()

private suspend fun runReferenceCorpus(
    dispatcher: CoroutineDispatcher = Dispatchers.Default,
): String =
    withContext(dispatcher) {
        val vectors = xmlReferenceCorpus()
        val rows = vectors.map { vector ->
            currentCoroutineContext().ensureActive()
            observeReference(vector)
        }
        check(
            rows.size == XML_REFERENCE_CASE_COUNT && rows.map { it.id } == vectors.map { it.id },
        ) {
            "Incomplete reference result corpus."
        }
        val data =
            rows.joinToString(",") {
                """{"id":"${it.id}","status":"${it.status}","observation":"${it.observation}"}"""
            }
        val areAllPassed = rows.all { it.status == XR_PASS }
        val audit = XmlReferenceProbeAudit.evidence
        val proof = referenceAuditJsonHash(audit.sha256)
        val sources = referenceAuditJsonHash(audit.sourceSha256)
        val android = referenceAuditJsonHash(audit.androidClassesSha256)
        val host = referenceAuditJsonHash(audit.hostClassesSha256)
        val dependencies = referenceAuditJsonHash(audit.dependenciesSha256)
        """{"completed":true,"allPassed":$areAllPassed,"matrix":"$XML_REFERENCE_MATRIX","matrixSha256":"$XML_REFERENCE_MATRIX_SHA256","resolverMeasurement":"NOT_OBSERVABLE_CAPABILITY_ABSENT","closedResolverAudit":"${audit.status.name}","closedResolverAuditSha256":$proof,"closedResolverSourceSha256":$sources,"closedResolverAndroidClassesSha256":$android,"closedResolverHostClassesSha256":$host,"closedResolverDependenciesSha256":$dependencies,"scope":"source selection and binding preconditions only; no signatures or trust; deferred requirements excluded","cases":[$data]}"""
    }

private fun referenceAuditJsonHash(value: String?): String = value?.let { "\"$it\"" } ?: "null"

private suspend fun observeReference(vector: XmlReferenceVector): XmlReferenceProbeRow =
    try {
        val observation = executeReference(vector)
        check(vector.expected.outcome != XmlReferenceOutcome.REJECT) {
            "A required rejection did not occur."
        }
        val status = requiredAuditStatus(vector)
        XmlReferenceProbeRow(id = vector.id, status = status, observation = observation)
    } catch (failure: XmlReferenceException) {
        if (
            vector.expected.outcome == XmlReferenceOutcome.REJECT &&
                failure.reason == vector.expected.reason
        ) {
            rejectedReferenceRow(failure, vector)
        } else {
            XmlReferenceProbeRow(
                id = vector.id,
                status = XR_FAIL,
                observation = failure.reason.name,
            )
        }
    } catch (failure: XmlProcessingException) {
        XmlReferenceProbeRow(
            id = vector.id,
            status = XR_FAIL,
            observation = "XML_" + failure.reason.name,
        )
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        XmlReferenceProbeRow(
            id = vector.id,
            status = XR_FAIL,
            observation = "ASSERTION_OR_OPERATION_FAILED",
        )
    }

private fun requiredAuditStatus(vector: XmlReferenceVector): String {
    if (!vector.checks.hasNoResolverRequirement) return XR_PASS
    val evidence = XmlReferenceProbeAudit.evidence
    val proof = evidence.sha256
    return if (
        evidence.status == XmlReferenceAuditStatus.HASH_BOUND &&
            proof != null &&
            proof.matches(Regex("[0-9a-f]{64}"))
    ) {
        XR_PASS
    } else {
        XR_PENDING
    }
}

private suspend fun executeReference(vector: XmlReferenceVector): String {
    val context = currentCoroutineContext()
    when (vector.id) {
        "R002" -> XmlReferenceProbeIdentity.distinct(vector, context)
        "R003" -> XmlReferenceProbeIdentity.foreign(vector, context)
        "R061",
        "R063" -> XmlReferenceProbeLifecycle.cancellation(vector)
        "R062" -> XmlReferenceProbeLifecycle.concurrency(vector)
        else -> executeOrdinaryReference(vector)
    }
    return vector.expected.outcome.name
}

private suspend fun executeOrdinaryReference(vector: XmlReferenceVector) {
    val context = currentCoroutineContext()
    if (vector.expected.outcome == XmlReferenceOutcome.DECODED_FRAGMENT) {
        val work = XmlReferenceProbeSessions.work(vector) { context.ensureActive() }
        val decoded = XmlReferenceUri.decodeFragment(checkNotNull(vector.operations.fragment), work)
        check(decoded == vector.expected.decodedValue) {
            "Fragment decoding applied form semantics or changed literal data."
        }
    } else {
        val session =
            if (vector.id == "R004") {
                XmlReferenceProbeIdentity.ownership(vector, context)
            } else {
                XmlReferenceProbeSessions.prepare(vector, context)
            }
        assertReferenceLocation(session, vector)
        XmlReferenceProbeChecks.assertSelection(session, vector)
        XmlReferenceProbeCanonical.assertBytes(session, vector)
    }
}

private fun assertReferenceLocation(session: XmlReferenceProbeSession, vector: XmlReferenceVector) {
    val location = vector.operations.expectedElementPath ?: return
    val target = checkNotNull(session.selection.targetKey)
    check(
        session.snapshot.path(target, session.work.checkpoint) ==
            vector.operations.resolvedElementPath,
    ) {
        "Binding fixture resolved a different source element."
    }
    session.selection.requirePath(location, session.work)
}

private fun rejectedReferenceRow(
    failure: XmlReferenceException,
    vector: XmlReferenceVector,
): XmlReferenceProbeRow =
    try {
        XmlReferenceProbeChecks.assertRejection(failure, vector)
        XmlReferenceProbeRow(
            id = vector.id,
            status = requiredAuditStatus(vector),
            observation = failure.reason.name,
        )
    } catch (_: Exception) {
        XmlReferenceProbeRow(
            id = vector.id,
            status = XR_FAIL,
            observation = "REJECTION_ASSERTION_FAILED",
        )
    }
