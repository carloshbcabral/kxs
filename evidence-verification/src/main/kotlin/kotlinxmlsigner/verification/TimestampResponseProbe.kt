package kotlinxmlsigner.verification

import java.util.Base64
import kotlinx.coroutines.runBlocking

/** Standalone host runner; the exact public protocol corpus is reusable on Android. */
internal object TimestampResponseProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.isEmpty()) {
            val report = runTimestampResponseProbe()
            System.out.println(report)
            check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
                "Timestamp response authentication corpus failed."
            }
        } else {
            require(arguments.contentEquals(arrayOf("--vectors"))) {
                "The timestamp response probe accepts only the vector export option."
            }
            System.out.println(exportVectors())
        }
    }

    private fun exportVectors(): String {
        val encoder = Base64.getEncoder()
        return TimestampResponseVectors.all().joinToString("\n") { vector ->
            listOf(
                    vector.id,
                    vector.encodedBase64,
                    vector.request.algorithm.name,
                    vector.request.digestHex,
                    vector.request.policy?.let { encoder.encodeToString(it.encodeToByteArray()) }
                        ?: "-",
                    vector.request.nonceHex ?: "-",
                    vector.request.isCertificateRequested.toString(),
                    vector.acceptedPolicies
                        .joinToString(",") {
                            encoder.encodeToString(it.encodeToByteArray())
                        }
                        .ifEmpty { "-" },
                    vector.suppliedCertificateBase64 ?: "-",
                    vector.kind.name,
                    vector.rejection?.name ?: "-",
                    vector.operation ?: "-",
                )
                .joinToString("\t")
        }
    }
}

/**
 * Offline CMS authentication and request binding only. Authenticated tokens remain untrusted:
 * certification paths, revocation, trusted time and timeliness are not assessed.
 */
public suspend fun runTimestampResponseProbe(): String {
    val vectors = TimestampResponseVectors.all()
    val requiredIds =
        (1..RESPONSE_COUNT).map {
            "V" + it.toString().padStart(length = 3, padChar = '0')
        }
    check(vectors.size == RESPONSE_COUNT && vectors.map { it.id } == requiredIds) {
        "Incomplete timestamp response input corpus."
    }
    val results = vectors.map { vector -> responseRun(vector, vectors) }
    check(results.size == RESPONSE_COUNT && results.map { it.id } == requiredIds) {
        "Incomplete timestamp response result corpus."
    }
    val rows =
        results.joinToString(",") {
            """{"id":"${it.id}","status":"${it.status}","observation":"${it.observation}"}"""
        }
    val isAllPassed = results.all { it.status == TS_PASS }
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"$RESPONSE_MATRIX","matrixSha256":"$RESPONSE_MATRIX_SHA256","scope":"CMS authentication and request binding; UNTRUSTED; path/revocation/time NOT_ASSESSED","cases":[$rows]}"""
}

private suspend fun responseRun(
    vector: TimestampResponseVector,
    vectors: List<TimestampResponseVector>,
): TimestampProbeResult =
    when (vector.kind) {
        TimestampResponseCaseKind.AUTHENTICATED ->
            responseObserve(vector.id) {
                responseAssertAuth(responseAuthenticate(vector), vector)
            }
        TimestampResponseCaseKind.REMOTE ->
            responseObserve(vector.id) {
                responseAssertRemote(responseAuthenticate(vector), vector)
            }
        TimestampResponseCaseKind.REJECT ->
            responseExpectFailure(vector.id, checkNotNull(vector.rejection)) {
                responseAuthenticate(vector)
            }
        TimestampResponseCaseKind.OPERATION ->
            responseObserve(vector.id) {
                responseOperation(vector, vectors)
            }
    }

private suspend fun responseOperation(
    vector: TimestampResponseVector,
    vectors: List<TimestampResponseVector>,
): Unit =
    when (vector.operation) {
        "INPUT_OWNERSHIP" -> TimestampResponseLifecycle.inputOwnership(vector)
        "OUTPUT_OWNERSHIP" -> TimestampResponseLifecycle.outputOwnership(vector)
        "RESPONSE_BUDGET" -> TimestampResponseBudgetChecks.responseBoundary(vector)
        "CERTIFICATE_BUDGET" -> TimestampResponseBudgetChecks.certificateBoundary(vector)
        "WORKER_CONCURRENCY" ->
            TimestampResponseLifecycle.workerConcurrency(
                first = vectors.first { it.id == "V001" },
                second = vectors.first { it.id == "V002" },
            )
        "PRE_CANCELLATION" -> TimestampResponseLifecycle.preCancellation(vector)
        "WORKER_CANCELLATION" -> TimestampResponseLifecycle.workerCancellation(vector)
        "ATTRIBUTE_BUDGET" -> TimestampResponseBudgetChecks.attributes(vector)
        "COMPONENT_BUDGET" -> TimestampResponseBudgetChecks.components(vector)
        "STRUCTURE_BUDGET" -> TimestampResponseBudgetChecks.structure(vector)
        else -> error("Unknown frozen response operation.")
    }
