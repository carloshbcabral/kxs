package kotlinxmlsigner.verification

import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.evidence.timestamp.TimestampRequestCodec

private const val INTEGRATION_COUNT: Int = 27
private const val INTEGRATION_MATRIX: String = "timestamp-request-integration-v1"
private const val INTEGRATION_MATRIX_SHA256: String =
    "8eb39593a8aa583a76b056684c3e8200e0c798fca1b2e90e98732aedf8f74965"

/** Standalone public-API integration controls reusable in the Android consumer. */
internal object TimestampIntegrationProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.isEmpty()) { "The timestamp integration probe accepts no arguments." }
        val report = runTimestampIntegrationProbe()
        System.out.println(report)
        check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
            "Timestamp integration corpus failed."
        }
    }
}

/**
 * Real public-model, DER, configuration and reduced-budget controls, without evidence verification.
 */
public suspend fun runTimestampIntegrationProbe(): String {
    val results = mutableListOf<TimestampProbeResult>()
    for (vector in TimestampIntegrationVectors.limits()) {
        results.add(timestampObserve(vector.id) { TimestampIntegrationChecks.badLimit(vector) })
    }
    for (vector in TimestampIntegrationVectors.rejections()) {
        results.add(
            timestampExpectFailure(vector.id, vector.reason) {
                val codec = TimestampRequestCodec(limits = vector.limits)
                if (vector.isEncoding) {
                    codec.encode(timestampModel(vector.fields))
                } else {
                    codec.decode(vector.wireHex.hexToByteArray())
                }
            },
        )
    }
    val operations =
        listOf<Pair<String, suspend () -> Unit>>(
            "I011" to { TimestampIntegrationChecks.zeroLimits() },
            "I012" to { TimestampIntegrationChecks.ceilingDefaults() },
            "I024" to { TimestampIntegrationChecks.shallowDepth() },
            "I025" to { TimestampIntegrationChecks.opaqueDepth() },
        )
    for ((id, operation) in operations) results.add(timestampObserve(id, operation))
    results.sortBy { it.id }
    val requiredIds =
        (1..INTEGRATION_COUNT).map {
            "I" + it.toString().padStart(length = 3, padChar = '0')
        }
    check(results.size == INTEGRATION_COUNT && results.map { it.id } == requiredIds) {
        "Incomplete timestamp integration corpus."
    }
    val rows =
        results.joinToString(",") {
            """{"id":"${it.id}","status":"${it.status}","observation":"${it.observation}"}"""
        }
    val isAllPassed = results.all { it.status == TS_PASS }
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"$INTEGRATION_MATRIX","matrixSha256":"$INTEGRATION_MATRIX_SHA256","scope":"public request integration controls","cases":[$rows]}"""
}
