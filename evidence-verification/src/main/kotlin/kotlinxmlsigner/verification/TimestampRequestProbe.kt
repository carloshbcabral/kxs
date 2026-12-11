package kotlinxmlsigner.verification

import java.util.Base64
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.evidence.timestamp.TimestampRequestCodec

private const val TS_VECTOR_ARGUMENT: String = "--vectors"

/** Standalone host entry; the suspending corpus runs unchanged in Android consumers. */
internal object TimestampRequestProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.isEmpty()) {
            val report = runTimestampRequestProbe()
            System.out.println(report)
            check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
                "Timestamp request corpus failed."
            }
        } else {
            require(arguments.contentEquals(arrayOf(TS_VECTOR_ARGUMENT))) {
                "The timestamp request probe accepts only the vector export option."
            }
            System.out.println(exportVectors())
        }
    }

    private fun exportVectors(): String {
        val encoder = Base64.getEncoder()
        val vectors = TimestampRequestPositiveVectors.all()
        check(vectors.size == TS_POSITIVE_COUNT) { "Timestamp export is incomplete." }
        return vectors.joinToString("\n") { vector ->
            listOf(
                    vector.id,
                    encoder.encodeToString(vector.wireHex.hexToByteArray()),
                    encoder.encodeToString(vector.canonicalHex.hexToByteArray()),
                    vector.fields.algorithm.name,
                    vector.fields.digestHex,
                    vector.fields.policy?.let { encoder.encodeToString(it.encodeToByteArray()) }
                        ?: "-",
                    vector.fields.nonceHex ?: "-",
                    vector.fields.isCertificateRequested.toString(),
                )
                .joinToString("\t")
        }
    }
}

/**
 * Exact shared RFC3161 request vectors and rejection/lifecycle controls, without token validation.
 */
public suspend fun runTimestampRequestProbe(): String {
    val results = mutableListOf<TimestampProbeResult>()
    for (vector in TimestampRequestPositiveVectors.all()) {
        results.add(timestampPositive(vector))
    }
    for (vector in TimestampRequestHostileVectors.all()) {
        results.add(
            timestampExpectFailure(vector.id, vector.reason) {
                TimestampRequestCodec().decode(vector.wireHex.hexToByteArray())
            },
        )
    }
    for (vector in TimestampRequestTypedVectors.all()) {
        results.add(timestampTyped(vector))
    }
    results.addAll(TimestampRequestLifecycle.results())
    results.sortBy { it.id }
    val requiredIds =
        (1..TS_CASE_COUNT).map { "R" + it.toString().padStart(length = 3, padChar = '0') }
    check(results.size == TS_CASE_COUNT && results.map { it.id } == requiredIds) {
        "Incomplete timestamp request corpus."
    }
    val rows =
        results.joinToString(",") {
            """{"id":"${it.id}","status":"${it.status}","observation":"${it.observation}"}"""
        }
    val isAllPassed = results.all { it.status == TS_PASS }
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"$TS_MATRIX","matrixSha256":"$TS_MATRIX_SHA256","scope":"RFC3161 request encoding and strict decoding only","cases":[$rows]}"""
}
