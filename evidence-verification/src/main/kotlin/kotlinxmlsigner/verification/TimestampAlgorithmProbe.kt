package kotlinxmlsigner.verification

import java.util.Base64
import kotlinx.coroutines.runBlocking

/** Standalone algorithm-profile corpus; unchanged public API calls are reusable on Android. */
internal object TimestampAlgorithmProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.isEmpty()) {
            val report = runTimestampAlgorithmProbe()
            System.out.println(report)
            check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
                "Timestamp algorithm profile corpus failed."
            }
        } else {
            require(arguments.contentEquals(arrayOf("--vectors"))) {
                "Only the algorithm vector export option is supported."
            }
            System.out.println(exportVectors())
        }
    }

    private fun exportVectors(): String {
        val policy = Base64.getEncoder().encodeToString(RESPONSE_POLICY.encodeToByteArray())
        return TimestampAlgorithmVectors.all().joinToString("\n") { vector ->
            listOf(
                    vector.id,
                    vector.responseBase64,
                    "SHA_256",
                    TS_DIGEST_256,
                    policy,
                    "80",
                    "true",
                    policy,
                    "-",
                    if (vector.rejection == null) "AUTHENTICATED" else "REJECT",
                    vector.rejection?.name ?: "-",
                    "-",
                )
                .joinToString("\t")
        }
    }
}

/**
 * Exact predeclared algorithm tuples and profile rejections; no trusted timestamp claim is made.
 */
public suspend fun runTimestampAlgorithmProbe(): String {
    val vectors = TimestampAlgorithmVectors.all()
    val ids = (1..ALGORITHM_COUNT).map { "A" + it.toString().padStart(length = 3, padChar = '0') }
    check(vectors.size == ALGORITHM_COUNT && vectors.map { it.id } == ids) {
        "Incomplete algorithm input corpus."
    }
    val results = vectors.map { vector ->
        val reason = vector.rejection
        if (reason == null) {
            responseObserve(vector.id) { algorithmAssert(algorithmAuthenticate(vector), vector) }
        } else {
            responseExpectFailure(vector.id, reason) { algorithmAuthenticate(vector) }
        }
    }
    check(results.size == ALGORITHM_COUNT && results.map { it.id } == ids) {
        "Incomplete algorithm result corpus."
    }
    val rows =
        results.joinToString(",") {
            """{"id":"${it.id}","status":"${it.status}","observation":"${it.observation}"}"""
        }
    val isAllPassed = results.all { it.status == TS_PASS }
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"$ALGORITHM_MATRIX","matrixSha256":"$ALGORITHM_MATRIX_SHA256","scope":"named algorithm tuples and profile rejections; UNTRUSTED; no path/revocation/time assessment","cases":[$rows]}"""
}
