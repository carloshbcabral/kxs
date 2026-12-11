package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal const val ALGORITHM_MATRIX: String = "timestamp-response-algorithms-v2"
internal const val ALGORITHM_MATRIX_SHA256: String =
    "bf1859f519cef084d4f516aa6d99700c1922a5bd66757ddfb3daafbcde4af306"
internal const val ALGORITHM_COUNT: Int = 29

internal data class TimestampAlgorithmVector(
    val id: String,
    val responseBase64: String,
    val rejection: TimestampResponseRejection? = null,
    val tokenBase64: String? = null,
    val contentBase64: String? = null,
    val certificateBase64: String? = null,
)

internal object TimestampAlgorithmVectors {
    fun all(): List<TimestampAlgorithmVector> =
        TimestampAlgorithmVectors1.values +
            TimestampAlgorithmVectors2.values +
            TimestampAlgorithmVectors3.values
}
